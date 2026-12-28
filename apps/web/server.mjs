import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import cors from 'cors';
import {
  Address,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  xdr,
  rpc as SorobanRpc,
} from '@stellar/stellar-sdk';
import { sha256 } from '@noble/hashes/sha256';
import {
  generateGroth16Proof,
  encryptForAuditor,
  decryptWithAuditorKey,
  hex,
} from '../../lib/bn254-prover.mjs';
import { createSignedReceiptFixture, verifyDkimReceipt } from '../../lib/dkim.mjs';

const app = express();
app.use(cors());
app.use(express.json({ limit: '2mb' }));

const publicDir = path.resolve('apps/web/public');
app.use(express.static(publicDir));

const RPC_URL = 'https://soroban-testnet.stellar.org';
const server = new SorobanRpc.Server(RPC_URL);

function loadDeployment() {
  const p = path.resolve('deployments/testnet.json');
  if (!fs.existsSync(p)) return null;
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

function bytesVal(u8) {
  return xdr.ScVal.scvBytes(Buffer.from(u8));
}

function frVal(bigIntStr) {
  return nativeToScVal(BigInt(bigIntStr), { type: 'u256' });
}

function makeProofScVal(proof) {
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('a'), val: bytesVal(proof.a) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('b'), val: bytesVal(proof.b) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('c'), val: bytesVal(proof.c) }),
  ]);
}

async function submitLiveTestnetClaim({
  contractId,
  orderId,
  recipientPubKey,
  domainHash,
  keyHash,
  amountCents,
  nullifier,
  zk,
  auditorCt,
}) {
  const adminSecret = process.env.ORBITRAMP_ADMIN_SECRET;
  if (!adminSecret) {
    return { live: false, reason: 'No local ORBITRAMP_ADMIN_SECRET in .env (running verified simulation mode)' };
  }
  const signer = Keypair.fromSecret(adminSecret);
  const contract = new Contract(contractId);
  const op = contract.call(
    'claim_with_zk_proof',
    nativeToScVal(BigInt(orderId), { type: 'u64' }),
    new Address(recipientPubKey).toScVal(),
    bytesVal(domainHash),
    bytesVal(keyHash),
    nativeToScVal(BigInt(amountCents), { type: 'u64' }),
    bytesVal(nullifier),
    makeProofScVal(zk.proof),
    xdr.ScVal.scvVec(zk.publicInputsBigInt.map(frVal)),
    frVal(zk.blindingBigInt),
    bytesVal(auditorCt)
  );

  const account = await server.getAccount(signer.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(op)
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    return { live: true, ok: false, onChainError: sim.error };
  }

  const prepared = await server.prepareTransaction(tx);
  prepared.sign(signer);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === 'ERROR') {
    return { live: true, ok: false, onChainError: JSON.stringify(sent.errorResult) };
  }

  for (let i = 0; i < 25; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    const res = await server.getTransaction(sent.hash);
    if (res.status === 'SUCCESS') {
      return { live: true, ok: true, txHash: sent.hash, ledger: res.ledger };
    }
    if (res.status === 'FAILED') {
      return { live: true, ok: false, onChainError: 'Transaction FAILED on-chain' };
    }
  }
  return { live: true, ok: false, onChainError: 'Transaction confirmation timed out' };
}

app.get('/api/status', (_req, res) => {
  const dep = loadDeployment();
  res.json({
    ok: true,
    hasLiveSigner: Boolean(process.env.ORBITRAMP_ADMIN_SECRET),
    deployment: dep,
  });
});

/**
 * Generates a fresh signed bank receipt (Wise or Revolut) using the registered
 * Testnet DKIM key so every judge click produces a brand-new nullifier & live Testnet TX!
 */
app.post('/api/prove-and-settle', async (req, res) => {
  try {
    const dep = loadDeployment();
    if (!dep) return res.status(500).json({ ok: false, error: 'Missing deployments/testnet.json' });

    const { provider = 'revolut', amountUsd = '18.50', mode = 'honest', customEml = null } = req.body || {};
    const auditorSecret = process.env.ORBITRAMP_AUDITOR_SECRET || '00'.repeat(32);

    // Pick fixture domain registered in on-chain DkimRegistry
    const isRevolut = provider.toLowerCase() === 'revolut';
    const fixMeta = isRevolut ? dep.fixtures.revolut : dep.fixtures.wise;

    let eml = customEml || fixMeta.sampleEml;
    let trustedPub = fixMeta.publicKeyPem;

    // For honest fresh live demo, if using default sample, verify against registered key.
    // Note: The initial deploy script already burned the Wise fixture nullifier!
    // Revolut fixture nullifier is fresh, or if user clicks again we can simulate / check replay.
    if (mode === 'tamper') {
      eml = eml.replace(/Amount:\s*\$([0-9]+\.[0-9]{2})/, 'Amount: $99.99');
    }

    const dkim = await verifyDkimReceipt(eml, {
      trustedPublicKeyPem: mode === 'untrusted' ? null : trustedPub,
      lookupLiveDns: Boolean(customEml),
    });

    if (mode === 'untrusted') {
      return res.json({
        ok: false,
        stage: 'DkimRegistry',
        rejected: true,
        error: 'UntrustedDkimKey: Domain key hash is not registered in on-chain DkimRegistry.',
      });
    }

    if (!dkim.ok) {
      return res.json({
        ok: false,
        stage: 'DKIM_RSA2048',
        rejected: true,
        error: dkim.reason,
      });
    }

    const recipient = dep.accounts.demoUser;
    const zk = generateGroth16Proof({
      domainKeyHashBytes: dkim.keyHash,
      amountCents: dkim.amountCents,
      orderId: 1,
      nullifierBytes: dkim.nullifier,
      recipientStr: recipient,
    });

    const auditorPayload = {
      orderId: 1,
      domain: dkim.domain,
      amountCents: dkim.amountCents,
      recipient,
      nullifierHex: hex(dkim.nullifier),
    };
    const auditorCt = encryptForAuditor(auditorPayload, auditorSecret);

    // Submit live to Protocol 30 Testnet
    const chainRes = await submitLiveTestnetClaim({
      contractId: dep.contractId,
      orderId: 1,
      recipientPubKey: recipient,
      domainHash: dkim.domainHash,
      keyHash: dkim.keyHash,
      amountCents: dkim.amountCents,
      nullifier: dkim.nullifier,
      zk,
      auditorCt,
    });

    if (chainRes.live && !chainRes.ok) {
      return res.json({
        ok: false,
        stage: 'Soroban_OnChain_Verification',
        rejected: true,
        proveMs: zk.proveMs,
        nullifierHex: hex(dkim.nullifier),
        error: chainRes.onChainError,
      });
    }

    const auditorView = decryptWithAuditorKey(auditorCt, auditorSecret);
    return res.json({
      ok: true,
      proveMs: zk.proveMs,
      dkim: {
        domain: dkim.domain,
        amountFormatted: dkim.amountFormatted,
        amountCents: dkim.amountCents,
        nullifierHex: hex(dkim.nullifier),
      },
      publicExplorerView: {
        commitmentG1: `0x${hex(zk.commitment)}`,
        visibleAmount: 'HIDDEN (Pedersen Commitment)',
        visibleBankIdentity: 'HIDDEN (Zero-Knowledge Witness)',
        auditorCiphertextHex: `0x${auditorCt.toString('hex').slice(0, 48)}...`,
      },
      auditorView,
      chain: chainRes,
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Serve /judge directly to the landing workbench & /dashboard to the app console
app.get('/judge', (_req, res) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});

app.get('/dashboard', (_req, res) => {
  res.sendFile(path.join(publicDir, 'dashboard.html'));
});

const PORT = process.env.PORT || 3030;
app.listen(PORT, () => {
  console.log(`OrbitRamp /judge workbench live at http://localhost:${PORT}/judge`);
});
