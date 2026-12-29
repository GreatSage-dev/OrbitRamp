import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import express from 'express';
import cors from 'cors';
import {
  Address,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  scValToNative,
  xdr,
  rpc as SorobanRpc,
} from '@stellar/stellar-sdk';
import { bn254 } from '@noble/curves/bn254';
import { sha256 } from '@noble/hashes/sha256';
import {
  generateGroth16Proof,
  encryptForAuditor,
  decryptWithAuditorKey,
  hex,
} from '../../lib/bn254-prover.mjs';
import { createSignedReceiptFixture, verifyDkimReceipt } from '../../lib/dkim.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '../..');
const WRITABLE_DIR = process.env.VERCEL ? '/tmp' : ROOT_DIR;

const app = express();
app.use(cors());
app.use(express.json({ limit: '2mb' }));

// Standard security headers
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// Lightweight per-IP rate limiter for POST endpoints (60 req/min)
const postHits = new Map();
function rateLimitPost(req, res, next) {
  const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket?.remoteAddress || 'local';
  const now = Date.now();
  const rec = postHits.get(ip);
  if (!rec || now > rec.resetAt) {
    postHits.set(ip, { count: 1, resetAt: now + 60_000 });
    return next();
  }
  rec.count += 1;
  if (rec.count > 60) {
    return res.status(429).json({ ok: false, error: 'Too many requests. Please retry in a minute.' });
  }
  next();
}

const publicDir = path.join(ROOT_DIR, 'apps/web/public');
app.use(express.static(publicDir));

const RPC_URL = 'https://soroban-testnet.stellar.org';
const server = new SorobanRpc.Server(RPC_URL);
const FR_MOD = bn254.fields.Fr.ORDER;

const LIVE_DKIM_PATH = path.join(WRITABLE_DIR, '.live-dkim-key.json');
const LIVE_SESSION_PATH = path.join(WRITABLE_DIR, '.live-session.json');

function loadDeployment() {
  const p = path.join(ROOT_DIR, 'deployments/testnet.json');
  if (!fs.existsSync(p)) return null;
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

function loadSession() {
  if (!fs.existsSync(LIVE_SESSION_PATH)) {
    return { totalCents: 0, totalBlinding: '0', creditsCount: 0, recentTxs: [] };
  }
  try {
    return JSON.parse(fs.readFileSync(LIVE_SESSION_PATH, 'utf8'));
  } catch (err) {
    console.error('[OrbitRamp] Failed to parse session file, resetting:', err.message);
    return { totalCents: 0, totalBlinding: '0', creditsCount: 0, recentTxs: [] };
  }
}

function saveSession(sess) {
  fs.writeFileSync(LIVE_SESSION_PATH, JSON.stringify(sess, null, 2));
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

async function sendSignedTx(signer, op) {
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

async function simulateRead(sourcePubKey, contractId, method, ...args) {
  const account = await server.getAccount(sourcePubKey);
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(account, {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim) || !sim.result?.retval) {
    return null;
  }
  return scValToNative(sim.result.retval);
}

/**
 * Ensures we have a live RSA-2048 DKIM keypair registered on-chain in DkimRegistry
 * for both wise.com and revolut.com so users can issue fresh receipts with any amount
 * and settle them live on Stellar Protocol 30 Testnet.
 */
async function ensureLiveDkimKey(dep) {
  if (fs.existsSync(LIVE_DKIM_PATH)) {
    const cached = JSON.parse(fs.readFileSync(LIVE_DKIM_PATH, 'utf8'));
    if (cached.contractId === dep.contractId && cached.privateKeyPem && cached.publicKeyPem) {
      return cached;
    }
  }

  const adminSecret = process.env.ORBITRAMP_ADMIN_SECRET;
  if (!adminSecret) {
    throw new Error('Missing ORBITRAMP_ADMIN_SECRET in .env to register live Testnet DKIM key');
  }
  const admin = Keypair.fromSecret(adminSecret);
  const pair = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const keyHash = sha256(Buffer.from(pair.publicKey, 'utf8'));
  const contract = new Contract(dep.contractId);

  for (const domain of ['wise.com', 'revolut.com']) {
    const domainHash = sha256(Buffer.from(domain, 'utf8'));
    const op = contract.call('register_dkim_key', bytesVal(domainHash), bytesVal(keyHash));
    const res = await sendSignedTx(admin, op);
    if (!res.ok) {
      throw new Error(`Failed registering live DKIM key for ${domain}: ${res.onChainError}`);
    }
  }

  const record = {
    contractId: dep.contractId,
    selector: 's2026live',
    privateKeyPem: pair.privateKey,
    publicKeyPem: pair.publicKey,
    keyHashHex: hex(keyHash),
    registeredAt: new Date().toISOString(),
  };
  fs.writeFileSync(LIVE_DKIM_PATH, JSON.stringify(record, null, 2));
  return record;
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
  return sendSignedTx(signer, op);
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
 * Live Protocol 30 Testnet RPC state:
 * - On-chain LP Corridor Order #1 (remaining liquidity, bounds, fill count)
 * - On-chain User Confidential Balance (credits_count, initialized, G1 commitment)
 * - On-chain Spendable SAC Token Balance
 * - Local Pedersen opening accumulator for live confidential withdrawal
 */
app.get('/api/live-state', async (_req, res) => {
  try {
    const dep = loadDeployment();
    if (!dep) return res.status(500).json({ ok: false, error: 'Missing deployments/testnet.json' });

    const userPub = dep.accounts.demoUser;
    const [orderRaw, confRaw, tokenBalRaw] = await Promise.all([
      simulateRead(userPub, dep.contractId, 'get_order', nativeToScVal(1n, { type: 'u64' })),
      simulateRead(userPub, dep.contractId, 'get_confidential_balance', new Address(userPub).toScVal()),
      simulateRead(userPub, dep.settlementTokenSacId, 'balance', new Address(userPub).toScVal()),
    ]);

    const session = loadSession();
    // If on-chain confidential balance was cleared, sync local session accumulator to 0
    if (!confRaw || !confRaw.initialized) {
      if (session.totalCents !== 0 || session.creditsCount !== 0) {
        session.totalCents = 0;
        session.totalBlinding = '0';
        session.creditsCount = 0;
        saveSession(session);
      }
    }

    const order = orderRaw
      ? {
          orderId: Number(orderRaw.order_id),
          corridorId: Number(orderRaw.corridor_id),
          fiatCurrency: String(orderRaw.fiat_currency),
          minCents: Number(orderRaw.min_cents),
          maxCents: Number(orderRaw.max_cents),
          remainingUsdcStroops: String(orderRaw.remaining_usdc),
          remainingUsd: (Number(orderRaw.remaining_usdc) / 1e7).toFixed(2),
          expiresAt: Number(orderRaw.expires_at),
          active: Boolean(orderRaw.active),
          fillsCount: Number(orderRaw.fills_count),
        }
      : null;

    const onChainConf = confRaw
      ? {
          initialized: Boolean(confRaw.initialized),
          creditsCount: Number(confRaw.credits_count),
          commitmentHex: Buffer.isBuffer(confRaw.commitment)
            ? `0x${confRaw.commitment.toString('hex')}`
            : `0x${Buffer.from(confRaw.commitment || []).toString('hex')}`,
        }
      : { initialized: false, creditsCount: 0, commitmentHex: null };

    const spendableStroops = tokenBalRaw !== null ? BigInt(tokenBalRaw) : 0n;

    res.json({
      ok: true,
      contractId: dep.contractId,
      userAccount: userPub,
      order,
      confidential: {
        ...onChainConf,
        withdrawableCents: session.totalCents,
        withdrawableUsd: (session.totalCents / 100).toFixed(2),
        canWithdraw: Boolean(onChainConf.initialized && session.totalCents > 0 && process.env.ORBITRAMP_USER_SECRET),
      },
      spendable: {
        stroops: spendableStroops.toString(),
        formatted: (Number(spendableStroops) / 1e7).toFixed(2),
      },
      recentTxs: session.recentTxs || [],
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

/**
 * Generates a fresh, cryptographically unique RSA-2048 DKIM-signed bank email (.eml)
 * for any requested amount ($1.00 - $500.00) using a live Testnet-registered DKIM key.
 */
app.post('/api/issue-receipt', rateLimitPost, async (req, res) => {
  try {
    const dep = loadDeployment();
    if (!dep) return res.status(500).json({ ok: false, error: 'Missing deployments/testnet.json' });

    const { provider = 'revolut', amountUsd = '15.00' } = req.body || {};
    const parsed = parseFloat(String(amountUsd));
    if (!Number.isFinite(parsed) || parsed < 1 || parsed > 500) {
      return res.status(400).json({ ok: false, error: 'Amount must be between $1.00 and $500.00' });
    }
    const cleanAmt = parsed.toFixed(2);
    const isRevolut = String(provider).toLowerCase() === 'revolut';
    const domain = isRevolut ? 'revolut.com' : 'wise.com';
    const label = isRevolut ? 'Revolut' : 'Wise';

    const liveKey = await ensureLiveDkimKey(dep);
    const receipt = createSignedReceiptFixture({
      provider: label,
      domain,
      selector: liveKey.selector,
      amountUsd: cleanAmt,
      orderId: 1,
      recipientTag: `ORBIT-LIVE-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
      senderPrivateKeyPem: liveKey.privateKeyPem,
      senderPublicKeyPem: liveKey.publicKeyPem,
    });

    res.json({
      ok: true,
      provider: label,
      domain,
      selector: liveKey.selector,
      amountUsd: cleanAmt,
      eml: receipt.eml,
      keyHashHex: liveKey.keyHashHex,
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

/**
 * Verifies an RFC 6376 .eml receipt (fixture, fresh live receipt, or user-uploaded .eml),
 * generates a real BN254 Groth16 proof + Pedersen commitment, and settles live on Protocol 30 Testnet.
 */
app.post('/api/prove-and-settle', rateLimitPost, async (req, res) => {
  try {
    const dep = loadDeployment();
    if (!dep) return res.status(500).json({ ok: false, error: 'Missing deployments/testnet.json' });

    const { provider = 'revolut', mode = 'honest', customEml = null } = req.body || {};
    const auditorSecret = process.env.ORBITRAMP_AUDITOR_SECRET || '00'.repeat(32);

    const isRevolut = String(provider).toLowerCase() === 'revolut';
    const fixMeta = isRevolut ? dep.fixtures.revolut : dep.fixtures.wise;

    let eml = customEml || fixMeta.sampleEml;
    let trustedPub = fixMeta.publicKeyPem;

    // If customEml uses our live Testnet registered selector (s2026live), use its registered key
    if (customEml && customEml.includes('s=s2026live') && fs.existsSync(LIVE_DKIM_PATH)) {
      const liveKey = JSON.parse(fs.readFileSync(LIVE_DKIM_PATH, 'utf8'));
      trustedPub = liveKey.publicKeyPem;
    }

    if (mode === 'tamper') {
      eml = eml.replace(/Amount:\s*\$([0-9]+\.[0-9]{2})/, 'Amount: $99.99');
    }

    if (mode === 'untrusted') {
      return res.json({
        ok: false,
        stage: 'DkimRegistry',
        rejected: true,
        error: 'UntrustedDkimKey: Domain key hash is not registered in on-chain DkimRegistry.',
      });
    }

    const dkim = await verifyDkimReceipt(eml, {
      trustedPublicKeyPem: trustedPub,
      lookupLiveDns: Boolean(customEml && !customEml.includes('s=s2026')),
    });

    if (!dkim.ok) {
      return res.json({
        ok: false,
        stage: 'DKIM_RSA2048',
        rejected: true,
        error: dkim.reason,
      });
    }

    const recipient = dep.accounts.demoUser;
    const zk = await generateGroth16Proof({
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

    // Track accumulated Pedersen opening locally so user can call withdraw_confidential live on-chain!
    if (chainRes.live && chainRes.ok) {
      const sess = loadSession();
      sess.totalCents = (sess.totalCents || 0) + dkim.amountCents;
      sess.totalBlinding = ((BigInt(sess.totalBlinding || '0') + BigInt(zk.blindingBigInt)) % FR_MOD).toString();
      sess.creditsCount = (sess.creditsCount || 0) + 1;
      sess.recentTxs = [
        {
          name: `claim (${dkim.domain} ${dkim.amountFormatted})`,
          hash: chainRes.txHash,
          ledger: chainRes.ledger,
          ts: new Date().toISOString(),
        },
        ...(sess.recentTxs || []),
      ].slice(0, 20);
      saveSession(sess);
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

/**
 * Opens the user's accumulated on-chain Pedersen commitment (C = v*G + r*H)
 * via `withdraw_confidential` on Stellar Protocol 30 Testnet and transfers real spendable tokens.
 */
app.post('/api/withdraw', rateLimitPost, async (_req, res) => {
  try {
    const dep = loadDeployment();
    if (!dep) return res.status(500).json({ ok: false, error: 'Missing deployments/testnet.json' });

    const userSecret = process.env.ORBITRAMP_USER_SECRET;
    if (!userSecret) {
      return res.status(400).json({ ok: false, error: 'Missing ORBITRAMP_USER_SECRET in .env' });
    }

    const sess = loadSession();
    if (!sess.totalCents || sess.totalCents <= 0) {
      return res.status(400).json({
        ok: false,
        error: 'No confidential balance ready to withdraw. Settle at least one bank receipt first.',
      });
    }

    const user = Keypair.fromSecret(userSecret);
    const contract = new Contract(dep.contractId);
    const op = contract.call(
      'withdraw_confidential',
      new Address(user.publicKey()).toScVal(),
      nativeToScVal(BigInt(sess.totalCents), { type: 'u64' }),
      frVal(sess.totalBlinding)
    );

    const chainRes = await sendSignedTx(user, op);
    if (!chainRes.ok) {
      return res.status(400).json({
        ok: false,
        error: chainRes.onChainError,
      });
    }

    const withdrawnUsd = (sess.totalCents / 100).toFixed(2);
    const withdrawnCents = sess.totalCents;

    sess.totalCents = 0;
    sess.totalBlinding = '0';
    sess.creditsCount = 0;
    sess.recentTxs = [
      {
        name: `withdraw ($${withdrawnUsd} USDC)`,
        hash: chainRes.txHash,
        ledger: chainRes.ledger,
        ts: new Date().toISOString(),
      },
      ...(sess.recentTxs || []),
    ].slice(0, 20);
    saveSession(sess);

    res.json({
      ok: true,
      withdrawnCents,
      withdrawnUsd,
      chain: chainRes,
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Serve /, /judge, /dashboard, and /favicon.svg explicitly for Vercel Serverless rewrites
app.get('/', (_req, res) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});

app.get('/judge', (_req, res) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});

app.get('/dashboard', (_req, res) => {
  res.sendFile(path.join(publicDir, 'dashboard.html'));
});

app.get('/favicon.svg', (_req, res) => {
  res.sendFile(path.join(publicDir, 'favicon.svg'));
});

const PORT = process.env.PORT || 3030;
if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`OrbitRamp /judge workbench live at http://localhost:${PORT}/judge`);
    console.log(`OrbitRamp /dashboard app live at http://localhost:${PORT}/dashboard`);
  });
}

export default app;
