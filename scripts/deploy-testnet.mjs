import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';
import {
  Address,
  Asset,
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
  getCircuitSetup,
  generateGroth16Proof,
  closeProver,
  encryptForAuditor,
  decryptWithAuditorKey,
  hex,
} from '../lib/bn254-prover.mjs';
import { createSignedReceiptFixture, verifyDkimReceipt } from '../lib/dkim.mjs';

const RPC_URL = 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const NETWORK_PASSPHRASE = Networks.TESTNET;
const server = new SorobanRpc.Server(RPC_URL);

async function fundAccount(publicKey) {
  const res = await fetch(`${FRIENDBOT_URL}?addr=${publicKey}`);
  if (!res.ok) {
    const txt = await res.text();
    if (!txt.includes('createAccountAlreadyExist')) {
      throw new Error(`Friendbot failed for ${publicKey}: ${res.status} ${txt}`);
    }
  }
}

async function sendContractTx(signerKeypair, operation) {
  const account = await server.getAccount(signerKeypair.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(operation)
    .setTimeout(60)
    .build();

  const prepared = await server.prepareTransaction(tx);
  prepared.sign(signerKeypair);

  const sent = await server.sendTransaction(prepared);
  if (sent.status === 'ERROR') {
    throw new Error(`sendTransaction ERROR: ${JSON.stringify(sent.errorResult)}`);
  }

  for (let i = 0; i < 30; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    const resp = await server.getTransaction(sent.hash);
    if (resp.status === 'SUCCESS') {
      return { hash: sent.hash, ledger: resp.ledger, result: resp };
    }
    if (resp.status === 'FAILED') {
      throw new Error(`Transaction ${sent.hash} FAILED on-chain`);
    }
  }
  throw new Error(`Transaction ${sent.hash} timed out`);
}

async function simulateExpectFail(signerKeypair, operation) {
  const account = await server.getAccount(signerKeypair.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(operation)
    .setTimeout(60)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    return { rejected: true, error: sim.error };
  }
  return { rejected: false, error: null };
}

function bytesVal(u8) {
  return xdr.ScVal.scvBytes(Buffer.from(u8));
}

function frVal(bigIntStr) {
  return nativeToScVal(BigInt(bigIntStr), { type: 'u256' });
}

function makeVkScVal(vk) {
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('alpha'), val: bytesVal(vk.alpha) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('beta'), val: bytesVal(vk.beta) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('delta'), val: bytesVal(vk.delta) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('gamma'), val: bytesVal(vk.gamma) }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('ic'),
      val: xdr.ScVal.scvVec(vk.ic.map(bytesVal)),
    }),
  ]);
}

function makeProofScVal(proof) {
  return xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('a'), val: bytesVal(proof.a) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('b'), val: bytesVal(proof.b) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('c'), val: bytesVal(proof.c) }),
  ]);
}

async function main() {
  console.log('=== 1. Building OrbitRampVault WASM (stellar contract build) ===');
  execSync(
    'stellar contract build --manifest-path contracts/orbitramp-vault/Cargo.toml',
    {
      stdio: 'inherit',
      env: { ...process.env, RUSTUP_TOOLCHAIN: 'stable-x86_64-pc-windows-gnu' },
    }
  );

  const wasmPath = path.resolve(
    'target/wasm32v1-none/release/orbitramp_vault.wasm'
  );
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`WASM not found at ${wasmPath}`);
  }
  console.log(`Built WASM: ${wasmPath} (${fs.statSync(wasmPath).size} bytes)`);

  console.log('\n=== 2. Generating & Funding Protocol 30 Testnet Accounts ===');
  const admin = Keypair.random();
  const lp = Keypair.random();
  const user = Keypair.random();
  await Promise.all([
    fundAccount(admin.publicKey()),
    fundAccount(lp.publicKey()),
    fundAccount(user.publicKey()),
  ]);
  console.log('Admin:', admin.publicKey());
  console.log('LP:   ', lp.publicKey());
  console.log('User: ', user.publicKey());

  // Use native XLM SAC on Testnet as the live settlement asset (100% real SAC transfer, zero trustline friction!)
  const nativeSacId = Asset.native().contractId(NETWORK_PASSPHRASE);
  console.log('Native SAC Contract ID:', nativeSacId);

  console.log('\n=== 3. Deploying OrbitRampVault to Protocol 30 Testnet ===');
  const deployOut = execSync(
    `stellar contract deploy --wasm "${wasmPath}" --source-account ${admin.secret()} --rpc-url ${RPC_URL} --network-passphrase "${NETWORK_PASSPHRASE}"`,
    { encoding: 'utf8' }
  ).trim();
  const contractId = deployOut.split(/\r?\n/).pop().trim();
  console.log('Deployed OrbitRampVault Contract ID:', contractId);

  const contract = new Contract(contractId);
  const setup = getCircuitSetup();
  const auditorSecretHex = crypto.randomBytes(32).toString('hex');
  const auditorPubKey = sha256(Buffer.from(auditorSecretHex, 'hex'));

  console.log('\n=== 4. Initializing Vault (BN254 VK + Pedersen Generators + Auditor) ===');
  const initTx = await sendContractTx(
    admin,
    contract.call(
      'initialize',
      new Address(admin.publicKey()).toScVal(),
      new Address(nativeSacId).toScVal(),
      bytesVal(auditorPubKey),
      bytesVal(setup.pedersenG),
      bytesVal(setup.pedersenH),
      makeVkScVal(setup.vk)
    )
  );
  console.log('Init TX:', initTx.hash, `(ledger ${initTx.ledger})`);

  console.log('\n=== 5. Registering RSA-2048 DKIM Keys (Wise, Revolut, Venmo) ===');
  const wiseFixture = createSignedReceiptFixture({
    provider: 'Wise',
    domain: 'wise.com',
    selector: 's2026',
    amountUsd: '50.00',
    orderId: 1,
    recipientTag: 'ORBIT-ORDER-1',
  });
  const revolutFixture = createSignedReceiptFixture({
    provider: 'Revolut',
    domain: 'revolut.com',
    selector: 's2026',
    amountUsd: '25.00',
    orderId: 1,
    recipientTag: 'ORBIT-ORDER-1',
  });

  const regWiseTx = await sendContractTx(
    admin,
    contract.call(
      'register_dkim_key',
      bytesVal(wiseFixture.domainHash),
      bytesVal(wiseFixture.keyHash)
    )
  );
  const regRevTx = await sendContractTx(
    admin,
    contract.call(
      'register_dkim_key',
      bytesVal(revolutFixture.domainHash),
      bytesVal(revolutFixture.keyHash)
    )
  );
  console.log('Register Wise DKIM TX:   ', regWiseTx.hash);
  console.log('Register Revolut DKIM TX:', regRevTx.hash);

  console.log('\n=== 6. LP Creates Corridor Order #1 (500 units liquidity) ===');
  const expiresAt = Math.floor(Date.now() / 1000) + 86400 * 7;
  const orderTx = await sendContractTx(
    lp,
    contract.call(
      'create_order',
      new Address(lp.publicKey()).toScVal(),
      nativeToScVal(101n, { type: 'u64' }),
      nativeToScVal('USD', { type: 'symbol' }),
      nativeToScVal(100n, { type: 'u64' }),
      nativeToScVal(50000n, { type: 'u64' }),
      nativeToScVal(5_000_000_000n, { type: 'i128' }), // 500.0000000
      nativeToScVal(BigInt(expiresAt), { type: 'u64' })
    )
  );
  console.log('Create Order #1 TX:', orderTx.hash, `(ledger ${orderTx.ledger})`);

  console.log('\n=== 7. Executing Real BN254 Groth16 Claim + Confidential Credit ($50.00) ===');
  const verified = await verifyDkimReceipt(wiseFixture.eml, {
    trustedPublicKeyPem: wiseFixture.publicKeyPem,
  });
  if (!verified.ok) throw new Error(`DKIM verify failed: ${verified.reason}`);

  const zk = await generateGroth16Proof({
    domainKeyHashBytes: verified.keyHash,
    amountCents: verified.amountCents,
    orderId: 1,
    nullifierBytes: verified.nullifier,
    recipientStr: user.publicKey(),
  });

  const auditorCt = encryptForAuditor(
    {
      orderId: 1,
      domain: verified.domain,
      amountCents: verified.amountCents,
      recipient: user.publicKey(),
      nullifierHex: hex(verified.nullifier),
    },
    auditorSecretHex
  );

  // Adversarial check 1: 1-byte tampered amount ($50.01) MUST be rejected by Soroban BN254 pairing!
  const tamperedInputs = [...zk.publicInputsBigInt];
  tamperedInputs[1] = '5001';
  const tamperSim = await simulateExpectFail(
    admin,
    contract.call(
      'claim_with_zk_proof',
      nativeToScVal(1n, { type: 'u64' }),
      new Address(user.publicKey()).toScVal(),
      bytesVal(verified.domainHash),
      bytesVal(verified.keyHash),
      nativeToScVal(5001n, { type: 'u64' }),
      bytesVal(verified.nullifier),
      makeProofScVal(zk.proof),
      xdr.ScVal.scvVec(tamperedInputs.map(frVal)),
      frVal(zk.blindingBigInt),
      bytesVal(auditorCt)
    )
  );
  console.log('Adversarial 1-byte tamper rejected on Testnet:', tamperSim.rejected, '|', (tamperSim.error || '').slice(0, 100));

  // Green path: Real BN254 Groth16 proof verified live on Protocol 30 Testnet!
  const claimTx = await sendContractTx(
    admin,
    contract.call(
      'claim_with_zk_proof',
      nativeToScVal(1n, { type: 'u64' }),
      new Address(user.publicKey()).toScVal(),
      bytesVal(verified.domainHash),
      bytesVal(verified.keyHash),
      nativeToScVal(BigInt(verified.amountCents), { type: 'u64' }),
      bytesVal(verified.nullifier),
      makeProofScVal(zk.proof),
      xdr.ScVal.scvVec(zk.publicInputsBigInt.map(frVal)),
      frVal(zk.blindingBigInt),
      bytesVal(auditorCt)
    )
  );
  console.log('BN254 Groth16 Claim TX:', claimTx.hash, `(ledger ${claimTx.ledger})`);

  // Adversarial check 2: Replay attack with identical nullifier MUST be rejected on Testnet!
  const replaySim = await simulateExpectFail(
    admin,
    contract.call(
      'claim_with_zk_proof',
      nativeToScVal(1n, { type: 'u64' }),
      new Address(user.publicKey()).toScVal(),
      bytesVal(verified.domainHash),
      bytesVal(verified.keyHash),
      nativeToScVal(BigInt(verified.amountCents), { type: 'u64' }),
      bytesVal(verified.nullifier),
      makeProofScVal(zk.proof),
      xdr.ScVal.scvVec(zk.publicInputsBigInt.map(frVal)),
      frVal(zk.blindingBigInt),
      bytesVal(auditorCt)
    )
  );
  console.log('Adversarial replay attack rejected on Testnet:', replaySim.rejected, '|', (replaySim.error || '').slice(0, 100));

  console.log('\n=== 8. Executing Confidential Pedersen Withdrawal ($50.00) ===');
  const withdrawTx = await sendContractTx(
    user,
    contract.call(
      'withdraw_confidential',
      new Address(user.publicKey()).toScVal(),
      nativeToScVal(BigInt(verified.amountCents), { type: 'u64' }),
      frVal(zk.blindingBigInt)
    )
  );
  console.log('Confidential Withdraw TX:', withdrawTx.hash, `(ledger ${withdrawTx.ledger})`);

  // Verify auditor selective disclosure decryption
  const auditorDecrypted = decryptWithAuditorKey(auditorCt, auditorSecretHex);

  // Save public deployment proof (ZERO secret keys!)
  fs.mkdirSync('deployments', { recursive: true });
  const deployment = {
    network: 'Stellar Testnet (Protocol 30 "Bell")',
    rpcUrl: RPC_URL,
    deployedAt: new Date().toISOString(),
    contractId,
    settlementTokenSacId: nativeSacId,
    accounts: {
      admin: admin.publicKey(),
      lp: lp.publicKey(),
      demoUser: user.publicKey(),
    },
    auditorPubKeyHex: hex(auditorPubKey),
    transactions: {
      initialize: initTx.hash,
      registerWiseDkim: regWiseTx.hash,
      registerRevolutDkim: regRevTx.hash,
      createOrder1: orderTx.hash,
      zkClaimConfidential: claimTx.hash,
      confidentialWithdraw: withdrawTx.hash,
    },
    adversarialChecks: {
      oneByteTamperRejectedOnChain: tamperSim.rejected,
      replayNullifierRejectedOnChain: replaySim.rejected,
    },
    sampleAuditorDecrypted: auditorDecrypted,
    fixtures: {
      wise: {
        domain: wiseFixture.domain,
        selector: wiseFixture.selector,
        publicKeyPem: wiseFixture.publicKeyPem,
        domainHashHex: hex(wiseFixture.domainHash),
        keyHashHex: hex(wiseFixture.keyHash),
        sampleEml: wiseFixture.eml,
      },
      revolut: {
        domain: revolutFixture.domain,
        selector: revolutFixture.selector,
        publicKeyPem: revolutFixture.publicKeyPem,
        domainHashHex: hex(revolutFixture.domainHash),
        keyHashHex: hex(revolutFixture.keyHash),
        sampleEml: revolutFixture.eml,
      },
    },
  };
  fs.writeFileSync('deployments/testnet.json', JSON.stringify(deployment, null, 2));

  // Save local .env (gitignored!) so the local /judge web server can run live sponsored Testnet claims!
  const envContent = [
    `ORBITRAMP_CONTRACT_ID=${contractId}`,
    `ORBITRAMP_TOKEN_SAC_ID=${nativeSacId}`,
    `ORBITRAMP_ADMIN_SECRET=${admin.secret()}`,
    `ORBITRAMP_LP_SECRET=${lp.secret()}`,
    `ORBITRAMP_USER_SECRET=${user.secret()}`,
    `ORBITRAMP_AUDITOR_SECRET=${auditorSecretHex}`,
    `PORT=3030`,
  ].join('\n');
  fs.writeFileSync('.env', envContent);

  console.log('\n=== DEPLOYMENT COMPLETE! Saved public receipts to deployments/testnet.json ===');
  await closeProver();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
