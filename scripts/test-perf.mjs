import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { createSignedReceiptFixture, verifyDkimReceipt } from '../lib/dkim.mjs';
import {
  generateGroth16Proof,
  closeProver,
  encryptForAuditor,
  decryptWithAuditorKey,
} from '../lib/bn254-prover.mjs';

const PORT = 3092;
const BASE = `http://127.0.0.1:${PORT}`;
let passed = 0;

async function test(name, fn) {
  await fn();
  passed++;
  console.log(`  [PASS] ${name}`);
}

async function waitForServer(retries = 50) {
  for (let i = 0; i < retries; i++) {
    try {
      const r = await fetch(`${BASE}/api/status`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error('Server did not start in time');
}

async function main() {
  console.log('=== OrbitRamp Performance, Concurrency & Stress Suite ===');

  const rsa = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const fix = createSignedReceiptFixture({
    provider: 'Wise',
    domain: 'wise.com',
    amountUsd: '42.00',
    orderId: 1,
    senderPrivateKeyPem: rsa.privateKey,
    senderPublicKeyPem: rsa.publicKey,
  });
  const dkim = await verifyDkimReceipt(fix.eml, { trustedPublicKeyPem: fix.publicKeyPem });
  const recipient = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';

  // 1. BN254 Groth16 + Pedersen prover latency benchmark (15 runs)
  await test('1. BN254 Groth16 + Pedersen prover latency (15 runs): avg < 450ms, p95 < 800ms', async () => {
    const times = [];
    for (let i = 0; i < 15; i++) {
      const zk = await generateGroth16Proof({
        domainKeyHashBytes: dkim.keyHash,
        amountCents: 1000 + i * 100,
        orderId: 1,
        nullifierBytes: dkim.nullifier,
        recipientStr: recipient,
      });
      times.push(zk.proveMs);
    }
    times.sort((a, b) => a - b);
    const avg = times.reduce((a, b) => a + b, 0) / times.length;
    const p95 = times[Math.floor(times.length * 0.95)];
    console.log(`         metrics: avg=${avg.toFixed(1)}ms, p95=${p95.toFixed(1)}ms, max=${times[times.length - 1]}ms`);
    assert.ok(avg < 450, `Expected avg < 450ms, got ${avg.toFixed(1)}ms`);
    assert.ok(p95 < 800, `Expected p95 < 800ms, got ${p95.toFixed(1)}ms`);
  });

  // 2. RSA-2048 DKIM sign + verify throughput (10 cycles)
  await test('2. RSA-2048 DKIM sign + verify throughput (10 cycles): avg < 150ms', async () => {
    const t0 = performance.now();
    for (let i = 0; i < 10; i++) {
      const f = createSignedReceiptFixture({
        amountUsd: `${10 + i}.25`,
        orderId: 1,
        senderPrivateKeyPem: rsa.privateKey,
        senderPublicKeyPem: rsa.publicKey,
      });
      const r = await verifyDkimReceipt(f.eml, { trustedPublicKeyPem: rsa.publicKey });
      assert.equal(r.ok, true);
    }
    const avg = (performance.now() - t0) / 10;
    console.log(`         metrics: avg=${avg.toFixed(1)}ms/cycle`);
    assert.ok(avg < 150, `Expected DKIM avg < 150ms, got ${avg.toFixed(1)}ms`);
  });

  // 3. AES-256-GCM auditor view-key throughput (100 cycles)
  await test('3. AES-256-GCM auditor encrypt/decrypt throughput (100 cycles): total < 250ms', () => {
    const key = crypto.randomBytes(32).toString('hex');
    const payload = { orderId: 1, domain: 'wise.com', amountCents: 5000, recipient };
    const t0 = performance.now();
    for (let i = 0; i < 100; i++) {
      const ct = encryptForAuditor(payload, key);
      const pt = decryptWithAuditorKey(ct, key);
      assert.equal(pt.amountCents, 5000);
    }
    const total = performance.now() - t0;
    console.log(`         metrics: 100 cycles in ${total.toFixed(1)}ms`);
    assert.ok(total < 250, `Expected 100 AES-GCM cycles < 250ms, got ${total.toFixed(1)}ms`);
  });

  // 4. Heap memory stability across proof burst
  await test('4. Memory stability: heap delta across 10 proofs < 100 MB', async () => {
    const before = process.memoryUsage().heapUsed;
    for (let i = 0; i < 10; i++) {
      await generateGroth16Proof({
        domainKeyHashBytes: dkim.keyHash,
        amountCents: 2500 + i,
        orderId: 1,
        nullifierBytes: dkim.nullifier,
        recipientStr: recipient,
      });
    }
    const deltaMb = (process.memoryUsage().heapUsed - before) / (1024 * 1024);
    console.log(`         metrics: heapDelta=${deltaMb.toFixed(2)} MB`);
    assert.ok(deltaMb < 100, `Unexpected heap growth: ${deltaMb.toFixed(2)} MB`);
  });

  // 5 & 6. Concurrent HTTP load + adversarial POST burst
  const child = spawn('node', ['apps/web/server.mjs'], {
    env: { ...process.env, PORT: String(PORT) },
    stdio: 'pipe',
  });

  try {
    await waitForServer();

    await test('5. Concurrent HTTP load: 25 parallel GET /api/status + /judge -> 100% 200 OK', async () => {
      const t0 = performance.now();
      const reqs = Array.from({ length: 25 }, (_, i) =>
        fetch(`${BASE}${i % 2 === 0 ? '/api/status' : '/judge'}`)
      );
      const resps = await Promise.all(reqs);
      const elapsed = performance.now() - t0;
      for (const r of resps) assert.equal(r.status, 200);
      console.log(`         metrics: 25 concurrent GETs in ${elapsed.toFixed(1)}ms`);
    });

    await test('6. Concurrent adversarial burst: 10 parallel tampered POSTs -> 100% deterministic reject, 0x 500s', async () => {
      const t0 = performance.now();
      const reqs = Array.from({ length: 10 }, (_, i) =>
        fetch(`${BASE}/api/prove-and-settle`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            provider: i % 2 === 0 ? 'revolut' : 'wise',
            mode: i % 3 === 0 ? 'untrusted' : 'tamper',
          }),
        }).then((r) => ({ status: r.status, bodyPromise: r.json() }))
      );
      const results = await Promise.all(reqs);
      for (const r of results) {
        assert.equal(r.status, 200);
        const j = await r.bodyPromise;
        assert.equal(j.ok, false);
        assert.equal(j.rejected, true);
      }
      const elapsed = performance.now() - t0;
      console.log(`         metrics: 10 concurrent adversarial POSTs in ${elapsed.toFixed(1)}ms`);
    });

    console.log(`\n=== ALL ${passed} PERFORMANCE & STRESS TESTS PASSED (exit 0) ===`);
  } finally {
    child.kill();
    await closeProver();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
