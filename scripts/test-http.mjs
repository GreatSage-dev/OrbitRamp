import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';

const PORT = 3091;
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
  console.log('=== OrbitRamp HTTP /judge & API Boundary Integration Suite ===');
  const child = spawn('node', ['apps/web/server.mjs'], {
    env: { ...process.env, PORT: String(PORT) },
    stdio: 'pipe',
  });

  try {
    await waitForServer();

    await test('1. GET / serves static index.html (200 OK)', async () => {
      const r = await fetch(`${BASE}/`);
      assert.equal(r.status, 200);
      const html = await r.text();
      assert.ok(html.includes('OrbitRamp'));
    });

    await test('2. GET /judge renders OrbitRamp workbench (200 OK)', async () => {
      const r = await fetch(`${BASE}/judge`);
      assert.equal(r.status, 200);
      const html = await r.text();
      assert.ok(html.includes('OrbitRamp'));
      assert.ok(html.includes('/api/prove-and-settle'));
    });

    await test('2b. GET /dashboard renders OrbitRamp Dashboard console (200 OK)', async () => {
      const r = await fetch(`${BASE}/dashboard`);
      assert.equal(r.status, 200);
      const html = await r.text();
      assert.ok(html.includes('OrbitRamp Dashboard'));
      assert.ok(html.includes('VERIFICATION PIPELINE'));
    });

    await test('3. GET /api/status returns valid Protocol 30 deployment schema', async () => {
      const t0 = performance.now();
      const r = await fetch(`${BASE}/api/status`);
      const ms = performance.now() - t0;
      assert.equal(r.status, 200);
      assert.ok(ms < 500, `Expected /api/status < 500ms, got ${ms.toFixed(1)}ms`);
      const j = await r.json();
      assert.equal(j.ok, true);
      assert.ok(j.deployment?.contractId?.startsWith('C'));
      assert.ok(j.deployment?.transactions?.zkClaimConfidential);
      assert.ok(j.deployment?.fixtures?.wise?.sampleEml);
      assert.ok(j.deployment?.fixtures?.revolut?.sampleEml);
    });

    await test('4. CORS header is set on API responses', async () => {
      const r = await fetch(`${BASE}/api/status`);
      assert.ok(r.headers.get('access-control-allow-origin'));
    });

    await test('5. Security: GET /api/status and /judge never leak Stellar secret keys (S...)', async () => {
      const statusText = await (await fetch(`${BASE}/api/status`)).text();
      const judgeText = await (await fetch(`${BASE}/judge`)).text();
      const secretRe = /\bS[A-Z2-7]{55}\b/;
      assert.equal(secretRe.test(statusText), false, 'Secret key leaked in /api/status!');
      assert.equal(secretRe.test(judgeText), false, 'Secret key leaked in /judge!');
    });

    await test('6. GET /api/does-not-exist returns 404', async () => {
      const r = await fetch(`${BASE}/api/does-not-exist`);
      assert.equal(r.status, 404);
    });

    await test('7. POST /api/prove-and-settle with malformed JSON returns 400', async () => {
      const r = await fetch(`${BASE}/api/prove-and-settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{invalid-json',
      });
      assert.equal(r.status, 400);
    });

    await test('8. POST /api/prove-and-settle (Revolut tamper) rejects at DKIM_RSA2048', async () => {
      const r = await fetch(`${BASE}/api/prove-and-settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'revolut', mode: 'tamper' }),
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.ok, false);
      assert.equal(j.rejected, true);
      assert.equal(j.stage, 'DKIM_RSA2048');
    });

    await test('9. POST /api/prove-and-settle (Wise tamper) rejects at DKIM_RSA2048', async () => {
      const r = await fetch(`${BASE}/api/prove-and-settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'wise', mode: 'tamper' }),
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.ok, false);
      assert.equal(j.rejected, true);
      assert.equal(j.stage, 'DKIM_RSA2048');
    });

    await test('10. POST /api/prove-and-settle (Revolut untrusted) rejects at DkimRegistry', async () => {
      const r = await fetch(`${BASE}/api/prove-and-settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'revolut', mode: 'untrusted' }),
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.ok, false);
      assert.equal(j.rejected, true);
      assert.equal(j.stage, 'DkimRegistry');
    });

    await test('11. POST /api/prove-and-settle (Wise untrusted) rejects at DkimRegistry', async () => {
      const r = await fetch(`${BASE}/api/prove-and-settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'wise', mode: 'untrusted' }),
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.ok, false);
      assert.equal(j.rejected, true);
      assert.equal(j.stage, 'DkimRegistry');
    });

    await test('12. POST /api/prove-and-settle with custom malformed .eml (no separator) rejects cleanly', async () => {
      const r = await fetch(`${BASE}/api/prove-and-settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'revolut', customEml: 'Just garbage text' }),
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.ok, false);
      assert.equal(j.rejected, true);
      assert.equal(j.stage, 'DKIM_RSA2048');
    });

    await test('13. POST /api/prove-and-settle with custom unsigned .eml rejects cleanly', async () => {
      const r = await fetch(`${BASE}/api/prove-and-settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: 'revolut',
          customEml: 'From: fake@evil.com\r\nSubject: Fake\r\n\r\nAmount: $999.00 USD',
        }),
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.ok, false);
      assert.equal(j.rejected, true);
      assert.equal(j.stage, 'DKIM_RSA2048');
    });

    await test('14. POST /api/prove-and-settle with custom forged DKIM signature rejects cleanly', async () => {
      const status = await (await fetch(`${BASE}/api/status`)).json();
      const forged = status.deployment.fixtures.revolut.sampleEml.replace(
        /b=([A-Za-z0-9+/=]{12})/,
        'b=AAAAAAAAAAAA'
      );
      const r = await fetch(`${BASE}/api/prove-and-settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'revolut', customEml: forged }),
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.ok, false);
      assert.equal(j.rejected, true);
    });

    await test('15. POST /api/prove-and-settle (live Testnet Wise replay) rejects with NullifierAlreadyUsed (#6)', async () => {
      const r = await fetch(`${BASE}/api/prove-and-settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'wise', mode: 'honest' }),
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.ok, false);
      assert.equal(j.rejected, true);
      assert.equal(j.stage, 'Soroban_OnChain_Verification');
      assert.match(String(j.error), /Contract, #6|Nullifier/i);
    });

    await test('16. Error response includes proveMs timing and nullifierHex without leaking secrets', async () => {
      const r = await fetch(`${BASE}/api/prove-and-settle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: 'wise', mode: 'honest' }),
      });
      const text = await r.text();
      assert.equal(/\bS[A-Z2-7]{55}\b/.test(text), false);
      const j = JSON.parse(text);
      assert.equal(typeof j.proveMs, 'number');
      assert.equal(j.nullifierHex.length, 64);
    });

    console.log(`\n=== ALL ${passed} HTTP INTEGRATION TESTS PASSED (exit 0) ===`);
  } finally {
    child.kill();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
