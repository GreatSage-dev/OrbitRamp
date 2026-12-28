import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';

const PORT = 3091;
const BASE = `http://127.0.0.1:${PORT}`;

async function waitForServer(retries = 25) {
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
  console.log('=== OrbitRamp HTTP /judge Integration Test ===');
  const child = spawn('node', ['apps/web/server.mjs'], {
    env: { ...process.env, PORT: String(PORT) },
    stdio: 'pipe',
  });

  try {
    await waitForServer();

    // 1. GET /judge returns HTML
    const page = await fetch(`${BASE}/judge`);
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.ok(html.includes('OrbitRamp'), '/judge must render OrbitRamp UI');
    console.log('[PASS] GET /judge -> 200 OK');

    // 2. GET /api/status returns live deployment metadata
    const statusRes = await fetch(`${BASE}/api/status`);
    assert.equal(statusRes.status, 200);
    const statusJson = await statusRes.json();
    assert.equal(statusJson.ok, true);
    assert.ok(statusJson.deployment?.contractId?.startsWith('C'));
    console.log(`[PASS] GET /api/status -> contractId=${statusJson.deployment.contractId}`);

    // 3. POST /api/prove-and-settle (tamper mode) must deterministically reject
    const tamperRes = await fetch(`${BASE}/api/prove-and-settle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'revolut', mode: 'tamper' }),
    });
    assert.equal(tamperRes.status, 200);
    const tamperJson = await tamperRes.json();
    assert.equal(tamperJson.ok, false);
    assert.equal(tamperJson.rejected, true);
    console.log(`[PASS] POST /api/prove-and-settle (tamper) -> rejected (${tamperJson.stage})`);

    // 4. POST /api/prove-and-settle (untrusted mode) must deterministically reject
    const untrustedRes = await fetch(`${BASE}/api/prove-and-settle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'revolut', mode: 'untrusted' }),
    });
    assert.equal(untrustedRes.status, 200);
    const untrustedJson = await untrustedRes.json();
    assert.equal(untrustedJson.ok, false);
    assert.equal(untrustedJson.rejected, true);
    console.log(`[PASS] POST /api/prove-and-settle (untrusted) -> rejected (${untrustedJson.stage})`);

    // 5. POST /api/prove-and-settle (replay already-claimed Wise $50 receipt on live Testnet!)
    const replayRes = await fetch(`${BASE}/api/prove-and-settle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider: 'wise', mode: 'honest' }),
    });
    assert.equal(replayRes.status, 200);
    const replayJson = await replayRes.json();
    assert.equal(replayJson.ok, false);
    assert.equal(replayJson.rejected, true);
    console.log(`[PASS] POST /api/prove-and-settle (live Testnet replay) -> rejected (${replayJson.stage})`);

    console.log('=== ALL 5 HTTP INTEGRATION TESTS PASSED (exit 0) ===');
  } finally {
    child.kill();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
