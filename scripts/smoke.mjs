import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createSignedReceiptFixture, verifyDkimReceipt } from '../lib/dkim.mjs';
import {
  generateGroth16Proof,
  closeProver,
  encryptForAuditor,
  decryptWithAuditorKey,
  hex,
} from '../lib/bn254-prover.mjs';

async function main() {
  console.log('=== OrbitRamp Cryptographic Smoke Test ===');

  // 1. Create a real RSA-2048 signed Wise .eml receipt
  const fixture = createSignedReceiptFixture({
    provider: 'Wise',
    domain: 'wise.com',
    selector: 's2026',
    amountUsd: '50.00',
    orderId: 1,
    recipientTag: 'ORBIT-ORDER-1',
  });

  // 2. Verify authentic RSA-2048 DKIM receipt
  const ok = await verifyDkimReceipt(fixture.eml, {
    trustedPublicKeyPem: fixture.publicKeyPem,
  });
  assert.equal(ok.ok, true, 'Authentic RSA-2048 DKIM receipt must pass');
  assert.equal(ok.amountCents, 5000);
  assert.equal(ok.orderId, 1);
  console.log(`[PASS] RSA-2048 DKIM verified (${ok.domain}, ${ok.amountFormatted}, nullifier=${hex(ok.nullifier).slice(0, 16)}...)`);

  // 3. Adversarial 1-byte tamper test ($50.00 -> $50.01)
  const tamperedEml = fixture.eml.replace('Amount: $50.00 USD', 'Amount: $50.01 USD');
  const bad = await verifyDkimReceipt(tamperedEml, {
    trustedPublicKeyPem: fixture.publicKeyPem,
  });
  assert.equal(bad.ok, false, '1-byte tampered receipt MUST fail verification');
  console.log(`[PASS] 1-byte tamper deterministically rejected: ${bad.reason}`);

  // 4. Generate real BN254 Groth16 proof + Confidential Pedersen commitment
  const zk = await generateGroth16Proof({
    domainKeyHashBytes: ok.keyHash,
    amountCents: ok.amountCents,
    orderId: ok.orderId,
    nullifierBytes: ok.nullifier,
    recipientStr: 'G_TEST_RECIPIENT_PASSKEY_ACCOUNT',
  });
  assert.equal(zk.proof.a.length, 64);
  assert.equal(zk.proof.b.length, 128);
  assert.equal(zk.proof.c.length, 64);
  assert.equal(zk.commitment.length, 64);
  console.log(`[PASS] BN254 Groth16 proof + Pedersen commitment generated in ${zk.proveMs}ms`);
  console.log(`       Commitment G1: 0x${hex(zk.commitment).slice(0, 32)}...`);

  // 5. Compliance Auditor View Key selective disclosure round-trip
  const auditorSecret = crypto.randomBytes(32).toString('hex');
  const ct = encryptForAuditor(
    {
      orderId: ok.orderId,
      domain: ok.domain,
      amountCents: ok.amountCents,
      nullifierHex: hex(ok.nullifier),
    },
    auditorSecret
  );
  const decrypted = decryptWithAuditorKey(ct, auditorSecret);
  assert.equal(decrypted.amountCents, 5000);
  assert.equal(decrypted.domain, 'wise.com');
  console.log(`[PASS] Auditor View Key decrypted selective disclosure payload: ${JSON.stringify(decrypted)}`);

  console.log('=== ALL 5 SMOKE CHECKS PASSED (exit 0) ===');
  await closeProver();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
