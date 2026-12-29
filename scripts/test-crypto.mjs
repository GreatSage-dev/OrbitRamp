import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { bn254 } from '@noble/curves/bn254';
import { createSignedReceiptFixture, verifyDkimReceipt } from '../lib/dkim.mjs';
import {
  getCircuitSetup,
  generateGroth16Proof,
  closeProver,
  encryptForAuditor,
  decryptWithAuditorKey,
  bytesToFrBigInt,
  g1ToBytes64,
  hex,
} from '../lib/bn254-prover.mjs';

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`  [PASS] ${name}`);
}

function bytes64ToG1(u8) {
  const x = BigInt('0x' + Buffer.from(u8.slice(0, 32)).toString('hex'));
  const y = BigInt('0x' + Buffer.from(u8.slice(32, 64)).toString('hex'));
  return bn254.G1.ProjectivePoint.fromAffine({ x, y });
}

function bytes128ToG2(u8) {
  const x_c1 = BigInt('0x' + Buffer.from(u8.slice(0, 32)).toString('hex'));
  const x_c0 = BigInt('0x' + Buffer.from(u8.slice(32, 64)).toString('hex'));
  const y_c1 = BigInt('0x' + Buffer.from(u8.slice(64, 96)).toString('hex'));
  const y_c0 = BigInt('0x' + Buffer.from(u8.slice(96, 128)).toString('hex'));
  return bn254.G2.ProjectivePoint.fromAffine({
    x: { c0: x_c0, c1: x_c1 },
    y: { c0: y_c0, c1: y_c1 },
  });
}

function verifyGroth16PairingLocally(vk, proof, publicInputsBigInt) {
  const A = bytes64ToG1(proof.a);
  const B = bytes128ToG2(proof.b);
  const C = bytes64ToG1(proof.c);
  const alpha = bytes64ToG1(vk.alpha);
  const beta = bytes128ToG2(vk.beta);
  const gamma = bytes128ToG2(vk.gamma);
  const delta = bytes128ToG2(vk.delta);

  let vkX = bytes64ToG1(vk.ic[0]);
  for (let i = 0; i < 5; i++) {
    const sig = BigInt(publicInputsBigInt[i]);
    if (sig !== 0n) {
      vkX = vkX.add(bytes64ToG1(vk.ic[i + 1]).multiply(sig));
    }
  }

  const p1 = bn254.pairing(A.negate(), B);
  const p2 = bn254.pairing(alpha, beta);
  const p3 = bn254.pairing(vkX, gamma);
  const p4 = bn254.pairing(C, delta);
  const prod = bn254.fields.Fp12.mul(
    bn254.fields.Fp12.mul(p1, p2),
    bn254.fields.Fp12.mul(p3, p4)
  );
  return bn254.fields.Fp12.eql(prod, bn254.fields.Fp12.ONE);
}

async function main() {
  console.log('=== OrbitRamp Cryptography, Parser & Property/Fuzz Test Suite ===');

  // Shared RSA-2048 keys for fast repeated fixture tests
  const wiseKey = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const revolutKey = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  // -------------------------------------------------------------------------
  // A. RFC 6376 DKIM Parser & RSA-2048 Verifier Tests (14 tests)
  // -------------------------------------------------------------------------
  console.log('\n[A] RFC 6376 DKIM Parser & RSA-2048 Verifier Tests');

  const wiseFix = createSignedReceiptFixture({
    provider: 'Wise',
    domain: 'wise.com',
    amountUsd: '50.00',
    orderId: 1,
    senderPrivateKeyPem: wiseKey.privateKey,
    senderPublicKeyPem: wiseKey.publicKey,
  });

  const revFix = createSignedReceiptFixture({
    provider: 'Revolut',
    domain: 'revolut.com',
    amountUsd: '18.50',
    orderId: 2,
    senderPrivateKeyPem: revolutKey.privateKey,
    senderPublicKeyPem: revolutKey.publicKey,
  });

  await test('1. Valid Wise RSA-2048 .eml verifies & extracts exact cents/orderId', async () => {
    const res = await verifyDkimReceipt(wiseFix.eml, { trustedPublicKeyPem: wiseFix.publicKeyPem });
    assert.equal(res.ok, true);
    assert.equal(res.domain, 'wise.com');
    assert.equal(res.amountCents, 5000);
    assert.equal(res.orderId, 1);
    assert.equal(res.nullifier.length, 32);
  });

  await test('2. Valid Revolut RSA-2048 .eml verifies & extracts exact cents/orderId', async () => {
    const res = await verifyDkimReceipt(revFix.eml, { trustedPublicKeyPem: revFix.publicKeyPem });
    assert.equal(res.ok, true);
    assert.equal(res.domain, 'revolut.com');
    assert.equal(res.amountCents, 1850);
    assert.equal(res.orderId, 2);
  });

  await test('3. Smallest cent amount ($0.01) & large amount ($12345.67) parse accurately', async () => {
    const f1 = createSignedReceiptFixture({
      amountUsd: '0.01',
      orderId: 9,
      senderPrivateKeyPem: wiseKey.privateKey,
      senderPublicKeyPem: wiseKey.publicKey,
    });
    const f2 = createSignedReceiptFixture({
      amountUsd: '12345.67',
      orderId: 42,
      senderPrivateKeyPem: wiseKey.privateKey,
      senderPublicKeyPem: wiseKey.publicKey,
    });
    const r1 = await verifyDkimReceipt(f1.eml, { trustedPublicKeyPem: wiseKey.publicKey });
    const r2 = await verifyDkimReceipt(f2.eml, { trustedPublicKeyPem: wiseKey.publicKey });
    assert.equal(r1.amountCents, 1);
    assert.equal(r2.amountCents, 1234567);
    assert.equal(r2.orderId, 42);
  });

  await test('4. Unix LF-only line endings normalize to CRLF and still verify', async () => {
    const lfEml = wiseFix.eml.replace(/\r\n/g, '\n');
    const res = await verifyDkimReceipt(lfEml, { trustedPublicKeyPem: wiseFix.publicKeyPem });
    assert.equal(res.ok, true);
    assert.equal(res.amountCents, 5000);
  });

  await test('5. Rejects malformed .eml with no header/body separator', async () => {
    const res = await verifyDkimReceipt('From: noreply@wise.com\r\nSubject: Hi');
    assert.equal(res.ok, false);
    assert.match(res.reason, /header\/body separator/i);
  });

  await test('6. Rejects .eml missing DKIM-Signature header', async () => {
    const res = await verifyDkimReceipt('From: a@wise.com\r\n\r\nAmount: $50.00 USD');
    assert.equal(res.ok, false);
    assert.match(res.reason, /Missing DKIM-Signature/i);
  });

  await test('7. Rejects incomplete DKIM-Signature tags (missing bh or b)', async () => {
    const res = await verifyDkimReceipt('DKIM-Signature: v=1; d=wise.com; s=s1\r\n\r\nAmount: $50.00 USD');
    assert.equal(res.ok, false);
    assert.match(res.reason, /Incomplete DKIM-Signature/i);
  });

  await test('8. Rejects 1-byte amount tamper ($50.00 -> $50.01) via body hash check', async () => {
    const tampered = wiseFix.eml.replace('Amount: $50.00', 'Amount: $50.01');
    const res = await verifyDkimReceipt(tampered, { trustedPublicKeyPem: wiseFix.publicKeyPem });
    assert.equal(res.ok, false);
    assert.match(res.reason, /body hash mismatch/i);
  });

  await test('9. Rejects 1-byte Order-ID tamper (1 -> 2) via body hash check', async () => {
    const tampered = wiseFix.eml.replace('Order-ID: 1', 'Order-ID: 2');
    const res = await verifyDkimReceipt(tampered, { trustedPublicKeyPem: wiseFix.publicKeyPem });
    assert.equal(res.ok, false);
    assert.match(res.reason, /body hash mismatch/i);
  });

  await test('10. Rejects tampered From header via RSA-2048 signature verification', async () => {
    const tampered = wiseFix.eml.replace('From: noreply@wise.com', 'From: admin@wise.com');
    const res = await verifyDkimReceipt(tampered, { trustedPublicKeyPem: wiseFix.publicKeyPem });
    assert.equal(res.ok, false);
    assert.match(res.reason, /RSA-2048 DKIM signature/i);
  });

  await test('11. Rejects tampered Subject header via RSA-2048 signature verification', async () => {
    const tampered = wiseFix.eml.replace('Subject: Wise transfer', 'Subject: Fake transfer');
    const res = await verifyDkimReceipt(tampered, { trustedPublicKeyPem: wiseFix.publicKeyPem });
    assert.equal(res.ok, false);
    assert.match(res.reason, /RSA-2048 DKIM signature/i);
  });

  await test('12. Rejects mismatched RSA public key (Revolut key used on Wise receipt)', async () => {
    const res = await verifyDkimReceipt(wiseFix.eml, { trustedPublicKeyPem: revolutKey.publicKey });
    assert.equal(res.ok, false);
    assert.match(res.reason, /RSA-2048 DKIM signature/i);
  });

  await test('13. Rejects corrupted base64 signature bytes', async () => {
    const corrupted = wiseFix.eml.replace(/b=([A-Za-z0-9+/=]{10})/, 'b=AAAAAAAAAA');
    const res = await verifyDkimReceipt(corrupted, { trustedPublicKeyPem: wiseFix.publicKeyPem });
    assert.equal(res.ok, false);
  });

  await test('14. Rejects missing trusted key when live DNS lookup is disabled', async () => {
    const res = await verifyDkimReceipt(wiseFix.eml, { trustedPublicKeyPem: null, lookupLiveDns: false });
    assert.equal(res.ok, false);
    assert.match(res.reason, /No RSA public key/i);
  });

  // -------------------------------------------------------------------------
  // B. BN254 Groth16 Prover & Independent Pairing Soundness Tests (8 tests)
  // -------------------------------------------------------------------------
  console.log('\n[B] BN254 Groth16 Prover & Pairing Soundness Tests');

  const setup = getCircuitSetup();
  const dkimOk = await verifyDkimReceipt(wiseFix.eml, { trustedPublicKeyPem: wiseFix.publicKeyPem });
  const recipient = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';

  const zk1 = await generateGroth16Proof({
    domainKeyHashBytes: dkimOk.keyHash,
    amountCents: dkimOk.amountCents,
    orderId: 1,
    nullifierBytes: dkimOk.nullifier,
    recipientStr: recipient,
  });

  await test('15. Proof & VK byte layouts match Soroban CAP-0074 (G1=64B, G2=128B, 5 signals)', () => {
    assert.equal(zk1.proof.a.length, 64);
    assert.equal(zk1.proof.b.length, 128);
    assert.equal(zk1.proof.c.length, 64);
    assert.equal(zk1.publicInputs.length, 5);
    assert.equal(zk1.commitment.length, 64);
    assert.equal(setup.vk.ic.length, 6);
  });

  await test('16. Honest Groth16 proof satisfies independent BN254 pairing equation == Fp12.ONE', () => {
    assert.equal(verifyGroth16PairingLocally(setup.vk, zk1.proof, zk1.publicInputsBigInt), true);
  });

  await test('17. Soundness: mutating public input amountCents (+1) breaks BN254 pairing', () => {
    const mutated = [...zk1.publicInputsBigInt];
    mutated[1] = (BigInt(mutated[1]) + 1n).toString();
    assert.equal(verifyGroth16PairingLocally(setup.vk, zk1.proof, mutated), false);
  });

  await test('18. Soundness: mutating public input orderId (+1) breaks BN254 pairing', () => {
    const mutated = [...zk1.publicInputsBigInt];
    mutated[2] = (BigInt(mutated[2]) + 1n).toString();
    assert.equal(verifyGroth16PairingLocally(setup.vk, zk1.proof, mutated), false);
  });

  await test('19. Soundness: mutating public input nullifier breaks BN254 pairing', () => {
    const mutated = [...zk1.publicInputsBigInt];
    mutated[3] = (BigInt(mutated[3]) + 1n).toString();
    assert.equal(verifyGroth16PairingLocally(setup.vk, zk1.proof, mutated), false);
  });

  await test('20. Soundness: mutating proof.a (+G1) breaks BN254 pairing', () => {
    const badA = g1ToBytes64(bytes64ToG1(zk1.proof.a).add(bn254.G1.ProjectivePoint.BASE));
    assert.equal(
      verifyGroth16PairingLocally(setup.vk, { ...zk1.proof, a: badA }, zk1.publicInputsBigInt),
      false
    );
  });

  await test('21. Soundness: mutating proof.c (+G1) breaks BN254 pairing', () => {
    const badC = g1ToBytes64(bytes64ToG1(zk1.proof.c).add(bn254.G1.ProjectivePoint.BASE));
    assert.equal(
      verifyGroth16PairingLocally(setup.vk, { ...zk1.proof, c: badC }, zk1.publicInputsBigInt),
      false
    );
  });

  await test('22. Zero-knowledge randomization: two proofs for same receipt have distinct A/C/commitment', async () => {
    const zk2 = await generateGroth16Proof({
      domainKeyHashBytes: dkimOk.keyHash,
      amountCents: dkimOk.amountCents,
      orderId: 1,
      nullifierBytes: dkimOk.nullifier,
      recipientStr: recipient,
    });
    assert.notEqual(hex(zk1.proof.a), hex(zk2.proof.a));
    assert.notEqual(hex(zk1.proof.c), hex(zk2.proof.c));
    assert.notEqual(hex(zk1.commitment), hex(zk2.commitment));
    assert.equal(verifyGroth16PairingLocally(setup.vk, zk2.proof, zk2.publicInputsBigInt), true);
  });

  // -------------------------------------------------------------------------
  // C. Pedersen Commitment Homomorphism & Property/Fuzz Tests (7 tests)
  // -------------------------------------------------------------------------
  console.log('\n[C] Pedersen Commitment Homomorphism & Property/Fuzz Tests');

  const G = bn254.G1.ProjectivePoint.BASE;
  const H = G.multiply(setup.pedersenHScalar);
  const FR = bn254.fields.Fr.ORDER;

  const commit = (v, r) => G.multiply(v).add(H.multiply(r));

  await test('23. Property fuzz (25 random pairs): Commit(v1,r1) + Commit(v2,r2) == Commit(v1+v2, r1+r2)', () => {
    for (let i = 0; i < 25; i++) {
      const v1 = BigInt(1 + (crypto.randomBytes(2).readUInt16BE(0) % 50000));
      const v2 = BigInt(1 + (crypto.randomBytes(2).readUInt16BE(0) % 50000));
      const r1 = (bytesToFrBigInt(crypto.randomBytes(31)) % (FR - 2n)) + 1n;
      const r2 = (bytesToFrBigInt(crypto.randomBytes(31)) % (FR - 2n)) + 1n;
      const lhs = commit(v1, r1).add(commit(v2, r2));
      const rhs = commit((v1 + v2) % FR, (r1 + r2) % FR);
      assert.equal(lhs.equals(rhs), true, `Homomorphism failed on iteration ${i}`);
    }
  });

  await test('24. Homomorphic subtraction: Commit(v1+v2, r1+r2) - Commit(v2, r2) == Commit(v1, r1)', () => {
    const c1 = commit(4500n, 11111n);
    const c2 = commit(2300n, 22222n);
    const diff = c1.add(c2).subtract(c2);
    assert.equal(diff.equals(c1), true);
  });

  await test('25. Binding: Commit(v, r) != Commit(v + 1, r)', () => {
    assert.equal(commit(5000n, 999n).equals(commit(5001n, 999n)), false);
  });

  await test('26. Hiding: Commit(v, r1) != Commit(v, r2) for r1 != r2', () => {
    assert.equal(commit(5000n, 999n).equals(commit(5000n, 1000n)), false);
  });

  await test('27. Prover commitment matches independent Commit(amountCents, blinding) point', async () => {
    const p = await generateGroth16Proof({
      domainKeyHashBytes: dkimOk.keyHash,
      amountCents: 7777,
      orderId: 1,
      nullifierBytes: dkimOk.nullifier,
      recipientStr: recipient,
      blindingScalar: 123456789n,
    });
    const expected = g1ToBytes64(commit(7777n, 123456789n));
    assert.equal(hex(p.commitment), hex(expected));
  });

  await test('28. Nullifier determinism: identical receipt -> identical nullifier; fresh receipt -> distinct nullifier', async () => {
    const a = await verifyDkimReceipt(wiseFix.eml, { trustedPublicKeyPem: wiseFix.publicKeyPem });
    const b = await verifyDkimReceipt(wiseFix.eml, { trustedPublicKeyPem: wiseFix.publicKeyPem });
    assert.equal(hex(a.nullifier), hex(b.nullifier));
    const c = await verifyDkimReceipt(revFix.eml, { trustedPublicKeyPem: revFix.publicKeyPem });
    assert.notEqual(hex(a.nullifier), hex(c.nullifier));
  });

  await test('29. bytesToFrBigInt always reduces strictly below BN254 Fr modulus', () => {
    const maxBytes = new Uint8Array(32).fill(0xff);
    const reduced = bytesToFrBigInt(maxBytes);
    assert.ok(reduced >= 0n && reduced < FR);
  });

  // -------------------------------------------------------------------------
  // D. AES-256-GCM Compliance Auditor View Key Tests (6 tests)
  // -------------------------------------------------------------------------
  console.log('\n[D] AES-256-GCM Compliance Auditor View Key Tests');

  const auditorKey = crypto.randomBytes(32).toString('hex');
  const wrongKey = crypto.randomBytes(32).toString('hex');
  const samplePayload = {
    orderId: 1,
    domain: 'wise.com',
    amountCents: 5000,
    recipient,
    nullifierHex: hex(dkimOk.nullifier),
  };

  await test('30. Encrypt & decrypt round-trip preserves exact JSON payload', () => {
    const ct = encryptForAuditor(samplePayload, auditorKey);
    const pt = decryptWithAuditorKey(ct, auditorKey);
    assert.deepEqual(pt, samplePayload);
  });

  await test('31. IND-CPA non-determinism: encrypting same payload twice produces different IVs & ciphertexts', () => {
    const ct1 = encryptForAuditor(samplePayload, auditorKey);
    const ct2 = encryptForAuditor(samplePayload, auditorKey);
    assert.notEqual(ct1.subarray(0, 12).toString('hex'), ct2.subarray(0, 12).toString('hex'));
    assert.notEqual(ct1.toString('hex'), ct2.toString('hex'));
  });

  await test('32. Wrong auditor secret key fails authentication tag check', () => {
    const ct = encryptForAuditor(samplePayload, auditorKey);
    assert.throws(() => decryptWithAuditorKey(ct, wrongKey));
  });

  await test('33. 1-byte tamper in IV fails GCM decryption', () => {
    const ct = Buffer.from(encryptForAuditor(samplePayload, auditorKey));
    ct[0] ^= 0x01;
    assert.throws(() => decryptWithAuditorKey(ct, auditorKey));
  });

  await test('34. 1-byte tamper in auth tag fails GCM decryption', () => {
    const ct = Buffer.from(encryptForAuditor(samplePayload, auditorKey));
    ct[15] ^= 0x80;
    assert.throws(() => decryptWithAuditorKey(ct, auditorKey));
  });

  await test('35. 1-byte tamper in ciphertext body fails GCM decryption', () => {
    const ct = Buffer.from(encryptForAuditor(samplePayload, auditorKey));
    ct[ct.length - 1] ^= 0x01;
    assert.throws(() => decryptWithAuditorKey(ct, auditorKey));
  });

  console.log(`\n=== ALL ${passed} CRYPTO, PARSER & PROPERTY/FUZZ TESTS PASSED (exit 0) ===`);
  await closeProver();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
