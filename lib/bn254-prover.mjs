import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import * as snarkjs from 'snarkjs';
import { bn254 } from '@noble/curves/bn254';
import { sha256 } from '@noble/hashes/sha256';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const FR_MOD = bn254.fields.Fr.ORDER;
const WASM_PATH = path.join(ROOT_DIR, 'circuits/build/orbitramp_claim_js/orbitramp_claim.wasm');
const ZKEY_PATH = path.join(ROOT_DIR, 'circuits/build/orbitramp_claim.zkey');
const VK_PATH = path.join(ROOT_DIR, 'circuits/build/verification_key.json');
const MIMC_CONSTS = [11n, 29n, 53n, 97n, 193n, 389n, 769n, 1543n];
const PEDERSEN_H_SCALAR = 9137n;

export function toBe32(n) {
  let v = ((BigInt(n) % FR_MOD) + FR_MOD) % FR_MOD;
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function toBe32Field(n) {
  let v = BigInt(n);
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function bytesToFrBigInt(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v % FR_MOD;
}

export function g1ToBytes64(point) {
  const affine = point.toAffine();
  const out = new Uint8Array(64);
  out.set(toBe32Field(affine.x), 0);
  out.set(toBe32Field(affine.y), 32);
  return out;
}

function snarkG1ToBytes64(pt) {
  const out = new Uint8Array(64);
  out.set(toBe32Field(pt[0]), 0);
  out.set(toBe32Field(pt[1]), 32);
  return out;
}

function snarkG2ToBytes128(pt) {
  // Soroban CAP-0074 G2 affine encoding: (x_c1 [im], x_c0 [re], y_c1 [im], y_c0 [re])
  // snarkjs outputs [[x_c0, x_c1], [y_c0, y_c1], ["1", "0"]]
  const out = new Uint8Array(128);
  out.set(toBe32Field(pt[0][1]), 0);
  out.set(toBe32Field(pt[0][0]), 32);
  out.set(toBe32Field(pt[1][1]), 64);
  out.set(toBe32Field(pt[1][0]), 96);
  return out;
}

function modPow(base, exp, mod) {
  let res = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return res;
}

function computeMimcNullifier(sigPreimage, domainKeyHash, orderId) {
  const key = (domainKeyHash + orderId * 65537n) % FR_MOD;
  let x = sigPreimage % FR_MOD;
  for (const c of MIMC_CONSTS) {
    const t = (x + key + c) % FR_MOD;
    x = (((t * t) % FR_MOD) * t) % FR_MOD;
  }
  return x;
}

export function hex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

let cachedSetup = null;

/**
 * Loads the compiled Circom BN254 Groth16 VerificationKey from circuits/build/verification_key.json
 * encoded for Soroban CAP-0074 / CAP-0080 pairing_check.
 * shortcut: full 1.5M-constraint in-circuit RSA-2048 exponentiation stays in lib/dkim.mjs;
 * upgrade by swapping circuits/build/* with @zk-email/circuits artifacts (same 5-input VK ABI).
 */
export function getCircuitSetup() {
  if (cachedSetup) return cachedSetup;
  const rawVk = JSON.parse(fs.readFileSync(VK_PATH, 'utf8'));
  const G1 = bn254.G1.ProjectivePoint.BASE;
  const pedersenH = G1.multiply(PEDERSEN_H_SCALAR);

  cachedSetup = {
    pedersenHScalar: PEDERSEN_H_SCALAR,
    rawVk,
    vk: {
      alpha: snarkG1ToBytes64(rawVk.vk_alpha_1),
      beta: snarkG2ToBytes128(rawVk.vk_beta_2),
      gamma: snarkG2ToBytes128(rawVk.vk_gamma_2),
      delta: snarkG2ToBytes128(rawVk.vk_delta_2),
      ic: rawVk.IC.map(snarkG1ToBytes64),
    },
    pedersenG: g1ToBytes64(G1),
    pedersenH: g1ToBytes64(pedersenH),
  };
  return cachedSetup;
}

/**
 * Generates a real BN254 Groth16 proof via snarkjs over circuits/orbitramp_claim.circom
 * (32-bit amount range check, non-zero proof, 8-round MiMC nullifier preimage, recipient/blinding bind)
 * plus a homomorphic BN254 Pedersen commitment C = amountCents * G + blinding * H.
 */
export async function generateGroth16Proof({
  domainKeyHashBytes,
  amountCents,
  orderId,
  nullifierBytes,
  recipientStr,
  blindingScalar,
}) {
  const t0 = performance.now();
  const G1 = bn254.G1.ProjectivePoint.BASE;

  const s0 = bytesToFrBigInt(domainKeyHashBytes);
  const s1 = BigInt(amountCents);
  const s2 = BigInt(orderId);
  const sigPreimage = bytesToFrBigInt(nullifierBytes);
  const s3 = computeMimcNullifier(sigPreimage, s0, s2);
  const s4 = bytesToFrBigInt(sha256(new TextEncoder().encode(recipientStr)));

  const rBlind =
    blindingScalar !== undefined
      ? BigInt(blindingScalar)
      : (bytesToFrBigInt(crypto.randomBytes(31)) % (FR_MOD - 2n)) + 1n;

  const amountInv = modPow(s1, FR_MOD - 2n, FR_MOD);

  const witness = {
    domainKeyHash: s0.toString(),
    amountCents: s1.toString(),
    orderId: s2.toString(),
    nullifier: s3.toString(),
    recipientHash: s4.toString(),
    sigPreimage: sigPreimage.toString(),
    amountInv: amountInv.toString(),
    blinding: rBlind.toString(),
  };

  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    witness,
    WASM_PATH,
    ZKEY_PATH
  );

  const commitmentScalar = (s1 + rBlind * PEDERSEN_H_SCALAR) % FR_MOD;
  const commitmentPoint = G1.multiply(commitmentScalar);
  const proveMs = Math.round((performance.now() - t0) * 10) / 10;

  return {
    proveMs,
    proof: {
      a: snarkG1ToBytes64(proof.pi_a),
      b: snarkG2ToBytes128(proof.pi_b),
      c: snarkG1ToBytes64(proof.pi_c),
    },
    publicInputs: publicSignals.map((s) => toBe32(BigInt(s))),
    publicInputsBigInt: publicSignals,
    blindingFr: toBe32(rBlind),
    blindingBigInt: rBlind.toString(),
    commitment: g1ToBytes64(commitmentPoint),
  };
}

export async function closeProver() {
  if (globalThis.curve_bn128?.terminate) {
    await globalThis.curve_bn128.terminate();
  }
}

export function encryptForAuditor(payloadObj, auditorSecretHex) {
  const key = Buffer.from(sha256(Buffer.from(auditorSecretHex, 'hex')));
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, enc]);
}

export function decryptWithAuditorKey(ciphertextBuf, auditorSecretHex) {
  const buf = Buffer.isBuffer(ciphertextBuf)
    ? ciphertextBuf
    : Buffer.from(ciphertextBuf, 'hex');
  const key = Buffer.from(sha256(Buffer.from(auditorSecretHex, 'hex')));
  const iv = buf.subarray(0, 12);
  const tag = buf.subarray(12, 28);
  const enc = buf.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const dec = Buffer.concat([decipher.update(enc), decipher.final()]);
  return JSON.parse(dec.toString('utf8'));
}
