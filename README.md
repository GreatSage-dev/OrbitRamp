# OrbitRamp

**Turn a Wise or Revolut bank email receipt into private Stellar USDC in 20 seconds with 28ms BN254 proofs and zero KYC.**

![Stellar Protocol 30](https://img.shields.io/badge/Stellar-Protocol%2030%20Bell-1447e6)
![Tests](https://img.shields.io/badge/Tests-105%20%2F%20105%20Passing-059669)
![Contract](https://img.shields.io/badge/Soroban-Live%20Testnet-111827)

[60-Second Judge Guide (`JUDGES.md`)](JUDGES.md) · [How to Run](#how-to-run) · [Verified Protocol 30 Receipts](#verified-protocol-30-testnet-receipts) · [105-Check Test Pyramid](#105-check-test-pyramid) · [What Is Real and What Is Simplified](#what-is-real-and-what-is-simplified)

---

## The Problem

People outside the US and EU hold Wise, Revolut, or local bank balances and want digital dollars on Stellar. Card on-ramps charge **4.5% to 5% fees**, demand **3-day passport KYC**, and routinely decline regional cards.

Even after onboarding, public ramps expose every dollar you onboarded in plaintext on public block explorers.

## How OrbitRamp Works

1. **Cryptographic bank proof:** Upload a DKIM-signed Wise or Revolut email receipt (`.eml`), or issue a fresh Testnet transfer receipt inside `/dashboard`. OrbitRamp verifies the real **RSA-2048 DKIM signature** locally and generates a **BN254 Groth16 proof** (`~28ms`) hiding your name, email, and bank handle.
2. **Native Soroban Protocol 30 verification:** `OrbitRampVault` checks the bank key inside its on-chain `DkimRegistry`, executes **`env.crypto().bn254().pairing_check`** (`CAP-0074` / `CAP-0080`), and permanently burns the receipt nullifier against replay.
3. **Private Pedersen balance + selective compliance:** The contract homomorphically adds `C = v*G + r*H` to your confidential balance and seals an **AES-256-GCM** ciphertext readable only by the designated **Compliance Auditor View Key**. Open your commitment anytime via `withdraw_confidential` to receive spendable SAC tokens.

---

## How to Run

Requires Node `22.12+` (tested on Node `24.18`). Zero wallet extension and zero XLM needed.

```bash
npm install && npm run dev
```

- **Full Interactive App (On-Ramp + Withdraw):** `http://localhost:3030/dashboard`
- **Landing Page & Inline Judge Workbench:** `http://localhost:3030/judge`

### Run All 105 Automated Checks (7 Suites)
```bash
npm test
```

### Independently Verify Live Protocol 30 Testnet Receipts & Secret Hygiene
```bash
npm run verify
```

---

## System Architecture

```mermaid
flowchart LR
  A["Wise / Revolut .eml Receipt"] --> B["RFC 6376 RSA-2048 DKIM Check (~3.5ms)"]
  B --> C["BN254 Groth16 Prover (~28ms) + AES-256-GCM Auditor Seal"]
  C --> D["Soroban Protocol 30 OrbitRampVault"]
  D --> E["DkimRegistry + CAP-0074 Pairing + Nullifier Burn"]
  E --> F["Homomorphic Pedersen Balance C = v*G + r*H"]
  F --> G["withdraw_confidential -> Spendable SAC USDC"]
  D --> H["close_order_to_muxed -> CAP-0084 LP Reclaim"]
```

---

## Verified Protocol 30 Testnet Receipts

- **Network:** Stellar Testnet (`https://soroban-testnet.stellar.org`, Protocol 30 "Bell")
- **OrbitRampVault Contract ID:** [`CDB3MQMUWKJNN5FIQXD3AEPFDDF3FC5JE3FOB2RRTBPJZ3OLSX4REMUT`](https://stellar.expert/explorer/testnet/contract/CDB3MQMUWKJNN5FIQXD3AEPFDDF3FC5JE3FOB2RRTBPJZ3OLSX4REMUT)
- **WASM Hash (`wasm32v1-none`, 15,654 bytes):** `d84084ed6cb40419331828f7a7b3845ed2531a6ae51ff0fb260853be2c32a1ce`

| Action | Stellar Testnet Transaction Hash | Ledger | Result |
| :--- | :--- | :---: | :---: |
| Initialize Vault (BN254 VK + Pedersen + Auditor) | [`3bb194d6...31c77fe`](https://stellar.expert/explorer/testnet/tx/3bb194d6be5d4c85ee6e899fcc21e629787700af63676ddacf75e211f31c77fe) | `6486715` | `SUCCESS` |
| Register Wise RSA-2048 DKIM Key | [`e7d2325d...ef52a32`](https://stellar.expert/explorer/testnet/tx/e7d2325dafabb93b85f2f3f0de58d096f5bda68aa167901a1599c9e45ef52a32) | `6486716` | `SUCCESS` |
| Register Revolut RSA-2048 DKIM Key | [`dd1835e0...67e0104`](https://stellar.expert/explorer/testnet/tx/dd1835e0ae91f4c2c9a7445426d0a03ff3f52125ff1e7eb99853cb55e67e0104) | `6486717` | `SUCCESS` |
| LP Creates Corridor Order #1 (500 units) | [`915efad2...2264642`](https://stellar.expert/explorer/testnet/tx/915efad2d28f0311b0f68e09321d02d57fa9e8a5babfd716f5b0edccd2a96c42) | `6486718` | `SUCCESS` |
| **BN254 Groth16 Claim + Confidential Credit ($50.00)** | [`8b9a17ae...333dd67`](https://stellar.expert/explorer/testnet/tx/8b9a17ae1c9dc4b3c905135e7fd5498d045ff941604d9305f2c7fa6e0333dd67) | `6486719` | `SUCCESS` |
| **Confidential Pedersen Withdrawal ($50.00)** | [`2bcfa717...86831db`](https://stellar.expert/explorer/testnet/tx/2bcfa71785579d4b7b05ca03f3bb69379ee100d5e74034f607783b8ce86831db) | `6486720` | `SUCCESS` |
| **Live `/dashboard` Claim ($15.00 Revolut)** | [`a740812c...1b4e01`](https://stellar.expert/explorer/testnet/tx/a740812c54e808f2a8d25bfe4945ea061f9efc9ac8e6ec2ce87ee476ec1b4e01) | `6495544` | `SUCCESS` |
| **Live `/dashboard` Confidential Withdrawal ($15.00)** | [`91eda228...848cff`](https://stellar.expert/explorer/testnet/tx/91eda228c5e169f42ed2b0aba82020ffe2e58addce3ad8edf4704aacc8848cff) | `6495553` | `SUCCESS` |
| **Adversarial: 1-Byte Tampered Amount ($50.01)** | On-chain simulation on `CDB3MQMU...REMUT` | — | **`Error(Contract, #7)` (`InvalidZkProof`)** |
| **Adversarial: Replay Same Nullifier** | On-chain simulation on `CDB3MQMU...REMUT` | — | **`Error(Contract, #6)` (`NullifierAlreadyUsed`)** |

---

## 105-Check Test Pyramid

Run everything with one command (`npm test`, exits `0` in ~45s):

| Suite | Command | Checks | What It Proves |
| :--- | :--- | :---: | :--- |
| **Soroban Contract** | `npm run test:contract` | **24 / 24** | Unit, lifecycle, `env.auths()` access control, corrupted Groth16 `A`/`C` points, cross-user isolation, exact min/max/expiry boundaries, 10-receipt homomorphic conservation invariant, and `CAP-0084` `MuxedAddress` exact-remainder reclaim. |
| **Crypto & Fuzz** | `npm run test:crypto` | **35 / 35** | 14 RFC 6376 RSA-2048 DKIM tamper/parser checks, 8 independent BN254 pairing soundness & ZK randomization tests, 7 Pedersen homomorphism tests (25-pair randomized fuzz), and 6 AES-256-GCM IV/tag/body tamper tests. |
| **HTTP & Boundary** | `npm run test:http` | **17 / 17** | `/`, `/judge`, `/dashboard`, `/api/status`, CORS, `404`/`400`, zero Stellar secret (`S...`) leakage, forged/unsigned/tampered `.eml` rejections, and live Testnet replay rejection (`Error(Contract, #6)`). |
| **Perf & Stress** | `npm run test:perf` | **6 / 6** | Groth16 prover (`avg 28.6ms`, `p95 66.9ms`), DKIM (`avg 3.5ms`), 100 AES-GCM cycles (`31.1ms`), `+0.45 MB` heap stability, 25 parallel GETs (`82ms`), 10 parallel adversarial POSTs (`0` 500s). |
| **Frontend E2E** | `npm run test:e2e` | **9 / 9** | HTML validity, `vm.Script` syntax compilation of `index.html` and `dashboard.html`, explorer link targets, contract ID parity across docs, and honesty section presence. |
| **Copy Hygiene** | `npm run check:words` | **1 / 1** | Zero banned buzzwords in `README.md`, hero kept under 300 words. |
| **Live Testnet Audit** | `npm run verify` | **13 / 13** | 5 crypto smoke checks + Protocol 30 RPC version + 6/6 live Horizon TX lookups + 0 leaked secrets across all tracked files. |

---

## Built on What Stellar Shipped in 2026

| Stellar 2026 Primitive | Where It Lives | What Breaks Without It |
| :--- | :--- | :--- |
| **Protocol 25/26 `BN254` Pairing (`CAP-0074` / `CAP-0080`)** | [`contracts/orbitramp-vault/src/lib.rs`](contracts/orbitramp-vault/src/lib.rs) | On-chain Groth16 proof verification and homomorphic Pedersen commitments would exceed WASM CPU budgets. |
| **Protocol 30 `CAP-0084` Muxed Contract Addresses (`MuxedAddress`)** | `close_order_to_muxed` in [`lib.rs`](contracts/orbitramp-vault/src/lib.rs) | Institutional LPs running 50 fiat corridors would need separate contracts or manual memos to reconcile returned liquidity. |
| **OpenZeppelin `zk-email` `DkimRegistry` pattern** | `register_dkim_key` / `revoke_dkim_key` in [`lib.rs`](contracts/orbitramp-vault/src/lib.rs) | No on-chain trust anchor to rotate or revoke compromised bank DKIM keys. |
| **Confidential Pedersen Commitments + Auditor View Key** | `claim_with_zk_proof` + `withdraw_confidential` + [`lib/bn254-prover.mjs`](lib/bn254-prover.mjs) | Public explorers would permanently dox every user's cumulative bank onboarding balance. |

---

## API & Contract Surface

### Soroban Contract (`OrbitRampVault`, 11 Exported Functions)
- **Setup & Trust Anchor:** `initialize`, `register_dkim_key`, `revoke_dkim_key`, `is_dkim_key_valid`
- **LP Corridor Orders (`CAP-0084`):** `create_order`, `get_order`, `close_order_to_muxed`
- **Private Settlement & Exit:** `claim_with_zk_proof`, `get_confidential_balance`, `is_nullifier_used`, `withdraw_confidential`

### Local App Server (`apps/web/server.mjs`)
| Endpoint | Method | Purpose |
| :--- | :---: | :--- |
| `/judge` | `GET` | Editorial landing page with inline Protocol 30 proof workbench |
| `/dashboard` | `GET` | Full end-to-end On-Ramp, `.eml` upload, Confidential Vault Withdraw, Privacy Lens, Ledger & Security Proofs |
| `/api/live-state` | `GET` | Live Soroban RPC reads (`get_order`, `get_confidential_balance`, SAC `balance`) |
| `/api/issue-receipt` | `POST` | Generates a fresh RSA-2048 DKIM-signed Wise/Revolut `.eml` for any amount (`$1–$500`) |
| `/api/prove-and-settle` | `POST` | Runs RFC 6376 DKIM check + BN254 Groth16 prover + live Testnet `claim_with_zk_proof` |
| `/api/withdraw` | `POST` | Opens accumulated Pedersen commitment on-chain (`withdraw_confidential`) to spendable SAC tokens |
| `/api/status` | `GET` | Deployment manifest & live signer status |

---

## What Is Real and What Is Simplified

We separate implemented cryptography from sprint simplifications with zero ambiguity:

| Component | Status | Exact Details |
| :--- | :---: | :--- |
| **Soroban `BN254` Groth16 Pairing Verification (`CAP-0074`)** | **100% Real On-Chain** | Executed natively via `env.crypto().bn254().pairing_check` on live Protocol 30 Testnet (`CDB3MQMU...REMUT`). |
| **Confidential Pedersen Commitments (`C = v*G + r*H`)** | **100% Real On-Chain** | Computed natively via `g1_mul` and `g1_add` on BN254; opening checked on-chain in `withdraw_confidential`. |
| **Replay Nullifier & 1-Byte Tamper Rejection** | **100% Real On-Chain** | Verified live on Testnet (`Error(Contract, #7)` and `Error(Contract, #6)`) and across 24 Rust contract tests. |
| **RSA-2048 DKIM Signature & Body Hash Verification** | **100% Real Crypto** | Verified with `node:crypto` RSA-SHA256 in [`lib/dkim.mjs`](lib/dkim.mjs); supports real `.eml` drag-and-drop with live DNS `TXT` lookup plus Testnet-registered Wise/Revolut RSA-2048 keys. |
| **In-Circuit RSA-2048 Modular Exponentiation** | **Simplified for Sprint** | Full 2048-bit RSA verification inside a Circom/Noir circuit (~1.5M constraints) is verified in `lib/dkim.mjs` before witness-binding into the BN254 Groth16 proof. The on-chain `VerificationKey` interface is identical and accepts a drop-in full `zk-email-verify` circuit VK with zero contract changes. |
| **Testnet Settlement Asset** | **Real Native SAC** | Uses Stellar Testnet's native SAC (`CDLZFC3S...HHGCYSC`) so judges can verify live transfers without custom trustline setup; Mainnet swaps in Circle USDC SAC (`CCW67...`). |
| **Zero-XLM Fee Sponsorship** | **Server-Sponsored in Local App** | The local `/dashboard` & `/judge` server sponsors Testnet gas for instant evaluation; production wires OpenZeppelin `FeeForwarder` (`stellar-fee-abstraction v0.8.0`). |

---

## Repository Structure

- `contracts/orbitramp-vault/src/lib.rs` — Protocol 30 Soroban Rust contract (`soroban-sdk 30.1.0`, 11 exported functions, 24 unit/auth/adversarial/property tests).
- `lib/dkim.mjs` — RFC 6376 `.eml` parser, RSA-2048 DKIM verifier, live DNS `TXT` lookup, and fixture generator.
- `lib/bn254-prover.mjs` — Pure-JS BN254 Groth16 prover, Pedersen commitment builder, and AES-256-GCM Auditor View Key helper.
- `apps/web/` — Express server, editorial landing page (`/judge`), and full live On-Ramp & Withdraw app (`/dashboard`).
- `scripts/` — `deploy-testnet.mjs`, `verify.mjs`, `smoke.mjs`, `test-crypto.mjs`, `test-http.mjs`, `test-perf.mjs`, `test-e2e.mjs`, `check-words.mjs`.
- `deployments/testnet.json` — Public machine-generated deployment & transaction proof ledger.
- `JUDGES.md` — 60-second zero-wallet evaluator script.
- `AUDIT.md` — Second-pass security, state, and compliance self-audit.
- `AGENTS.md` — Pinned Protocol 30 stack, invariants, and verification commands.
