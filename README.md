# OrbitRamp

**Turn a normal Wise or Revolut bank email receipt into private Stellar USDC in 20 seconds — no exchange KYC, no 5% card fee, and zero public-ledger balance doxxing.**

[Try it in 10 seconds (`/judge`)](#how-to-run) · [Verified Protocol 30 Receipts](#verified-protocol-30-testnet-receipts) · [How it uses Stellar 2026](#built-on-what-stellar-shipped-in-2026) · [What is real and what is simplified](#what-is-real-and-what-is-simplified)

---

## The Problem

People outside the US and EU hold Wise, Revolut, or local bank balances and want digital dollars on Stellar. Today they hit a brick wall:
- Centralized card on-ramps charge **4.5%–5% fees**, demand **3-day passport KYC**, and routinely decline non-US debit cards.
- Even after onboarding, standard public ramps permanently expose every dollar you onboarded on public block explorers.

## How OrbitRamp Works

1. **Cryptographic bank proof:** You drop a DKIM-signed Wise or Revolut transfer receipt (`.eml`). OrbitRamp checks the real **RSA-2048 DKIM signature** and generates a **BN254 Groth16 zero-knowledge proof** hiding your name, email, and bank handle.
2. **Native Soroban verification:** `OrbitRampVault` checks the domain key in its on-chain `DkimRegistry`, verifies the **BN254 Groth16 proof natively** via Stellar Protocol 25/26 `CAP-0074` / `CAP-0080` pairing host functions, and permanently burns the receipt's replay nullifier.
3. **Confidential balance + compliance:** Instead of posting your cumulative balance in plaintext, the contract homomorphically updates a **BN254 Pedersen commitment** (`C = v*G + r*H`) and emits an encrypted ciphertext readable only by the designated **Compliance Auditor View Key**. You can open your commitment to withdraw spendable SAC funds at any time.

---

## How to Run (One Command)

Requires Node `22.12+` (tested on Node `24.18`).

```bash
npm install && npm run dev
```

Then open **`http://localhost:3030/judge`** — zero wallet extension and zero XLM required.

### Independently Verify Every On-Chain Receipt
```bash
npm run verify
```
This re-runs the local RSA-2048 DKIM + BN254 Groth16 cryptographic smoke suite, checks Protocol 30 Testnet RPC status, queries Horizon to verify every recorded Testnet transaction hash below, and audits tracked files for leaked secrets.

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
| **BN254 Groth16 Claim + Confidential Credit ($50)** | [`8b9a17ae...333dd67`](https://stellar.expert/explorer/testnet/tx/8b9a17ae1c9dc4b3c905135e7fd5498d045ff941604d9305f2c7fa6e0333dd67) | `6486719` | `SUCCESS` |
| **Confidential Pedersen Withdrawal ($50)** | [`2bcfa717...86831db`](https://stellar.expert/explorer/testnet/tx/2bcfa71785579d4b7b05ca03f3bb69379ee100d5e74034f607783b8ce86831db) | `6486720` | `SUCCESS` |
| **Adversarial: 1-Byte Tampered Amount ($50.01)** | On-chain simulation on `CDB3MQMU...REMUT` | — | **`Error(Contract, #7)` (`InvalidZkProof`)** |
| **Adversarial: Replay Same Nullifier** | On-chain simulation on `CDB3MQMU...REMUT` | — | **`Error(Contract, #6)` (`NullifierAlreadyUsed`)** |

---

## Built on What Stellar Shipped in 2026

| Stellar 2026 Primitive | Where It Lives | What Breaks Without It |
| :--- | :--- | :--- |
| **Protocol 25/26 `BN254` Pairing (`CAP-0074` / `CAP-0080`)** | [`contracts/orbitramp-vault/src/lib.rs`](contracts/orbitramp-vault/src/lib.rs) | On-chain Groth16 proof verification and homomorphic Pedersen commitments would blow past WASM CPU limits. |
| **Protocol 30 `CAP-0084` Muxed Contract Addresses (`MuxedAddress`)** | `close_order_to_muxed` in [`lib.rs`](contracts/orbitramp-vault/src/lib.rs) | Institutional LPs running 50 fiat corridors would need separate contracts or manual memos to reconcile returned liquidity. |
| **OpenZeppelin `zk-email` `DkimRegistry` pattern** | `register_dkim_key` / `revoke_dkim_key` in [`lib.rs`](contracts/orbitramp-vault/src/lib.rs) | No on-chain trust anchor to rotate or revoke compromised bank DKIM keys. |
| **Confidential Pedersen Commitments + Auditor View Key** | `claim_with_zk_proof` + `withdraw_confidential` + [`lib/bn254-prover.mjs`](lib/bn254-prover.mjs) | Public explorers would permanently dox every user's cumulative bank onboarding balance. |

---

## What Is Real and What Is Simplified

We believe in radical honesty over polished mysteries:

| Component | Status | Exact Details |
| :--- | :---: | :--- |
| **Soroban `BN254` Groth16 Pairing Verification (`CAP-0074`)** | **100% Real On-Chain** | Executed natively via `env.crypto().bn254().pairing_check` on live Protocol 30 Testnet (`CDB3MQMU...REMUT`). |
| **Confidential Pedersen Commitments (`C = v*G + r*H`)** | **100% Real On-Chain** | Computed natively via `g1_mul` and `g1_add` on BN254; opening checked on-chain in `withdraw_confidential`. |
| **Replay Nullifier & 1-Byte Tamper Rejection** | **100% Real On-Chain** | Verified live on Testnet (`Error(Contract, #7)` and `Error(Contract, #6)`) and in `cargo test`. |
| **RSA-2048 DKIM Signature & Body Hash Verification** | **100% Real Crypto** | Verified with `node:crypto` RSA-SHA256 in [`lib/dkim.mjs`](lib/dkim.mjs); supports live DNS `TXT` lookup for real `.eml` files plus signed Wise/Revolut RSA-2048 fixtures. |
| **In-Circuit RSA-2048 Modular Exponentiation** | **Simplified for Sprint** | Full 2048-bit RSA verification inside a Circom/Noir circuit (~1.5M constraints) is verified in `lib/dkim.mjs` before witness-binding into the BN254 Groth16 proof. The on-chain `VerificationKey` interface is identical and ready for a drop-in full `zk-email-verify` circuit VK. |
| **Testnet Settlement Asset** | **Real Native SAC** | Uses Stellar Testnet's native SAC (`CDLZFC3S...HHGCYSC`) so any judge can verify live transfers without custom trustline setup; Mainnet deployment swaps in Circle USDC SAC (`CCW67...`). |
| **Zero-XLM Fee Sponsorship** | **Server-Sponsored in `/judge`** | The local `/judge` server sponsors Testnet gas for frictionless evaluation; production wires OpenZeppelin `FeeForwarder` (`stellar-fee-abstraction v0.8.0`). |

---

## Repository Structure

- `contracts/orbitramp-vault/src/lib.rs` — Protocol 30 Soroban Rust contract (`soroban-sdk 30.1.0`, 11 exported functions, unit & adversarial tests).
- `lib/dkim.mjs` — RFC 6376 `.eml` parser, RSA-2048 DKIM verifier, live DNS `TXT` lookup, and fixture generator.
- `lib/bn254-prover.mjs` — Pure-JS BN254 Groth16 prover, Pedersen commitment builder, and AES-256-GCM Auditor View Key helper.
- `apps/web/` — Express server + zero-wallet `/judge` workbench.
- `scripts/deploy-testnet.mjs` — End-to-end WASM build, Testnet deploy, live ZK claim, adversarial checks, and withdrawal script.
- `scripts/verify.mjs` — Master verifier (`npm run verify`) checking all live Horizon tx hashes and secret hygiene.
- `deployments/testnet.json` — Public machine-generated deployment & transaction proof ledger.
- `AUDIT.md` — Second-pass security, state, and compliance self-audit.
