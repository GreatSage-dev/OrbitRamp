# OrbitRamp — 60-Second Evaluator Guide (`JUDGES.md`)

**Zero wallet extension. Zero Testnet XLM needed.**
**Live Hosted App:** https://orbitramp.vercel.app/dashboard (or run locally below)

## 0:00 — Launch (One Command)
```bash
npm install && npm run dev
```
Open **`http://localhost:3030/dashboard`** (or **`http://localhost:3030/judge`** for the editorial overview).

## 0:10 — Green Path (Live End-to-End Private Settlement + Withdrawal)
1. Confirm the top bar shows live on-chain **LP Corridor Liquidity** (`Order #1`) and **Spendable Wallet Balance** queried directly from Stellar Protocol 30 Testnet (`CARZWY5FOIAFA3ZEW5OQQZFUWIDUEPT5VIDSGYISXG2XSG4AMHEYCSSP`).
2. Enter any USD amount (e.g., `15.00`), pick **Revolut** or **Wise**, and click **`Issue Signed .eml →`** (or switch to **`Upload .eml File`** and drop a real `.eml`).
3. Click **`Prove & Settle Privately on Testnet →`**.
   - Watch all 3 pipeline stages verify live (`RSA-2048 DKIM` → `BN254 Groth16` ~28ms → `Pedersen Credit & Auditor Seal`).
   - Confirm **Public Explorer Sees: `HIDDEN (Pedersen Commitment)`** while **Auditor View Key Sees** the exact decrypted JSON.
   - Click the returned **Stellar Expert** TX hash to verify it live on Testnet.
4. Click **`Withdraw to Spendable USDC →`** under **Confidential Vault**.
   - Opens your on-chain Pedersen commitment `C = v*G + r*H` via `withdraw_confidential` and transfers real spendable SAC tokens to the wallet.

## 0:40 — Adversarial Brake (Deterministic Refusal Proofs)
Switch to **`Security Proofs`** in the left sidebar and click any of the 3 attacks:
- **1-Byte Amount Tamper (`$25.00 -> $99.99`):** Rejected at RFC 6376 DKIM body hash check before touching the chain.
- **Live Testnet Replay Attack (Already-Claimed Wise `$50`):** Rejected on-chain by Soroban with `OrbitError::NullifierAlreadyUsed (#6)`.
- **Untrusted Bank Domain Spoof:** Rejected by `DkimRegistry` (`UntrustedDkimKey`).

## 0:55 — Full Automated Proof Pyramid (105 Checks)
```bash
npm test
```
Runs all 7 suites (`24` Soroban Rust tests + `35` crypto/pairing/Pedersen fuzz tests + `17` HTTP boundary tests + `6` perf/stress tests + `9` E2E checks + `1` copy lint + `13` live Horizon/secret checks) and exits `0`.
