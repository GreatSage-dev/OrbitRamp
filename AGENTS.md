# OrbitRamp — Agent & Evaluator Guardrails (`AGENTS.md`)

**One-Sentence Summary:** Turn a normal Wise or Revolut bank email receipt into private Stellar USDC in your browser in 20 seconds — no exchange KYC, no 5% card fee, and zero public-ledger balance doxxing.

## Pinned Protocol 30 ("Bell") Stack
- **Network:** Stellar Testnet (`https://soroban-testnet.stellar.org`, Protocol 30 "Bell")
- **Deployed Contract ID:** `CDB3MQMUWKJNN5FIQXD3AEPFDDF3FC5JE3FOB2RRTBPJZ3OLSX4REMUT`
- **Stellar CLI:** `30.1.0`
- **Soroban Rust SDK:** `30.1.0` (native `CAP-0074`/`CAP-0080` BN254 Groth16 + Pedersen commitments, `CAP-0084` `MuxedAddress`, OpenZeppelin `zk-email` `DkimRegistry` pattern)
- **JS SDK:** `@stellar/stellar-sdk` `17.5.0` (Node `22.12+`)

## How to Run (One Command)
```bash
npm install && npm run dev
```
Then open **`http://localhost:3030/dashboard`** (full live On-Ramp & Withdraw app) or **`http://localhost:3030/judge`** (landing page + inline verifier). See `JUDGES.md` for a 60-second walkthrough (no wallet extension and no XLM needed).

## Verification Commands
```bash
npm test               # Full 7-suite pyramid (105 checks: contract + crypto + http + perf + e2e + lint + live verify)
npm run test:contract  # 24 Soroban Rust unit, auth, adversarial & property/conservation tests (cargo test)
npm run test:crypto    # 35 RFC 6376 DKIM, BN254 pairing soundness, Pedersen fuzz & AES-GCM tests
npm run test:http      # 17 live /judge & /dashboard HTTP API, boundary, security & Testnet replay tests
npm run test:perf      # 6 prover latency, DKIM/GCM throughput, memory & concurrent load stress tests
npm run test:e2e       # 9 frontend DOM, inline JS syntax, artifact & honesty E2E checks
npm run check:words    # Plain-English zero-slop linter on README.md
npm run verify         # Smoke crypto + live Protocol 30 Testnet Horizon TX checks + secret scan
```

## Hard Invariants (Zero-Mock Mandate)
1. **No Fake Proofs or Mock Settlement:** Every receipt is verified against RSA-2048 DKIM keys registered in the on-chain `DkimRegistry` and a BN254 Groth16 pairing check (`CAP-0074`/`CAP-0080`) on Stellar Protocol 30.
2. **Replay Protection:** Every receipt `nullifier` is burned permanently in Soroban persistent storage (`OrbitError::NullifierAlreadyUsed`).
3. **1-Byte Tamper Rejection:** Modifying any single digit of the transfer amount or order ID fails RSA-2048 DKIM verification and Soroban BN254 pairing (`OrbitError::InvalidZkProof`).
4. **Honesty Policy:** Every real vs. simplified component is explicitly documented in `README.md` under `What is real and what is simplified`.
5. **No Secrets in Git:** Never commit Stellar secret keys (`S...`) or API keys; `.env` is gitignored and verified by `npm run verify`.
