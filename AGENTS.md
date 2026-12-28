# OrbitRamp — Agent & Evaluator Guardrails (`AGENTS.md`)

**One-Sentence Summary:** Turn a normal Wise, Revolut, or bank email receipt into private Stellar USDC in your browser in 20 seconds — no exchange KYC, no 5% MoonPay fee, and zero public-ledger balance doxxing.

## Pinned Protocol 30 ("Bell") Stack
- **Network:** Stellar Testnet (`https://soroban-testnet.stellar.org`, Protocol 30 "Bell")
- **Stellar CLI:** `30.0.1`
- **Soroban Rust SDK:** `28.0.0` (OpenZeppelin `stellar-contracts v0.8.0` crates) / `30.1.0` (Protocol 30 CAP-84 vault)
- **JS SDK:** `@stellar/stellar-sdk` `17.5.0` (Node `22.12+`)
- **OpenZeppelin Packages:** `stellar-confidential 0.8.0`, `stellar-fee-abstraction 0.8.0`, `zk-email` (`dkim_registry`)

## How to Run (One Command)
*(Updated as soon as Core V1 & `/judge` app are wired)*
```bash
npm install && npm run dev
```

## Verification Command
```bash
npm run verify
```

## Hard Invariants (Zero-Mock Mandate)
1. **No Fake Proofs or Mock Settlement:** Every DKIM email receipt is cryptographically verified against real RSA-2048 public keys registered in the on-chain `DkimRegistry` contract (`CAP-0074`/`CAP-0080` BN254 ZK proof + Poseidon2 replay nullifier).
2. **Replay Protection:** Every `(dkim_header_hash, email_nullifier)` is burned permanently in Soroban persistent storage — double-claiming the same bank receipt deterministically reverts.
3. **1-Byte Tamper Rejection:** Modifying any single digit of the transfer amount or order ID in a receipt fails cryptographic verification on-chain.
4. **Honesty Policy:** Every real vs. simplified component is explicitly documented in `README.md` under `What is real and what is simplified`.
5. **No Secrets in Git:** Never commit Stellar secret keys (`S...`) or API keys; `.env` is gitignored.
