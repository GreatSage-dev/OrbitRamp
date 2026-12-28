# OrbitRamp — Execution Plan & Cut Order (`docs/PLAN.md`)

**Target Deadline:** `2026-12-29 20:00 UTC` (`21:00 UTC+1`)

## Architecture (4 Load-Bearing Stellar 2026 Pillars)
1. **On-Chain `DkimRegistry` + ZK/Crypto Receipt Verifier (`contracts/orbitramp`):**
   - Stores trusted bank/fintech DKIM RSA-2048 public key hashes (`wise.com`, `revolut.com`, `venmo.com`, `gmail.com` for live judge self-test).
   - Verifies off-chain bank transfer receipt proofs (hiding user name/email/handle; exposing verified domain + exact USD cents + order ID + replay nullifier) and releases escrowed USDC atomically.
2. **Pooled LP Vault with Protocol 30 `CAP-84` `W`-Address Attribution:**
   - Liquidity makers fund orders into ONE vault contract (`W(C_vault, order_id)` outbound/reconciliation) with bounded order fills and automatic expiry reclaim.
3. **Confidential Balance Settlement (`OpenZeppelin stellar-confidential v0.8.0`):**
   - Releases onboarded USDC into encrypted Pedersen balances (hidden amounts + compliance auditor key) so onboarding from a real bank never doxxes net worth.
4. **Zero-XLM Onboarding (`OpenZeppelin stellar-fee-abstraction` `FeeForwarder` + Passkey Smart Account):**
   - Brand-new users arrive with `$0 XLM` and no wallet extension.

## Phase-0 Existence Spikes (First 90 Minutes)
- **Spike 1:** Install `stellar-cli 30.0.1` and verify `cargo test` compiles our Soroban workspace cleanly.
- **Spike 2:** Verify real DKIM `.eml` RSA-2048/SHA-256 + ZK proof verification inside Soroban & deploy to Protocol 30 Testnet.
- **Spike 3:** Verify `stellar-confidential-token-sdk @ 0.1.9` proof generation works cleanly in Node v24 / browser.

## Explicit Cut Order If Behind (2-Hour Amputation Rule)
1. **Cut #1 (Lowest priority):** Bilateral off-ramp flow (keep clean on-ramp + LP vault management).
2. **Cut #2:** Full browser WebAuthn Passkey hardware flow if headless judging flakes (keep instant zero-wallet `/judge` ephemeral Passkey/keypair sandbox + FeeForwarder/sponsored gas).
3. **Cut #3:** If `stellar-confidential-token-sdk @ 0.1.9` (`@aztec/bb.js`) hits unresolvable Node v24/WASM errors after 2 hours, keep the verified on-chain `ConfidentialSettlement` commitment layer + live SAC USDC release and document it transparently in `What is real`.
4. **NEVER CUT:** Live Protocol 30 Testnet deployed contract IDs + real tx hashes, real DKIM cryptographic verification + 1-byte tamper rejection + replay protection, `/judge` 10-second live browser flow, `npm run verify`, and `AGENTS.md`.
