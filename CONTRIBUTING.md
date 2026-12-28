# Contributing to OrbitRamp

Thanks for helping expand trustless, private fiat onboarding on Stellar Protocol 30.

## Local Setup
1. Install Node `22.12+`, Rust (`wasm32v1-none` target), and `stellar-cli 30.1.0`.
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run the full verification suite:
   ```bash
   npm run verify
   npm run test:contract
   npm run test:http
   npm run check:words
   ```

## Good First Issues
- Add full in-circuit RSA-2048 DKIM verification (`zk-email-verify` Circom/Noir) dropping straight into `OrbitRampVault`'s existing `VerificationKey` interface.
- Wire OpenZeppelin `stellar-fee-abstraction` (`FeeForwarder`) for self-paying USDC gas on Mainnet.
- Add additional bank/fintech `.eml` parsers (PIX, Venmo, Interac e-Transfer, PayPal).
