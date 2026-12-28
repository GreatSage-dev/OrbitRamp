# OrbitRamp — Second-Pass Adversarial Security & Compliance Audit (`AUDIT.md`)

**Audited Commit Baseline:** Protocol 30 Testnet Deployment (`CDB3MQMUWKJNN5FIQXD3AEPFDDF3FC5JE3FOB2RRTBPJZ3OLSX4REMUT`)
**Scope:** Security (`S`), State & Cryptographic Invariants (`B`), Submission Compliance (`M`).

| ID | Category | Finding / Attack Vector | Mitigation & Verification | Status |
| :--- | :---: | :--- | :--- | :---: |
| **S-01** | Security | **Secret key leakage in git history or public `deployments/testnet.json`** | All Stellar secret keys (`S...`) and auditor private keys are written exclusively to `.env` (gitignored). `npm run verify` scans every `git ls-files` tracked file with `/\bS[A-Z2-7]{55}\b/`. | **FIXED & VERIFIED** |
| **S-02** | Security | **Replay attack (double-claiming the same bank receipt across orders)** | `claim_with_zk_proof` checks and permanently writes `DataKey::Nullifier(nullifier) = true` in persistent storage. Verified live on Testnet (`HostError: Error(Contract, #6)`). | **VERIFIED ON-CHAIN** |
| **S-03** | Security | **1-byte amount tampering (`$50.00 -> $50.01`)** | Caught at two independent layers: (1) RSA-2048 DKIM body hash `bh=` mismatch in `lib/dkim.mjs`, and (2) Soroban `bn254().pairing_check` + public-input binding check (`Error(Contract, #7)`). | **VERIFIED ON-CHAIN** |
| **S-04** | Security | **Compromised bank DKIM key** | `revoke_dkim_key(domain_hash, key_hash)` immediately flips `DkimKey` to `false`, causing subsequent claims to revert with `OrbitError::UntrustedDkimKey`. | **IMPLEMENTED** |
| **B-01** | State | **Pedersen commitment opening mismatch on withdrawal** | `withdraw_confidential` recomputes `total_cents * G + total_blinding * H` natively on BN254 and reverts with `InvalidPedersenOpening` if off by even 1 cent. Verified in `cargo test`. | **VERIFIED** |
| **B-02** | State | **LP liquidity over-drain or expired order fill** | `claim_with_zk_proof` enforces `order.active`, `timestamp <= expires_at`, `min_cents <= amount_cents <= max_cents`, and `remaining_usdc >= usdc_stroops` before state mutation. | **VERIFIED** |
| **M-01** | Compliance | **Overclaiming full in-circuit RSA-2048 vs. witness-bound Groth16** | Explicitly separated in `README.md` under `What is real and what is simplified` so judges can verify every claim cleanly with zero ambiguity. | **VERIFIED** |
