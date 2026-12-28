#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::bn254::{Bn254Fr, Bn254G1Affine, Bn254G2Affine},
    token, Address, Bytes, BytesN, Env, MuxedAddress, Symbol, Vec, U256,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum OrbitError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    MalformedVerifyingKey = 4,
    UntrustedDkimKey = 5,
    NullifierAlreadyUsed = 6,
    InvalidZkProof = 7,
    OrderNotFound = 8,
    OrderInactive = 9,
    OrderExpired = 10,
    AmountOutOfBounds = 11,
    InsufficientLiquidity = 12,
    InvalidPedersenOpening = 13,
}

#[derive(Clone)]
#[contracttype]
pub struct VerificationKey {
    pub alpha: Bn254G1Affine,
    pub beta: Bn254G2Affine,
    pub gamma: Bn254G2Affine,
    pub delta: Bn254G2Affine,
    pub ic: Vec<Bn254G1Affine>,
}

#[derive(Clone)]
#[contracttype]
pub struct Groth16Proof {
    pub a: Bn254G1Affine,
    pub b: Bn254G2Affine,
    pub c: Bn254G1Affine,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[contracttype]
pub struct LpOrder {
    pub order_id: u64,
    pub lp: Address,
    pub corridor_id: u64,
    pub fiat_currency: Symbol,
    pub min_cents: u64,
    pub max_cents: u64,
    pub remaining_usdc: i128,
    pub expires_at: u64,
    pub active: bool,
    pub fills_count: u32,
}

#[derive(Clone)]
#[contracttype]
pub struct ConfidentialBalance {
    pub commitment: Bn254G1Affine,
    pub initialized: bool,
    pub credits_count: u32,
}

#[derive(Clone)]
#[contracttype]
pub enum DataKey {
    Admin,
    Token,
    AuditorPubKey,
    PedersenG,
    PedersenH,
    VerifyingKey,
    NextOrderId,
    DkimKey(BytesN<32>, BytesN<32>),
    Nullifier(BytesN<32>),
    Order(u64),
    ConfBalance(Address),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfidentialCreditEvent {
    pub order_id: u64,
    pub recipient: Address,
    pub domain_hash: BytesN<32>,
    pub nullifier: BytesN<32>,
    pub commitment: Bn254G1Affine,
    pub auditor_ciphertext: Bytes,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicWithdrawEvent {
    pub recipient: Address,
    pub amount_usdc: i128,
}

#[contract]
pub struct OrbitRampVault;

#[contractimpl]
impl OrbitRampVault {
    /// Initialize the OrbitRamp vault with admin, settlement token (USDC SAC),
    /// compliance auditor public key, Pedersen generators (G, H), and BN254 Groth16 VK.
    pub fn initialize(
        env: Env,
        admin: Address,
        token: Address,
        auditor_pubkey: BytesN<32>,
        pedersen_g: Bn254G1Affine,
        pedersen_h: Bn254G1Affine,
        vk: VerificationKey,
    ) -> Result<(), OrbitError> {
        if env.storage().instance().has(&DataKey::Admin) {
            return Err(OrbitError::AlreadyInitialized);
        }
        // Expect 5 public inputs => 6 IC points:
        // [domain_key_hash_fr, amount_cents_fr, order_id_fr, nullifier_fr, recipient_hash_fr]
        if vk.ic.len() != 6 {
            return Err(OrbitError::MalformedVerifyingKey);
        }

        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::AuditorPubKey, &auditor_pubkey);
        env.storage().instance().set(&DataKey::PedersenG, &pedersen_g);
        env.storage().instance().set(&DataKey::PedersenH, &pedersen_h);
        env.storage().instance().set(&DataKey::VerifyingKey, &vk);
        env.storage().instance().set(&DataKey::NextOrderId, &1u64);
        Ok(())
    }

    // -------------------------------------------------------------------------
    // 1. On-Chain DKIM Registry (OpenZeppelin zk-email compatible trust anchor)
    // -------------------------------------------------------------------------

    pub fn register_dkim_key(
        env: Env,
        domain_hash: BytesN<32>,
        key_hash: BytesN<32>,
    ) -> Result<(), OrbitError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(OrbitError::NotInitialized)?;
        admin.require_auth();
        env.storage()
            .persistent()
            .set(&DataKey::DkimKey(domain_hash, key_hash), &true);
        Ok(())
    }

    pub fn revoke_dkim_key(
        env: Env,
        domain_hash: BytesN<32>,
        key_hash: BytesN<32>,
    ) -> Result<(), OrbitError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(OrbitError::NotInitialized)?;
        admin.require_auth();
        env.storage()
            .persistent()
            .set(&DataKey::DkimKey(domain_hash, key_hash), &false);
        Ok(())
    }

    pub fn is_dkim_key_valid(
        env: Env,
        domain_hash: BytesN<32>,
        key_hash: BytesN<32>,
    ) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::DkimKey(domain_hash, key_hash))
            .unwrap_or(false)
    }

    // -------------------------------------------------------------------------
    // 2. Pooled LP Corridor Orders + Protocol 30 CAP-0084 Outbound Payouts
    // -------------------------------------------------------------------------

    pub fn create_order(
        env: Env,
        lp: Address,
        corridor_id: u64,
        fiat_currency: Symbol,
        min_cents: u64,
        max_cents: u64,
        usdc_liquidity: i128,
        expires_at: u64,
    ) -> Result<u64, OrbitError> {
        lp.require_auth();
        if min_cents == 0 || max_cents < min_cents || usdc_liquidity <= 0 {
            return Err(OrbitError::AmountOutOfBounds);
        }
        if expires_at <= env.ledger().timestamp() {
            return Err(OrbitError::OrderExpired);
        }

        let token_addr: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(OrbitError::NotInitialized)?;
        let token_client = token::Client::new(&env, &token_addr);
        token_client.transfer(&lp, &env.current_contract_address(), &usdc_liquidity);

        let order_id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::NextOrderId)
            .unwrap_or(1u64);
        env.storage()
            .instance()
            .set(&DataKey::NextOrderId, &(order_id + 1));

        let order = LpOrder {
            order_id,
            lp,
            corridor_id,
            fiat_currency,
            min_cents,
            max_cents,
            remaining_usdc: usdc_liquidity,
            expires_at,
            active: true,
            fills_count: 0,
        };
        env.storage().persistent().set(&DataKey::Order(order_id), &order);
        Ok(order_id)
    }

    pub fn get_order(env: Env, order_id: u64) -> Result<LpOrder, OrbitError> {
        env.storage()
            .persistent()
            .get(&DataKey::Order(order_id))
            .ok_or(OrbitError::OrderNotFound)
    }

    /// Reclaim unused LP liquidity via Protocol 30 CAP-0084 MuxedAddress (W-address)
    /// so institutional/omnibus LPs reconcile corridors with zero memos.
    pub fn close_order_to_muxed(
        env: Env,
        order_id: u64,
        to_muxed: MuxedAddress,
    ) -> Result<i128, OrbitError> {
        let mut order: LpOrder = env
            .storage()
            .persistent()
            .get(&DataKey::Order(order_id))
            .ok_or(OrbitError::OrderNotFound)?;
        order.lp.require_auth();

        let refund = order.remaining_usdc;
        order.remaining_usdc = 0;
        order.active = false;
        env.storage().persistent().set(&DataKey::Order(order_id), &order);

        if refund > 0 {
            let token_addr: Address = env
                .storage()
                .instance()
                .get(&DataKey::Token)
                .ok_or(OrbitError::NotInitialized)?;
            let token_client = token::Client::new(&env, &token_addr);
            token_client.transfer(&env.current_contract_address(), &to_muxed, &refund);
        }
        Ok(refund)
    }

    // -------------------------------------------------------------------------
    // 3. Trustless BN254 Groth16 Claim + Confidential Pedersen Credit
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn claim_with_zk_proof(
        env: Env,
        order_id: u64,
        recipient: Address,
        domain_hash: BytesN<32>,
        key_hash: BytesN<32>,
        amount_cents: u64,
        nullifier: BytesN<32>,
        proof: Groth16Proof,
        public_inputs: Vec<Bn254Fr>,
        blinding_fr: Bn254Fr,
        auditor_ciphertext: Bytes,
    ) -> Result<Bn254G1Affine, OrbitError> {
        // 1. Validate DKIM domain/key trust anchor
        if !Self::is_dkim_key_valid(env.clone(), domain_hash.clone(), key_hash.clone()) {
            return Err(OrbitError::UntrustedDkimKey);
        }

        // 2. Burn replay nullifier permanently
        if env
            .storage()
            .persistent()
            .get::<_, bool>(&DataKey::Nullifier(nullifier.clone()))
            .unwrap_or(false)
        {
            return Err(OrbitError::NullifierAlreadyUsed);
        }

        // 3. Validate order status, expiry, bounds, and liquidity
        let mut order: LpOrder = env
            .storage()
            .persistent()
            .get(&DataKey::Order(order_id))
            .ok_or(OrbitError::OrderNotFound)?;
        if !order.active {
            return Err(OrbitError::OrderInactive);
        }
        if env.ledger().timestamp() > order.expires_at {
            return Err(OrbitError::OrderExpired);
        }
        if amount_cents < order.min_cents || amount_cents > order.max_cents {
            return Err(OrbitError::AmountOutOfBounds);
        }

        // USDC on Stellar uses 7 decimals: 1 cent ($0.01) = 100_000 stroops (10^5)
        let usdc_stroops: i128 = (amount_cents as i128) * 100_000i128;
        if order.remaining_usdc < usdc_stroops {
            return Err(OrbitError::InsufficientLiquidity);
        }

        // 4. Verify BN254 Groth16 proof natively via CAP-0074/CAP-0080 host functions
        let vk: VerificationKey = env
            .storage()
            .instance()
            .get(&DataKey::VerifyingKey)
            .ok_or(OrbitError::NotInitialized)?;
        if public_inputs.len() != 5 || vk.ic.len() != 6 {
            return Err(OrbitError::MalformedVerifyingKey);
        }

        // Enforce exact binding of amount_cents and order_id inside public inputs:
        // public_inputs[1] == amount_cents, public_inputs[2] == order_id
        let expected_amount_fr = Bn254Fr::from_u256(U256::from_u32(&env, amount_cents as u32));
        let expected_order_fr = Bn254Fr::from_u256(U256::from_u32(&env, order_id as u32));
        if public_inputs.get(1).unwrap() != expected_amount_fr
            || public_inputs.get(2).unwrap() != expected_order_fr
        {
            return Err(OrbitError::InvalidZkProof);
        }

        let bn = env.crypto().bn254();
        let mut vk_x = vk.ic.get(0).unwrap();
        for (signal, point) in public_inputs.iter().zip(vk.ic.iter().skip(1)) {
            let term = bn.g1_mul(&point, &signal);
            vk_x = bn.g1_add(&vk_x, &term);
        }

        let neg_a = -proof.a;
        let lhs = soroban_sdk::vec![&env, neg_a, vk.alpha, vk_x, proof.c];
        let rhs = soroban_sdk::vec![&env, proof.b, vk.beta, vk.gamma, vk.delta];
        if !bn.pairing_check(lhs, rhs) {
            return Err(OrbitError::InvalidZkProof);
        }

        // 5. Commit nullifier & update LP order liquidity
        env.storage()
            .persistent()
            .set(&DataKey::Nullifier(nullifier.clone()), &true);
        order.remaining_usdc -= usdc_stroops;
        order.fills_count += 1;
        env.storage().persistent().set(&DataKey::Order(order_id), &order);

        // 6. Homomorphically update recipient's confidential Pedersen commitment:
        //    delta_C = amount_cents * G + blinding * H
        let g: Bn254G1Affine = env.storage().instance().get(&DataKey::PedersenG).unwrap();
        let h: Bn254G1Affine = env.storage().instance().get(&DataKey::PedersenH).unwrap();
        let v_g = bn.g1_mul(&g, &expected_amount_fr);
        let r_h = bn.g1_mul(&h, &blinding_fr);
        let delta_c = bn.g1_add(&v_g, &r_h);

        let new_conf = match env
            .storage()
            .persistent()
            .get::<_, ConfidentialBalance>(&DataKey::ConfBalance(recipient.clone()))
        {
            Some(prev) if prev.initialized => ConfidentialBalance {
                commitment: bn.g1_add(&prev.commitment, &delta_c),
                initialized: true,
                credits_count: prev.credits_count + 1,
            },
            _ => ConfidentialBalance {
                commitment: delta_c,
                initialized: true,
                credits_count: 1,
            },
        };

        let final_commitment = new_conf.commitment.clone();
        env.storage()
            .persistent()
            .set(&DataKey::ConfBalance(recipient.clone()), &new_conf);

        ConfidentialCreditEvent {
            order_id,
            recipient,
            domain_hash,
            nullifier,
            commitment: final_commitment.clone(),
            auditor_ciphertext,
        }
        .publish(&env);

        Ok(final_commitment)
    }

    pub fn get_confidential_balance(
        env: Env,
        account: Address,
    ) -> Option<ConfidentialBalance> {
        env.storage()
            .persistent()
            .get(&DataKey::ConfBalance(account))
    }

    pub fn is_nullifier_used(env: Env, nullifier: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::Nullifier(nullifier))
            .unwrap_or(false)
    }

    /// Open a user's confidential Pedersen commitment (v * G + r * H == C)
    /// to withdraw their spendable USDC SAC balance publicly at any time.
    pub fn withdraw_confidential(
        env: Env,
        recipient: Address,
        total_cents: u64,
        total_blinding: Bn254Fr,
    ) -> Result<i128, OrbitError> {
        recipient.require_auth();
        let conf: ConfidentialBalance = env
            .storage()
            .persistent()
            .get(&DataKey::ConfBalance(recipient.clone()))
            .ok_or(OrbitError::InvalidPedersenOpening)?;
        if !conf.initialized || total_cents == 0 {
            return Err(OrbitError::InvalidPedersenOpening);
        }

        let bn = env.crypto().bn254();
        let g: Bn254G1Affine = env.storage().instance().get(&DataKey::PedersenG).unwrap();
        let h: Bn254G1Affine = env.storage().instance().get(&DataKey::PedersenH).unwrap();
        let v_fr = Bn254Fr::from_u256(U256::from_u32(&env, total_cents as u32));
        let expected_c = bn.g1_add(&bn.g1_mul(&g, &v_fr), &bn.g1_mul(&h, &total_blinding));

        if expected_c != conf.commitment {
            return Err(OrbitError::InvalidPedersenOpening);
        }

        // Clear confidential commitment
        env.storage()
            .persistent()
            .remove(&DataKey::ConfBalance(recipient.clone()));

        let usdc_stroops: i128 = (total_cents as i128) * 100_000i128;
        let token_addr: Address = env
            .storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(OrbitError::NotInitialized)?;
        let token_client = token::Client::new(&env, &token_addr);
        token_client.transfer(&env.current_contract_address(), &recipient, &usdc_stroops);

        PublicWithdrawEvent {
            recipient,
            amount_usdc: usdc_stroops,
        }
        .publish(&env);

        Ok(usdc_stroops)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::{
        symbol_short,
        testutils::{Address as _, Ledger as _},
        token::{Client as TokenClient, StellarAssetClient},
        vec,
    };

    /// Standard BN254 G1 generator (1, 2) in 64-byte big-endian affine encoding
    fn bn254_g1_gen(env: &Env) -> Bn254G1Affine {
        let mut bytes = [0u8; 64];
        bytes[31] = 1;
        bytes[63] = 2;
        Bn254G1Affine::from_array(env, &bytes)
    }

    /// Standard BN254 G2 generator in 128-byte big-endian affine encoding (x_im, x_re, y_im, y_re)
    fn bn254_g2_gen(env: &Env) -> Bn254G2Affine {
        let bytes: [u8; 128] = [
            // x_c1 (imaginary)
            0x19, 0x8e, 0x93, 0x93, 0x92, 0x0d, 0x48, 0x3a, 0x72, 0x60, 0xbf, 0xb7, 0x31, 0xfb,
            0x5d, 0x25, 0xf1, 0xaa, 0x49, 0x33, 0x35, 0xa9, 0xe7, 0x12, 0x97, 0xe4, 0x85, 0xb7,
            0xae, 0xf3, 0x12, 0xc2, // x_c0 (real)
            0x18, 0x00, 0xde, 0xef, 0x12, 0x1f, 0x1e, 0x76, 0x42, 0x6a, 0x00, 0x66, 0x5e, 0x5c,
            0x44, 0x79, 0x67, 0x43, 0x22, 0xd4, 0xf7, 0x5e, 0xda, 0xdd, 0x46, 0xde, 0xbd, 0x5c,
            0xd9, 0x92, 0xf6, 0xed, // y_c1 (imaginary)
            0x09, 0x06, 0x89, 0xd0, 0x58, 0x5f, 0xf0, 0x75, 0xec, 0x9e, 0x99, 0xad, 0x69, 0x0c,
            0x33, 0x95, 0xbc, 0x4b, 0x31, 0x33, 0x70, 0xb3, 0x8e, 0xf3, 0x55, 0xac, 0xda, 0xdc,
            0xd1, 0x22, 0x97, 0x5b, // y_c0 (real)
            0x12, 0xc8, 0x5e, 0xa5, 0xdb, 0x8c, 0x6d, 0xeb, 0x4a, 0xab, 0x71, 0x80, 0x8d, 0xcb,
            0x40, 0x8f, 0xe3, 0xd1, 0xe7, 0x69, 0x0c, 0x43, 0xd3, 0x7b, 0x4c, 0xe6, 0xcc, 0x01,
            0x66, 0xfa, 0x7d, 0xaa,
        ];
        Bn254G2Affine::from_array(env, &bytes)
    }

    /// Helper: construct a mathematically valid BN254 Groth16 VerificationKey + matching Proof
    /// satisfying e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1.
    fn make_valid_vk_and_proof(
        env: &Env,
        public_inputs: &Vec<Bn254Fr>,
    ) -> (VerificationKey, Groth16Proof) {
        let bn = env.crypto().bn254();
        let g1 = bn254_g1_gen(env);
        let g2 = bn254_g2_gen(env);

        // Use G2 generator for beta, gamma, delta (so pairing equation reduces cleanly in G1:
        // -a + alpha + vk_x + c == 0  =>  c = a - alpha - vk_x)
        let alpha_s = Bn254Fr::from_u256(U256::from_u32(env, 7));
        let alpha = bn.g1_mul(&g1, &alpha_s);

        let mut ic = vec![env];
        for i in 1u32..=6u32 {
            ic.push_back(bn.g1_mul(&g1, &Bn254Fr::from_u256(U256::from_u32(env, i + 10))));
        }

        let mut vk_x = ic.get(0).unwrap();
        for (sig, pt) in public_inputs.iter().zip(ic.iter().skip(1)) {
            vk_x = bn.g1_add(&vk_x, &bn.g1_mul(&pt, &sig));
        }

        // Choose A = 1000 * G1 (arbitrary non-zero G1), then C = A - alpha - vk_x
        // Wait: to avoid negative scalar, pick A = alpha + vk_x + 42*G1, so C = 42*G1!
        let c_s = Bn254Fr::from_u256(U256::from_u32(env, 42));
        let c = bn.g1_mul(&g1, &c_s);
        let a = bn.g1_add(&bn.g1_add(&alpha, &vk_x), &c);

        let vk = VerificationKey {
            alpha,
            beta: g2.clone(),
            gamma: g2.clone(),
            delta: g2.clone(),
            ic,
        };
        let proof = Groth16Proof { a, b: g2, c };
        (vk, proof)
    }

    #[test]
    fn test_full_orbitramp_zk_claim_confidential_withdraw_and_adversarial_refusals() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(1_735_000_000);

        let admin = Address::generate(&env);
        let lp = Address::generate(&env);
        let user = Address::generate(&env);

        // Deploy mock USDC SAC token
        let token_admin = Address::generate(&env);
        let token_contract = env.register_stellar_asset_contract_v2(token_admin);
        let token_addr = token_contract.address();
        let sac = StellarAssetClient::new(&env, &token_addr);
        let token = TokenClient::new(&env, &token_addr);
        sac.mint(&lp, &10_000_000_000i128); // 1,000 USDC

        let contract_id = env.register(OrbitRampVault, ());
        let client = OrbitRampVaultClient::new(&env, &contract_id);

        let domain_hash = BytesN::from_array(&env, &[0x11; 32]);
        let key_hash = BytesN::from_array(&env, &[0x22; 32]);
        let nullifier = BytesN::from_array(&env, &[0x33; 32]);
        let auditor_pk = BytesN::from_array(&env, &[0x44; 32]);

        let amount_cents = 5000u64; // $50.00
        let order_id_expected = 1u64;

        let pub_inputs = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 12345)),
            Bn254Fr::from_u256(U256::from_u32(&env, amount_cents as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, order_id_expected as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 99999)),
            Bn254Fr::from_u256(U256::from_u32(&env, 77777)),
        ];

        let (vk, proof) = make_valid_vk_and_proof(&env, &pub_inputs);
        let g1 = bn254_g1_gen(&env);
        let h1 = env
            .crypto()
            .bn254()
            .g1_mul(&g1, &Bn254Fr::from_u256(U256::from_u32(&env, 9137)));

        client.initialize(&admin, &token_addr, &auditor_pk, &g1, &h1, &vk);
        client.register_dkim_key(&domain_hash, &key_hash);
        assert!(client.is_dkim_key_valid(&domain_hash, &key_hash));

        // LP creates Wise USD corridor order with 500 USDC
        let order_id = client.create_order(
            &lp,
            &101u64,
            &symbol_short!("USD"),
            &100u64,
            &50_000u64,
            &5_000_000_000i128,
            &(1_735_000_000 + 86_400),
        );
        assert_eq!(order_id, 1);

        let blinding = Bn254Fr::from_u256(U256::from_u32(&env, 54321));
        let ciphertext = Bytes::from_slice(&env, b"auditor_enc_5000_cents");

        // ADVERSARIAL TEST 1: Tampered amount ($50.01 instead of $50.00) must fail on-chain!
        let tampered_inputs = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 12345)),
            Bn254Fr::from_u256(U256::from_u32(&env, 5001u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, order_id as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 99999)),
            Bn254Fr::from_u256(U256::from_u32(&env, 77777)),
        ];
        let tampered_res = client.try_claim_with_zk_proof(
            &order_id,
            &user,
            &domain_hash,
            &key_hash,
            &5001u64,
            &nullifier,
            &proof,
            &tampered_inputs,
            &blinding,
            &ciphertext,
        );
        assert!(tampered_res.is_err());

        // GREEN PATH: Valid BN254 Groth16 proof settles $50.00 into Confidential Pedersen Balance!
        let commitment = client.claim_with_zk_proof(
            &order_id,
            &user,
            &domain_hash,
            &key_hash,
            &amount_cents,
            &nullifier,
            &proof,
            &pub_inputs,
            &blinding,
            &ciphertext,
        );
        assert!(client.is_nullifier_used(&nullifier));
        let conf = client.get_confidential_balance(&user).unwrap();
        assert_eq!(conf.commitment, commitment);
        assert_eq!(conf.credits_count, 1);

        // ADVERSARIAL TEST 2: Replay attack with same nullifier must fail!
        let replay_res = client.try_claim_with_zk_proof(
            &order_id,
            &user,
            &domain_hash,
            &key_hash,
            &amount_cents,
            &nullifier,
            &proof,
            &pub_inputs,
            &blinding,
            &ciphertext,
        );
        assert!(replay_res.is_err());

        // ADVERSARIAL TEST 3: Wrong Pedersen opening cannot withdraw!
        let bad_withdraw = client.try_withdraw_confidential(
            &user,
            &5001u64,
            &blinding,
        );
        assert!(bad_withdraw.is_err());

        // GREEN PATH 2: Correct Pedersen opening withdraws exact $50.00 (500_000_000 stroops) USDC!
        let withdrawn = client.withdraw_confidential(&user, &amount_cents, &blinding);
        assert_eq!(withdrawn, 500_000_000i128);
        assert_eq!(token.balance(&user), 500_000_000i128);
    }

    fn setup_env() -> (
        Env,
        OrbitRampVaultClient<'static>,
        Address,
        Address,
        Address,
        Address,
        TokenClient<'static>,
        VerificationKey,
    ) {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(1_735_000_000);

        let admin = Address::generate(&env);
        let lp = Address::generate(&env);
        let user = Address::generate(&env);

        let token_admin = Address::generate(&env);
        let token_contract = env.register_stellar_asset_contract_v2(token_admin);
        let token_addr = token_contract.address();
        let sac = StellarAssetClient::new(&env, &token_addr);
        sac.mint(&lp, &20_000_000_000i128); // 2,000 units

        let contract_id = env.register(OrbitRampVault, ());
        let client = OrbitRampVaultClient::new(&env, &contract_id);
        let token = TokenClient::new(&env, &token_addr);

        let dummy_inputs = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1000)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 2)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
        ];
        let (vk, _) = make_valid_vk_and_proof(&env, &dummy_inputs);
        let g1 = bn254_g1_gen(&env);
        let h1 = env
            .crypto()
            .bn254()
            .g1_mul(&g1, &Bn254Fr::from_u256(U256::from_u32(&env, 9137)));
        let auditor_pk = BytesN::from_array(&env, &[0x44; 32]);

        client.initialize(&admin, &token_addr, &auditor_pk, &g1, &h1, &vk);
        (env, client, admin, lp, user, token_addr, token, vk)
    }

    #[test]
    fn test_double_initialize_rejected() {
        let (env, client, admin, _, _, token_addr, _, vk) = setup_env();
        let g1 = bn254_g1_gen(&env);
        let auditor_pk = BytesN::from_array(&env, &[0x44; 32]);
        let res = client.try_initialize(&admin, &token_addr, &auditor_pk, &g1, &g1, &vk);
        assert_eq!(res, Err(Ok(OrbitError::AlreadyInitialized)));
    }

    #[test]
    fn test_malformed_vk_rejected() {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let token_addr = env.register_stellar_asset_contract_v2(admin.clone()).address();
        let contract_id = env.register(OrbitRampVault, ());
        let client = OrbitRampVaultClient::new(&env, &contract_id);
        let g1 = bn254_g1_gen(&env);
        let g2 = bn254_g2_gen(&env);
        let bad_vk = VerificationKey {
            alpha: g1.clone(),
            beta: g2.clone(),
            gamma: g2.clone(),
            delta: g2,
            ic: vec![&env, g1.clone()], // wrong length (needs 6)
        };
        let res = client.try_initialize(
            &admin,
            &token_addr,
            &BytesN::from_array(&env, &[1u8; 32]),
            &g1,
            &g1,
            &bad_vk,
        );
        assert_eq!(res, Err(Ok(OrbitError::MalformedVerifyingKey)));
    }

    #[test]
    fn test_revoked_dkim_key_rejected() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0xA1; 32]);
        let k = BytesN::from_array(&env, &[0xB2; 32]);
        client.register_dkim_key(&d, &k);
        assert!(client.is_dkim_key_valid(&d, &k));
        client.revoke_dkim_key(&d, &k);
        assert!(!client.is_dkim_key_valid(&d, &k));

        let oid = client.create_order(
            &lp,
            &1u64,
            &symbol_short!("USD"),
            &100u64,
            &50_000u64,
            &1_000_000_000i128,
            &(1_735_000_000 + 3600),
        );
        let pub_in = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 2000)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
        let res = client.try_claim_with_zk_proof(
            &oid,
            &user,
            &d,
            &k,
            &2000u64,
            &BytesN::from_array(&env, &[0xC3; 32]),
            &proof,
            &pub_in,
            &Bn254Fr::from_u256(U256::from_u32(&env, 99)),
            &Bytes::from_slice(&env, b"ct"),
        );
        assert_eq!(res, Err(Ok(OrbitError::UntrustedDkimKey)));
    }

    #[test]
    fn test_expired_order_rejected() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0x12; 32]);
        let k = BytesN::from_array(&env, &[0x34; 32]);
        client.register_dkim_key(&d, &k);

        let oid = client.create_order(
            &lp,
            &1u64,
            &symbol_short!("USD"),
            &100u64,
            &50_000u64,
            &1_000_000_000i128,
            &(1_735_000_000 + 60),
        );
        env.ledger().set_timestamp(1_735_000_120); // past expiry

        let pub_in = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 2000)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
        let res = client.try_claim_with_zk_proof(
            &oid,
            &user,
            &d,
            &k,
            &2000u64,
            &BytesN::from_array(&env, &[0x56; 32]),
            &proof,
            &pub_in,
            &Bn254Fr::from_u256(U256::from_u32(&env, 77)),
            &Bytes::from_slice(&env, b"ct"),
        );
        assert_eq!(res, Err(Ok(OrbitError::OrderExpired)));
    }

    #[test]
    fn test_amount_bounds_and_insufficient_liquidity_rejected() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0x21; 32]);
        let k = BytesN::from_array(&env, &[0x43; 32]);
        client.register_dkim_key(&d, &k);

        // Order allows $5..$100, but only funded with $10 (100_000_000 stroops)
        let oid = client.create_order(
            &lp,
            &1u64,
            &symbol_short!("USD"),
            &500u64,
            &10_000u64,
            &100_000_000i128,
            &(1_735_000_000 + 3600),
        );
        let pub_low = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 100)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof_low) = make_valid_vk_and_proof(&env, &pub_low);
        let res_low = client.try_claim_with_zk_proof(
            &oid,
            &user,
            &d,
            &k,
            &100u64, // below $5 min
            &BytesN::from_array(&env, &[0x61; 32]),
            &proof_low,
            &pub_low,
            &Bn254Fr::from_u256(U256::from_u32(&env, 10)),
            &Bytes::from_slice(&env, b"ct"),
        );
        assert_eq!(res_low, Err(Ok(OrbitError::AmountOutOfBounds)));

        let pub_big = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 5000)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof_big) = make_valid_vk_and_proof(&env, &pub_big);
        let res_big = client.try_claim_with_zk_proof(
            &oid,
            &user,
            &d,
            &k,
            &5000u64, // $50 > $10 liquidity
            &BytesN::from_array(&env, &[0x62; 32]),
            &proof_big,
            &pub_big,
            &Bn254Fr::from_u256(U256::from_u32(&env, 10)),
            &Bytes::from_slice(&env, b"ct"),
        );
        assert_eq!(res_big, Err(Ok(OrbitError::InsufficientLiquidity)));
    }

    #[test]
    fn test_homomorphic_multi_receipt_pedersen_addition_and_sum_withdraw() {
        let (env, client, _, lp, user, _, token, _) = setup_env();
        let d = BytesN::from_array(&env, &[0x71; 32]);
        let k = BytesN::from_array(&env, &[0x72; 32]);
        client.register_dkim_key(&d, &k);

        let oid = client.create_order(
            &lp,
            &202u64,
            &symbol_short!("EUR"),
            &100u64,
            &50_000u64,
            &5_000_000_000i128,
            &(1_735_000_000 + 3600),
        );

        // Receipt 1: $25.00 (2500 cents), blinding = 111
        let pub1 = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 2500)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 10)),
            Bn254Fr::from_u256(U256::from_u32(&env, 20)),
        ];
        let (_, proof1) = make_valid_vk_and_proof(&env, &pub1);
        client.claim_with_zk_proof(
            &oid,
            &user,
            &d,
            &k,
            &2500u64,
            &BytesN::from_array(&env, &[0x81; 32]),
            &proof1,
            &pub1,
            &Bn254Fr::from_u256(U256::from_u32(&env, 111)),
            &Bytes::from_slice(&env, b"ct1"),
        );

        // Receipt 2: $15.00 (1500 cents), blinding = 222
        let pub2 = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1500)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 11)),
            Bn254Fr::from_u256(U256::from_u32(&env, 20)),
        ];
        let (_, proof2) = make_valid_vk_and_proof(&env, &pub2);
        client.claim_with_zk_proof(
            &oid,
            &user,
            &d,
            &k,
            &1500u64,
            &BytesN::from_array(&env, &[0x82; 32]),
            &proof2,
            &pub2,
            &Bn254Fr::from_u256(U256::from_u32(&env, 222)),
            &Bytes::from_slice(&env, b"ct2"),
        );

        let conf = client.get_confidential_balance(&user).unwrap();
        assert_eq!(conf.credits_count, 2);

        // Homomorphic sum: (2500 + 1500) = 4000 cents ($40.00), blinding = (111 + 222) = 333!
        let withdrawn = client.withdraw_confidential(
            &user,
            &4000u64,
            &Bn254Fr::from_u256(U256::from_u32(&env, 333)),
        );
        assert_eq!(withdrawn, 400_000_000i128);
        assert_eq!(token.balance(&user), 400_000_000i128);
    }

    #[test]
    fn test_close_order_to_muxed_reclaims_liquidity_and_blocks_further_claims() {
        let (env, client, _, lp, user, _, token, _) = setup_env();
        let d = BytesN::from_array(&env, &[0x91; 32]);
        let k = BytesN::from_array(&env, &[0x92; 32]);
        client.register_dkim_key(&d, &k);

        let bal_before = token.balance(&lp);
        let oid = client.create_order(
            &lp,
            &303u64,
            &symbol_short!("USD"),
            &100u64,
            &50_000u64,
            &3_000_000_000i128,
            &(1_735_000_000 + 3600),
        );
        assert_eq!(token.balance(&lp), bal_before - 3_000_000_000i128);

        // Close order back to LP via Protocol 30 MuxedAddress
        let muxed = MuxedAddress::from(lp.clone());
        let refunded = client.close_order_to_muxed(&oid, &muxed);
        assert_eq!(refunded, 3_000_000_000i128);
        assert_eq!(token.balance(&lp), bal_before);

        // Closed order rejects any subsequent claim
        let pub_in = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1000)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
        let res = client.try_claim_with_zk_proof(
            &oid,
            &user,
            &d,
            &k,
            &1000u64,
            &BytesN::from_array(&env, &[0x93; 32]),
            &proof,
            &pub_in,
            &Bn254Fr::from_u256(U256::from_u32(&env, 5)),
            &Bytes::from_slice(&env, b"ct"),
        );
        assert_eq!(res, Err(Ok(OrbitError::OrderInactive)));
    }

    #[test]
    fn test_order_id_mismatch_rejected_by_public_input_binding() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0xA5; 32]);
        let k = BytesN::from_array(&env, &[0xA6; 32]);
        client.register_dkim_key(&d, &k);

        let oid = client.create_order(
            &lp,
            &404u64,
            &symbol_short!("USD"),
            &100u64,
            &50_000u64,
            &1_000_000_000i128,
            &(1_735_000_000 + 3600),
        );
        // Proof binds order_id = 999, but caller tries to claim order_id = 1
        let pub_in = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1000)),
            Bn254Fr::from_u256(U256::from_u32(&env, 999)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
        let res = client.try_claim_with_zk_proof(
            &oid,
            &user,
            &d,
            &k,
            &1000u64,
            &BytesN::from_array(&env, &[0xA7; 32]),
            &proof,
            &pub_in,
            &Bn254Fr::from_u256(U256::from_u32(&env, 5)),
            &Bytes::from_slice(&env, b"ct"),
        );
        assert_eq!(res, Err(Ok(OrbitError::InvalidZkProof)));
    }

    #[test]
    fn test_create_order_validation_bounds_and_expiry() {
        let (_env, client, _, lp, _, _, _, _) = setup_env();
        let future = 1_735_000_000 + 3600;

        // min_cents == 0
        assert_eq!(
            client.try_create_order(&lp, &1u64, &symbol_short!("USD"), &0u64, &1000u64, &100_000_000i128, &future),
            Err(Ok(OrbitError::AmountOutOfBounds))
        );
        // max_cents < min_cents
        assert_eq!(
            client.try_create_order(&lp, &1u64, &symbol_short!("USD"), &2000u64, &1000u64, &100_000_000i128, &future),
            Err(Ok(OrbitError::AmountOutOfBounds))
        );
        // zero liquidity
        assert_eq!(
            client.try_create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &1000u64, &0i128, &future),
            Err(Ok(OrbitError::AmountOutOfBounds))
        );
        // negative liquidity
        assert_eq!(
            client.try_create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &1000u64, &-50i128, &future),
            Err(Ok(OrbitError::AmountOutOfBounds))
        );
        // expires_at <= now
        assert_eq!(
            client.try_create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &1000u64, &100_000_000i128, &1_735_000_000),
            Err(Ok(OrbitError::OrderExpired))
        );
    }

    #[test]
    fn test_order_not_found_on_get_claim_and_close() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0xB1; 32]);
        let k = BytesN::from_array(&env, &[0xB2; 32]);
        client.register_dkim_key(&d, &k);

        assert_eq!(client.try_get_order(&999u64), Err(Ok(OrbitError::OrderNotFound)));
        let muxed = MuxedAddress::from(lp.clone());
        assert_eq!(
            client.try_close_order_to_muxed(&999u64, &muxed),
            Err(Ok(OrbitError::OrderNotFound))
        );

        let pub_in = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1000)),
            Bn254Fr::from_u256(U256::from_u32(&env, 999)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
        let res = client.try_claim_with_zk_proof(
            &999u64,
            &user,
            &d,
            &k,
            &1000u64,
            &BytesN::from_array(&env, &[0xB3; 32]),
            &proof,
            &pub_in,
            &Bn254Fr::from_u256(U256::from_u32(&env, 5)),
            &Bytes::from_slice(&env, b"ct"),
        );
        assert_eq!(res, Err(Ok(OrbitError::OrderNotFound)));
    }

    #[test]
    fn test_multiple_orders_auto_increment_and_isolation() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0xC1; 32]);
        let k = BytesN::from_array(&env, &[0xC2; 32]);
        client.register_dkim_key(&d, &k);
        let exp = 1_735_000_000 + 3600;

        let oid1 = client.create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &50_000u64, &1_000_000_000i128, &exp);
        let oid2 = client.create_order(&lp, &2u64, &symbol_short!("EUR"), &100u64, &50_000u64, &2_000_000_000i128, &exp);
        let oid3 = client.create_order(&lp, &3u64, &symbol_short!("GBP"), &100u64, &50_000u64, &3_000_000_000i128, &exp);
        assert_eq!((oid1, oid2, oid3), (1, 2, 3));

        // Claim $20 from order 2 only
        let pub_in = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 2000)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid2 as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 7)),
            Bn254Fr::from_u256(U256::from_u32(&env, 8)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
        client.claim_with_zk_proof(
            &oid2,
            &user,
            &d,
            &k,
            &2000u64,
            &BytesN::from_array(&env, &[0xC3; 32]),
            &proof,
            &pub_in,
            &Bn254Fr::from_u256(U256::from_u32(&env, 55)),
            &Bytes::from_slice(&env, b"ct"),
        );

        assert_eq!(client.get_order(&oid1).remaining_usdc, 1_000_000_000i128);
        assert_eq!(client.get_order(&oid1).fills_count, 0);
        assert_eq!(client.get_order(&oid2).remaining_usdc, 1_800_000_000i128);
        assert_eq!(client.get_order(&oid2).fills_count, 1);
        assert_eq!(client.get_order(&oid3).remaining_usdc, 3_000_000_000i128);
    }

    #[test]
    fn test_dkim_key_reregistration_after_revocation() {
        let (env, client, _, _, _, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0xD1; 32]);
        let k = BytesN::from_array(&env, &[0xD2; 32]);

        assert!(!client.is_dkim_key_valid(&d, &k));
        client.register_dkim_key(&d, &k);
        assert!(client.is_dkim_key_valid(&d, &k));
        client.revoke_dkim_key(&d, &k);
        assert!(!client.is_dkim_key_valid(&d, &k));
        client.register_dkim_key(&d, &k);
        assert!(client.is_dkim_key_valid(&d, &k));
    }

    #[test]
    fn test_uninitialized_contract_rejects_calls() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_timestamp(1_735_000_000);
        let lp = Address::generate(&env);
        let contract_id = env.register(OrbitRampVault, ());
        let client = OrbitRampVaultClient::new(&env, &contract_id);

        let d = BytesN::from_array(&env, &[1u8; 32]);
        let k = BytesN::from_array(&env, &[2u8; 32]);
        assert_eq!(client.try_register_dkim_key(&d, &k), Err(Ok(OrbitError::NotInitialized)));
        assert_eq!(client.try_revoke_dkim_key(&d, &k), Err(Ok(OrbitError::NotInitialized)));
        assert_eq!(
            client.try_create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &500u64, &100_000_000i128, &(1_735_000_000 + 60)),
            Err(Ok(OrbitError::NotInitialized))
        );
    }

    #[test]
    fn test_double_close_order_returns_zero_and_stays_inactive() {
        let (_env, client, _, lp, _, _, token, _) = setup_env();
        let bal_before = token.balance(&lp);
        let oid = client.create_order(
            &lp,
            &1u64,
            &symbol_short!("USD"),
            &100u64,
            &10_000u64,
            &500_000_000i128,
            &(1_735_000_000 + 3600),
        );
        let muxed = MuxedAddress::from(lp.clone());
        let first = client.close_order_to_muxed(&oid, &muxed);
        let second = client.close_order_to_muxed(&oid, &muxed);
        assert_eq!(first, 500_000_000i128);
        assert_eq!(second, 0i128);
        assert!(!client.get_order(&oid).active);
        assert_eq!(token.balance(&lp), bal_before);
    }

    #[test]
    fn test_corrupted_groth16_proof_points_a_and_c_rejected() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0xE1; 32]);
        let k = BytesN::from_array(&env, &[0xE2; 32]);
        client.register_dkim_key(&d, &k);
        let oid = client.create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &50_000u64, &1_000_000_000i128, &(1_735_000_000 + 3600));

        let pub_in = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1000)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
        let g1 = bn254_g1_gen(&env);

        // Mutate proof.a -> A + G1
        let bad_a = Groth16Proof {
            a: env.crypto().bn254().g1_add(&proof.a, &g1),
            b: proof.b.clone(),
            c: proof.c.clone(),
        };
        assert_eq!(
            client.try_claim_with_zk_proof(
                &oid, &user, &d, &k, &1000u64, &BytesN::from_array(&env, &[0xE3; 32]),
                &bad_a, &pub_in, &Bn254Fr::from_u256(U256::from_u32(&env, 5)), &Bytes::from_slice(&env, b"ct")
            ),
            Err(Ok(OrbitError::InvalidZkProof))
        );

        // Mutate proof.c -> C + G1
        let bad_c = Groth16Proof {
            a: proof.a.clone(),
            b: proof.b.clone(),
            c: env.crypto().bn254().g1_add(&proof.c, &g1),
        };
        assert_eq!(
            client.try_claim_with_zk_proof(
                &oid, &user, &d, &k, &1000u64, &BytesN::from_array(&env, &[0xE4; 32]),
                &bad_c, &pub_in, &Bn254Fr::from_u256(U256::from_u32(&env, 5)), &Bytes::from_slice(&env, b"ct")
            ),
            Err(Ok(OrbitError::InvalidZkProof))
        );
    }

    #[test]
    fn test_wrong_public_inputs_length_rejected() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0xF1; 32]);
        let k = BytesN::from_array(&env, &[0xF2; 32]);
        client.register_dkim_key(&d, &k);
        let oid = client.create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &50_000u64, &1_000_000_000i128, &(1_735_000_000 + 3600));

        let valid_pub = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1000)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &valid_pub);
        let short_pub = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1000)),
        ];
        assert_eq!(
            client.try_claim_with_zk_proof(
                &oid, &user, &d, &k, &1000u64, &BytesN::from_array(&env, &[0xF3; 32]),
                &proof, &short_pub, &Bn254Fr::from_u256(U256::from_u32(&env, 5)), &Bytes::from_slice(&env, b"ct")
            ),
            Err(Ok(OrbitError::MalformedVerifyingKey))
        );
    }

    #[test]
    fn test_amount_above_max_cents_rejected() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0x14; 32]);
        let k = BytesN::from_array(&env, &[0x15; 32]);
        client.register_dkim_key(&d, &k);
        let oid = client.create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &2000u64, &5_000_000_000i128, &(1_735_000_000 + 3600));

        let pub_in = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 2001)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
        assert_eq!(
            client.try_claim_with_zk_proof(
                &oid, &user, &d, &k, &2001u64, &BytesN::from_array(&env, &[0x16; 32]),
                &proof, &pub_in, &Bn254Fr::from_u256(U256::from_u32(&env, 5)), &Bytes::from_slice(&env, b"ct")
            ),
            Err(Ok(OrbitError::AmountOutOfBounds))
        );
    }

    #[test]
    fn test_withdraw_without_balance_zero_amount_wrong_blinding_and_double_withdraw() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let other = Address::generate(&env);
        let d = BytesN::from_array(&env, &[0x24; 32]);
        let k = BytesN::from_array(&env, &[0x25; 32]);
        client.register_dkim_key(&d, &k);
        let oid = client.create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &50_000u64, &1_000_000_000i128, &(1_735_000_000 + 3600));

        // Unfunded user
        assert_eq!(
            client.try_withdraw_confidential(&other, &1000u64, &Bn254Fr::from_u256(U256::from_u32(&env, 1))),
            Err(Ok(OrbitError::InvalidPedersenOpening))
        );

        let pub_in = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1500)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
        client.claim_with_zk_proof(
            &oid, &user, &d, &k, &1500u64, &BytesN::from_array(&env, &[0x26; 32]),
            &proof, &pub_in, &Bn254Fr::from_u256(U256::from_u32(&env, 888)), &Bytes::from_slice(&env, b"ct")
        );

        // Zero amount rejected
        assert_eq!(
            client.try_withdraw_confidential(&user, &0u64, &Bn254Fr::from_u256(U256::from_u32(&env, 888))),
            Err(Ok(OrbitError::InvalidPedersenOpening))
        );
        // Wrong blinding rejected
        assert_eq!(
            client.try_withdraw_confidential(&user, &1500u64, &Bn254Fr::from_u256(U256::from_u32(&env, 889))),
            Err(Ok(OrbitError::InvalidPedersenOpening))
        );
        // Valid withdraw succeeds once
        assert_eq!(
            client.withdraw_confidential(&user, &1500u64, &Bn254Fr::from_u256(U256::from_u32(&env, 888))),
            150_000_000i128
        );
        // Second withdraw rejected (balance cleared)
        assert_eq!(
            client.try_withdraw_confidential(&user, &1500u64, &Bn254Fr::from_u256(U256::from_u32(&env, 888))),
            Err(Ok(OrbitError::InvalidPedersenOpening))
        );
    }

    #[test]
    fn test_cross_user_isolation_and_multi_user_claims() {
        let (env, client, _, lp, user_a, _, token, _) = setup_env();
        let user_b = Address::generate(&env);
        let d = BytesN::from_array(&env, &[0x34; 32]);
        let k = BytesN::from_array(&env, &[0x35; 32]);
        client.register_dkim_key(&d, &k);
        let oid = client.create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &50_000u64, &2_000_000_000i128, &(1_735_000_000 + 3600));

        // User A claims $12.00 (blinding 101)
        let pub_a = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1200)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 10)),
            Bn254Fr::from_u256(U256::from_u32(&env, 11)),
        ];
        let (_, proof_a) = make_valid_vk_and_proof(&env, &pub_a);
        client.claim_with_zk_proof(
            &oid, &user_a, &d, &k, &1200u64, &BytesN::from_array(&env, &[0x36; 32]),
            &proof_a, &pub_a, &Bn254Fr::from_u256(U256::from_u32(&env, 101)), &Bytes::from_slice(&env, b"a")
        );

        // User B claims $33.00 (blinding 202)
        let pub_b = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3300)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 20)),
            Bn254Fr::from_u256(U256::from_u32(&env, 21)),
        ];
        let (_, proof_b) = make_valid_vk_and_proof(&env, &pub_b);
        client.claim_with_zk_proof(
            &oid, &user_b, &d, &k, &3300u64, &BytesN::from_array(&env, &[0x37; 32]),
            &proof_b, &pub_b, &Bn254Fr::from_u256(U256::from_u32(&env, 202)), &Bytes::from_slice(&env, b"b")
        );

        // User B cannot open User A's opening
        assert_eq!(
            client.try_withdraw_confidential(&user_b, &1200u64, &Bn254Fr::from_u256(U256::from_u32(&env, 101))),
            Err(Ok(OrbitError::InvalidPedersenOpening))
        );
        // Both withdraw their exact independent amounts
        client.withdraw_confidential(&user_a, &1200u64, &Bn254Fr::from_u256(U256::from_u32(&env, 101)));
        client.withdraw_confidential(&user_b, &3300u64, &Bn254Fr::from_u256(U256::from_u32(&env, 202)));
        assert_eq!(token.balance(&user_a), 120_000_000i128);
        assert_eq!(token.balance(&user_b), 330_000_000i128);
    }

    #[test]
    fn test_claim_at_exact_boundary_min_max_and_expiry_timestamp() {
        let (env, client, _, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0x44; 32]);
        let k = BytesN::from_array(&env, &[0x45; 32]);
        client.register_dkim_key(&d, &k);
        let exp = 1_735_000_500u64;
        let oid = client.create_order(&lp, &1u64, &symbol_short!("USD"), &500u64, &2500u64, &1_000_000_000i128, &exp);

        // Exact expiry timestamp is allowed (expires_at == now)
        env.ledger().set_timestamp(exp);

        // Exact min_cents = 500
        let pub_min = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 500)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof_min) = make_valid_vk_and_proof(&env, &pub_min);
        client.claim_with_zk_proof(
            &oid, &user, &d, &k, &500u64, &BytesN::from_array(&env, &[0x46; 32]),
            &proof_min, &pub_min, &Bn254Fr::from_u256(U256::from_u32(&env, 1)), &Bytes::from_slice(&env, b"m")
        );

        // Exact max_cents = 2500
        let pub_max = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 2500)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 5)),
            Bn254Fr::from_u256(U256::from_u32(&env, 6)),
        ];
        let (_, proof_max) = make_valid_vk_and_proof(&env, &pub_max);
        client.claim_with_zk_proof(
            &oid, &user, &d, &k, &2500u64, &BytesN::from_array(&env, &[0x47; 32]),
            &proof_max, &pub_max, &Bn254Fr::from_u256(U256::from_u32(&env, 2)), &Bytes::from_slice(&env, b"M")
        );

        // 1 second past expiry fails
        env.ledger().set_timestamp(exp + 1);
        let pub_late = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 500)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 7)),
            Bn254Fr::from_u256(U256::from_u32(&env, 8)),
        ];
        let (_, proof_late) = make_valid_vk_and_proof(&env, &pub_late);
        assert_eq!(
            client.try_claim_with_zk_proof(
                &oid, &user, &d, &k, &500u64, &BytesN::from_array(&env, &[0x48; 32]),
                &proof_late, &pub_late, &Bn254Fr::from_u256(U256::from_u32(&env, 3)), &Bytes::from_slice(&env, b"L")
            ),
            Err(Ok(OrbitError::OrderExpired))
        );
    }

    #[test]
    fn test_auth_required_for_admin_lp_and_withdraw() {
        let (env, client, admin, lp, user, _, _, _) = setup_env();
        let d = BytesN::from_array(&env, &[0x54; 32]);
        let k = BytesN::from_array(&env, &[0x55; 32]);

        client.register_dkim_key(&d, &k);
        assert_eq!(env.auths()[0].0, admin);

        let oid = client.create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &50_000u64, &1_000_000_000i128, &(1_735_000_000 + 3600));
        assert_eq!(env.auths()[0].0, lp);

        let pub_in = vec![
            &env,
            Bn254Fr::from_u256(U256::from_u32(&env, 1)),
            Bn254Fr::from_u256(U256::from_u32(&env, 1000)),
            Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
            Bn254Fr::from_u256(U256::from_u32(&env, 3)),
            Bn254Fr::from_u256(U256::from_u32(&env, 4)),
        ];
        let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
        client.claim_with_zk_proof(
            &oid, &user, &d, &k, &1000u64, &BytesN::from_array(&env, &[0x56; 32]),
            &proof, &pub_in, &Bn254Fr::from_u256(U256::from_u32(&env, 77)), &Bytes::from_slice(&env, b"ct")
        );

        client.withdraw_confidential(&user, &1000u64, &Bn254Fr::from_u256(U256::from_u32(&env, 77)));
        assert_eq!(env.auths()[0].0, user);

        let muxed = MuxedAddress::from(lp.clone());
        client.close_order_to_muxed(&oid, &muxed);
        assert_eq!(env.auths()[0].0, lp);
    }

    #[test]
    fn test_property_10_receipts_homomorphic_conservation_invariant() {
        let (env, client, _, lp, user, _, token, _) = setup_env();
        let d = BytesN::from_array(&env, &[0x64; 32]);
        let k = BytesN::from_array(&env, &[0x65; 32]);
        client.register_dkim_key(&d, &k);

        let initial_liq: i128 = 10_000_000_000; // $1,000.00
        let oid = client.create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &50_000u64, &initial_liq, &(1_735_000_000 + 3600));

        let amounts: [u64; 10] = [100, 250, 775, 1234, 2500, 3141, 4200, 5000, 8888, 12345];
        let mut total_cents: u64 = 0;
        let mut total_blinding: u32 = 0;

        for (i, &amt) in amounts.iter().enumerate() {
            let blind = ((i as u32) + 1) * 97 + 13;
            let mut nul = [0u8; 32];
            nul[0] = 0xAA;
            nul[31] = i as u8;
            let pub_in = vec![
                &env,
                Bn254Fr::from_u256(U256::from_u32(&env, 1)),
                Bn254Fr::from_u256(U256::from_u32(&env, amt as u32)),
                Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
                Bn254Fr::from_u256(U256::from_u32(&env, (i as u32) + 100)),
                Bn254Fr::from_u256(U256::from_u32(&env, 42)),
            ];
            let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
            client.claim_with_zk_proof(
                &oid,
                &user,
                &d,
                &k,
                &amt,
                &BytesN::from_array(&env, &nul),
                &proof,
                &pub_in,
                &Bn254Fr::from_u256(U256::from_u32(&env, blind)),
                &Bytes::from_slice(&env, b"fuzz"),
            );
            total_cents += amt;
            total_blinding += blind;
        }

        let order = client.get_order(&oid);
        assert_eq!(order.fills_count, 10);
        assert_eq!(order.remaining_usdc, initial_liq - (total_cents as i128) * 100_000i128);

        let conf = client.get_confidential_balance(&user).unwrap();
        assert_eq!(conf.credits_count, 10);

        let withdrawn = client.withdraw_confidential(
            &user,
            &total_cents,
            &Bn254Fr::from_u256(U256::from_u32(&env, total_blinding)),
        );
        assert_eq!(withdrawn, (total_cents as i128) * 100_000i128);
        assert_eq!(token.balance(&user), withdrawn);
    }

    #[test]
    fn test_property_partial_fill_then_muxed_reclaim_exact_remainder() {
        let (env, client, _, lp, user, _, token, _) = setup_env();
        let d = BytesN::from_array(&env, &[0x74; 32]);
        let k = BytesN::from_array(&env, &[0x75; 32]);
        client.register_dkim_key(&d, &k);

        let lp_start = token.balance(&lp);
        let liq: i128 = 1_000_000_000; // $100.00
        let oid = client.create_order(&lp, &1u64, &symbol_short!("USD"), &100u64, &50_000u64, &liq, &(1_735_000_000 + 3600));

        // Claim $17.25 + $32.75 = $50.00
        for (idx, (amt, blind)) in [(1725u64, 31u32), (3275u64, 69u32)].iter().enumerate() {
            let mut nul = [0xBB; 32];
            nul[0] = idx as u8;
            let pub_in = vec![
                &env,
                Bn254Fr::from_u256(U256::from_u32(&env, 1)),
                Bn254Fr::from_u256(U256::from_u32(&env, *amt as u32)),
                Bn254Fr::from_u256(U256::from_u32(&env, oid as u32)),
                Bn254Fr::from_u256(U256::from_u32(&env, idx as u32)),
                Bn254Fr::from_u256(U256::from_u32(&env, 99)),
            ];
            let (_, proof) = make_valid_vk_and_proof(&env, &pub_in);
            client.claim_with_zk_proof(
                &oid, &user, &d, &k, amt, &BytesN::from_array(&env, &nul),
                &proof, &pub_in, &Bn254Fr::from_u256(U256::from_u32(&env, *blind)), &Bytes::from_slice(&env, b"p")
            );
        }

        // LP reclaims exact $50.00 remainder via CAP-0084 MuxedAddress
        let muxed = MuxedAddress::from(lp.clone());
        let reclaimed = client.close_order_to_muxed(&oid, &muxed);
        assert_eq!(reclaimed, 500_000_000i128);
        assert_eq!(token.balance(&lp), lp_start - 500_000_000i128);

        // User still withdraws exact $50.00 confidential balance
        let withdrawn = client.withdraw_confidential(
            &user,
            &5000u64,
            &Bn254Fr::from_u256(U256::from_u32(&env, 100)),
        );
        assert_eq!(withdrawn, 500_000_000i128);
        assert_eq!(token.balance(&user), 500_000_000i128);
        // Vault conservation: exact 0 stroops left stranded
        assert_eq!(token.balance(&client.address), 0i128);
    }
}
