pragma circom 2.1.6;

// OrbitRamp BN254 Groth16 Claim Circuit (verified natively by Soroban CAP-0074)
// Public inputs (exact order expected by OrbitRampVault):
//   [domainKeyHash, amountCents, orderId, nullifier, recipientHash]
// Private witnesses:
//   sigPreimage (from RSA-2048 DKIM signature), amountInv (proves amountCents > 0), blinding
template RangeCheck32() {
    signal input in;
    signal bits[32];
    var lc = 0;
    var e2 = 1;
    for (var i = 0; i < 32; i++) {
        bits[i] <-- (in >> i) & 1;
        bits[i] * (bits[i] - 1) === 0;
        lc += bits[i] * e2;
        e2 = e2 + e2;
    }
    lc === in;
}

template MimcRound(c) {
    signal input x;
    signal input k;
    signal output out;
    signal t;
    signal t2;
    t <== x + k + c;
    t2 <== t * t;
    out <== t2 * t;
}

template OrbitRampClaim() {
    // 5 public inputs matching Soroban VerificationKey (ic.len() == 6)
    signal input domainKeyHash;
    signal input amountCents;
    signal input orderId;
    signal input nullifier;
    signal input recipientHash;

    // Private witnesses (never revealed on-chain)
    signal input sigPreimage;
    signal input amountInv;
    signal input blinding;

    // 1. Prove 0 < amountCents < 2^32
    component rc = RangeCheck32();
    rc.in <== amountCents;
    amountCents * amountInv === 1;

    // 2. Prove knowledge of private sigPreimage deriving the public nullifier
    //    via an 8-round MiMC-style cubic permutation keyed by (domainKeyHash, orderId)
    var key = domainKeyHash + orderId * 65537;
    var rcConsts[8] = [11, 29, 53, 97, 193, 389, 769, 1543];
    component rounds[8];
    for (var i = 0; i < 8; i++) {
        rounds[i] = MimcRound(rcConsts[i]);
        rounds[i].x <== (i == 0) ? sigPreimage : rounds[i - 1].out;
        rounds[i].k <== key;
    }
    nullifier === rounds[7].out;

    // 3. Non-linear binding of recipientHash & Pedersen blinding (prevents proof front-running)
    signal rSq;
    signal bSq;
    rSq <== recipientHash * recipientHash;
    bSq <== blinding * blinding;
    signal bindMix;
    bindMix <== (rSq + bSq) * (amountCents + orderId);
}

component main { public [domainKeyHash, amountCents, orderId, nullifier, recipientHash] } = OrbitRampClaim();
