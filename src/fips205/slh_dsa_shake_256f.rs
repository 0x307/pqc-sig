//! SLH-DSA-SHAKE-256f (NIST FIPS 205, Security Level 5, fast signing).

impl_slh_dsa_keypair!(
    SlhDsaShake256fKeypair,
    Shake256f,
    SlhDsaShake256f,
    "SLH-DSA-SHAKE-256f",
    256,
    32,
    "SLH-DSA-SHAKE-256f keypair (NIST FIPS 205, Security Level 5, fast signing)."
);
