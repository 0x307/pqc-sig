//! SLH-DSA-SHA2-256f (NIST FIPS 205, Security Level 5, fast signing).

impl_slh_dsa_keypair!(
    SlhDsaSha2_256fKeypair,
    Sha2_256f,
    SlhDsaSha2_256f,
    "SLH-DSA-SHA2-256f",
    256,
    32,
    "SLH-DSA-SHA2-256f keypair (NIST FIPS 205, Security Level 5, fast signing)."
);
