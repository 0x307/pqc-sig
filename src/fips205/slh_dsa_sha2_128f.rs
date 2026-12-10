//! SLH-DSA-SHA2-128f (NIST FIPS 205, Security Level 1, fast signing).

impl_slh_dsa_keypair!(
    SlhDsaSha2_128fKeypair,
    Sha2_128f,
    SlhDsaSha2_128f,
    "SLH-DSA-SHA2-128f",
    128,
    16,
    "SLH-DSA-SHA2-128f keypair (NIST FIPS 205, Security Level 1, fast signing)."
);
