//! SLH-DSA-SHA2-192f (NIST FIPS 205, Security Level 3, fast signing).

impl_slh_dsa_keypair!(
    SlhDsaSha2_192fKeypair,
    Sha2_192f,
    SlhDsaSha2_192f,
    "SLH-DSA-SHA2-192f",
    192,
    24,
    "SLH-DSA-SHA2-192f keypair (NIST FIPS 205, Security Level 3, fast signing)."
);
