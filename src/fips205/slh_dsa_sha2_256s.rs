//! SLH-DSA-SHA2-256s (NIST FIPS 205, Security Level 5, small signatures).

impl_slh_dsa_keypair!(
    SlhDsaSha2_256sKeypair,
    Sha2_256s,
    SlhDsaSha2_256s,
    "SLH-DSA-SHA2-256s",
    256,
    32,
    "SLH-DSA-SHA2-256s keypair (NIST FIPS 205, Security Level 5, small signatures)."
);
