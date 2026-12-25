//! SLH-DSA-SHA2-128s (NIST FIPS 205, Security Level 1, small signatures).

impl_slh_dsa_keypair!(
    SlhDsaSha2_128sKeypair,
    Sha2_128s,
    SlhDsaSha2_128s,
    "SLH-DSA-SHA2-128s",
    128,
    16,
    "SLH-DSA-SHA2-128s keypair (NIST FIPS 205, Security Level 1, small signatures)."
);
