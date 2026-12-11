//! SLH-DSA-SHA2-192s (NIST FIPS 205, Security Level 3, small signatures).

impl_slh_dsa_keypair!(
    SlhDsaSha2_192sKeypair,
    Sha2_192s,
    SlhDsaSha2_192s,
    "SLH-DSA-SHA2-192s",
    192,
    24,
    "SLH-DSA-SHA2-192s keypair (NIST FIPS 205, Security Level 3, small signatures)."
);
