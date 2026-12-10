//! SLH-DSA-SHAKE-192s (NIST FIPS 205, Security Level 3, small signatures).

impl_slh_dsa_keypair!(
    SlhDsaShake192sKeypair,
    Shake192s,
    SlhDsaShake192s,
    "SLH-DSA-SHAKE-192s",
    192,
    24,
    "SLH-DSA-SHAKE-192s keypair (NIST FIPS 205, Security Level 3, small signatures)."
);
