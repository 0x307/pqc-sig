//! SLH-DSA-SHAKE-128s (NIST FIPS 205, Security Level 1, small signatures).

impl_slh_dsa_keypair!(
    SlhDsaShake128sKeypair,
    Shake128s,
    SlhDsaShake128s,
    "SLH-DSA-SHAKE-128s",
    128,
    16,
    "SLH-DSA-SHAKE-128s keypair (NIST FIPS 205, Security Level 1, small signatures)."
);
