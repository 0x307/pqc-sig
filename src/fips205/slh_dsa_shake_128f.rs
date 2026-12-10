//! SLH-DSA-SHAKE-128f (NIST FIPS 205, Security Level 1, fast signing).

impl_slh_dsa_keypair!(
    SlhDsaShake128fKeypair,
    Shake128f,
    SlhDsaShake128f,
    "SLH-DSA-SHAKE-128f",
    128,
    16,
    "SLH-DSA-SHAKE-128f keypair (NIST FIPS 205, Security Level 1, fast signing)."
);
