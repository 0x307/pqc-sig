//! SLH-DSA-SHAKE-192f (NIST FIPS 205, Security Level 3, fast signing).

impl_slh_dsa_keypair!(
    SlhDsaShake192fKeypair,
    Shake192f,
    SlhDsaShake192f,
    "SLH-DSA-SHAKE-192f",
    192,
    24,
    "SLH-DSA-SHAKE-192f keypair (NIST FIPS 205, Security Level 3, fast signing)."
);
