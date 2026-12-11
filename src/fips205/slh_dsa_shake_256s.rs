//! SLH-DSA-SHAKE-256s (NIST FIPS 205, Security Level 5, small signatures).

impl_slh_dsa_keypair!(
    SlhDsaShake256sKeypair,
    Shake256s,
    SlhDsaShake256s,
    "SLH-DSA-SHAKE-256s",
    256,
    32,
    "SLH-DSA-SHAKE-256s keypair (NIST FIPS 205, Security Level 5, small signatures)."
);
