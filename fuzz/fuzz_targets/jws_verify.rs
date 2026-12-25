//! Compact JWS decode and verify, against a fixed ML-DSA-65 key and a fixed composite key.
//! Arbitrary input must return an error or a `Verified`, never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::jose::jws;
use pqc_sig::jose::{AkpJwk, CompositeKeypair};
use std::sync::OnceLock;

fn keys() -> &'static (AkpJwk, AkpJwk) {
    static KEYS: OnceLock<(AkpJwk, AkpJwk)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let seed = [7u8; 32];
        let pure = AkpJwk::from_ml_dsa_65_public(
            &MlDsa65Keypair::from_secret_key_bytes(&seed)
                .unwrap()
                .public_key(),
        )
        .unwrap();
        let mut d = [0u8; 32];
        d[31] = 9;
        let composite =
            AkpJwk::from_composite_public(&CompositeKeypair::from_seeds(&seed, &d).unwrap().public_key());
        (pure, composite)
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(token) = core::str::from_utf8(data) else {
        return;
    };
    let (pure, composite) = keys();
    let _ = jws::header_alg(token);
    for jwk in [pure, composite] {
        let _ = jws::verify_compact(jwk, token);
        let _ = jws::verify_compact_strict(jwk, token);
    }
});
