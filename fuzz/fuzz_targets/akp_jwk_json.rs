//! AKP JWK decode from arbitrary text (ML-DSA-65 and ML-DSA-65-ES256 keys alike).
//! Never panic. Where a decode succeeds, re-encoding must keep the key bytes: the `pub`,
//! `priv` and `kid` members of the re-encoded JSON must equal the ones in the input, and
//! decoding the re-encoding must give back an equal key and the same text.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqc_sig::jose::AkpJwk;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let Ok(jwk) = AkpJwk::from_json(text) else {
        return;
    };
    let out = jwk.to_json();

    // Fixed point: decoding the canonical form gives the same key and the same text.
    let again = AkpJwk::from_json(&out).expect("canonical JWK must decode");
    assert!(again == jwk, "JWK changed across a re-decode");
    assert_eq!(again.to_json(), out);

    // Member-level byte equality with the input (the input may differ in order and spacing).
    let input: serde_json::Value = serde_json::from_str(text).expect("accepted JWK is JSON");
    let output: serde_json::Value = serde_json::from_str(&out).expect("encoded JWK is JSON");
    for member in ["pub", "priv", "kid", "alg", "kty"] {
        assert_eq!(
            input.get(member),
            output.get(member),
            "member {member} changed across decode and encode"
        );
    }

    // Accessors on an accepted key must not panic either.
    let _ = jwk.thumbprint_uri();
    let _ = jwk.to_public().to_json();
    let _ = jwk.with_thumbprint_kid().to_json();
});
