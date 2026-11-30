//! AKP JWK encoding for ML-DSA-65 (RFC 9964) and RFC 7638 / RFC 9278 thumbprints.

use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::jose::{AkpJwk, JoseAlg, THUMBPRINT_URI_PREFIX};

const SEED_ZERO: [u8; 32] = [0u8; 32];
const SEED_COUNT: [u8; 32] = {
    let mut s = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        s[i] = i as u8;
        i += 1;
    }
    s
};

fn keypair(seed: &[u8; 32]) -> MlDsa65Keypair {
    MlDsa65Keypair::from_secret_key_bytes(seed).unwrap()
}

fn draft_vector() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "vectors/jose/draft-ietf-jose-pq-composite-sigs-07-ml-dsa-65-es256.json"
    ))
    .unwrap()
}

/// Third-party key generation check: the first 1952 bytes of the draft's composite public key
/// for ML-DSA seed 0x00..00 are the ML-DSA-65 public key for that seed.
#[test]
fn seed_zero_public_key_matches_the_draft_example() {
    let v = draft_vector();
    let composite_pub = hex::decode(v["raw_composite_public_key"].as_str().unwrap()).unwrap();
    assert_eq!(composite_pub.len(), 1952 + 65);
    let ours = keypair(&SEED_ZERO).public_key();
    assert_eq!(ours.bytes, composite_pub[..1952]);
}

/// Hand-computed with Python hashlib over the printed input, not with this crate:
/// sha256 of `{"alg":"ML-DSA-65","kty":"AKP","pub":"<base64url of seed-zero pk>"}`.
#[test]
fn thumbprint_matches_hand_computed_vector() {
    let jwk = AkpJwk::from_ml_dsa_65_keypair(&keypair(&SEED_ZERO)).unwrap();
    let input = jwk.thumbprint_input();
    assert!(input.starts_with(r#"{"alg":"ML-DSA-65","kty":"AKP","pub":"QksvJn5Y1bO0TXGs"#));
    assert_eq!(
        jwk.thumbprint_b64(),
        "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"
    );
    assert_eq!(
        jwk.thumbprint_uri(),
        "urn:ietf:params:oauth:jwk-thumbprint:sha-256:Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"
    );
    assert!(jwk.thumbprint_uri().starts_with(THUMBPRINT_URI_PREFIX));
}

#[test]
fn thumbprint_ignores_kid_and_priv_and_tracks_the_key() {
    let full = AkpJwk::from_ml_dsa_65_keypair(&keypair(&SEED_COUNT)).unwrap();
    let public = full.to_public().with_kid("anything");
    assert_eq!(full.thumbprint(), public.thumbprint());
    let other = AkpJwk::from_ml_dsa_65_keypair(&keypair(&SEED_ZERO)).unwrap();
    assert_ne!(full.thumbprint(), other.thumbprint());
    // The thumbprint is the SHA-256 of the printed input, nothing else.
    use sha2::{Digest, Sha256};
    assert_eq!(
        full.thumbprint().as_slice(),
        Sha256::digest(full.thumbprint_input()).as_slice()
    );
}

#[test]
fn private_jwk_round_trips_byte_for_byte() {
    let jwk = AkpJwk::from_ml_dsa_65_keypair(&keypair(&SEED_COUNT))
        .unwrap()
        .with_thumbprint_kid();
    let json = jwk.to_json();
    let back = AkpJwk::from_json(&json).unwrap();
    assert_eq!(back, jwk);
    assert_eq!(back.to_json(), json);
    assert_eq!(back.alg(), JoseAlg::MlDsa65);
    assert_eq!(back.kid(), Some(jwk.thumbprint_uri().as_str()));
    assert!(back.has_private());
    // The restored key signs and the public key verifies.
    let sig = back
        .ml_dsa_65_keypair()
        .unwrap()
        .sign_deterministic(b"m")
        .unwrap();
    MlDsa65Keypair::verify(&back.ml_dsa_65_public_key(), b"m", &sig).unwrap();
}

#[test]
fn public_jwk_round_trips_byte_for_byte_and_has_no_priv() {
    let jwk = AkpJwk::from_ml_dsa_65_public(&keypair(&SEED_ZERO).public_key()).unwrap();
    let json = jwk.to_json();
    assert!(!json.contains("priv"));
    assert!(json.starts_with(r#"{"kty":"AKP","alg":"ML-DSA-65","pub":""#));
    let back = AkpJwk::from_json(&json).unwrap();
    assert_eq!(back.to_json(), json);
    assert!(!back.has_private());
    assert!(back.ml_dsa_65_keypair().is_err());
}

#[test]
fn kid_with_json_escapes_round_trips() {
    let jwk = AkpJwk::from_ml_dsa_65_public(&keypair(&SEED_ZERO).public_key())
        .unwrap()
        .with_kid("a\"b\\c\n\u{00e9}");
    let json = jwk.to_json();
    assert_eq!(AkpJwk::from_json(&json).unwrap().to_json(), json);
    assert_eq!(
        AkpJwk::from_json(&json).unwrap().kid(),
        Some("a\"b\\c\n\u{00e9}")
    );
}

#[test]
fn registered_optional_members_are_accepted_and_dropped() {
    let jwk = AkpJwk::from_ml_dsa_65_public(&keypair(&SEED_ZERO).public_key()).unwrap();
    let json = jwk.to_json();
    let with_ops = json.replacen('{', r#"{"key_ops":["verify"],"ext":true,"use":"sig","#, 1);
    assert_eq!(AkpJwk::from_json(&with_ops).unwrap().to_json(), json);
}

fn good_json() -> String {
    AkpJwk::from_ml_dsa_65_keypair(&keypair(&SEED_COUNT))
        .unwrap()
        .to_json()
}

#[test]
fn decode_rejects_malformed_keys() {
    let good = good_json();
    AkpJwk::from_json(&good).expect("control: untouched JWK decodes");

    let reject = |label: &str, json: String| {
        assert!(
            AkpJwk::from_json(&json).is_err(),
            "{label} must be rejected: {json:.120}"
        );
    };

    reject(
        "wrong kty",
        good.replace(r#""kty":"AKP""#, r#""kty":"OKP""#),
    );
    reject(
        "unknown alg",
        good.replace(r#""alg":"ML-DSA-65""#, r#""alg":"ML-DSA-44""#),
    );
    reject(
        "lowercase alg",
        good.replace(r#""alg":"ML-DSA-65""#, r#""alg":"ml-dsa-65""#),
    );
    reject("unknown member", good.replacen('{', r#"{"x":"y","#, 1));
    reject(
        "duplicate member",
        good.replacen('{', r#"{"kty":"AKP","#, 1),
    );
    reject("padded pub", {
        // 1952 bytes encode to 2603 chars, which needs one '=' of padding.
        let i = good.find(r#""pub":""#).unwrap() + 7;
        let j = i + good[i..].find('"').unwrap();
        format!("{}=={}", &good[..j], &good[j..])
    });
    reject("pub too short", {
        let i = good.find(r#""pub":""#).unwrap() + 7;
        format!("{}{}", &good[..i], &good[i + 4..])
    });
    reject("priv wrong length", {
        let i = good.find(r#""priv":""#).unwrap() + 8;
        format!("{}{}", &good[..i], &good[i + 4..])
    });
    reject("priv of a different key", {
        let other = AkpJwk::from_ml_dsa_65_keypair(&keypair(&SEED_ZERO))
            .unwrap()
            .to_json();
        let pi = other.find(r#""priv":""#).unwrap();
        let gi = good.find(r#""priv":""#).unwrap();
        format!("{}{}", &good[..gi], &other[pi..])
    });
    reject("not json", "nope".to_string());
}

#[test]
fn decode_rejects_non_canonical_base64url() {
    let good = good_json();
    // The seed is 32 bytes, 43 base64url chars; the last char carries 4 unused bits.
    let i = good.find(r#""priv":""#).unwrap() + 8;
    let j = i + good[i..].find('"').unwrap();
    let last = good.as_bytes()[j - 1] as char;
    let alt = if last == 'A' { 'B' } else { 'A' };
    let mut bad = good.clone();
    bad.replace_range(j - 1..j, &alt.to_string());
    assert!(AkpJwk::from_json(&bad).is_err());
}

#[test]
fn debug_output_never_shows_private_bytes() {
    let jwk = AkpJwk::from_ml_dsa_65_keypair(&keypair(&SEED_COUNT)).unwrap();
    let shown = format!("{jwk:?}");
    assert!(shown.contains("REDACTED"));
    let seed_b64 = {
        let json = jwk.to_json();
        let i = json.find(r#""priv":""#).unwrap() + 8;
        json[i..i + 43].to_string()
    };
    assert!(!shown.contains(&seed_b64));
}

#[test]
fn wrong_algorithm_key_is_refused() {
    let pk = pqc_sig::fips204::MlDsa44Keypair::generate(&mut rand::rngs::OsRng)
        .unwrap()
        .public_key();
    assert!(AkpJwk::from_ml_dsa_65_public(&pk).is_err());
}
