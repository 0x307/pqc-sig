//! `ML-DSA-65-ES256` against `draft-ietf-jose-pq-composite-sigs-07` (23 November 2026).
//!
//! The draft's Appendix A.1 Figure 3 is the only third-party vector there is for this
//! algorithm; it is stored under `tests/vectors/jose/`.

use base64ct::{Base64UrlUnpadded, Encoding};
use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::jose::composite::{
    message_representative, COMPOSITE_LABEL, COMPOSITE_PREFIX, ML_DSA_65_SIGNATURE_LEN,
};
use pqc_sig::jose::jws::{header_alg, sign_compact, verify_compact};
use pqc_sig::jose::{AkpJwk, CompositeKeypair, CompositePublicKey, JoseAlg};
use pqc_sig::types::{SigAlgorithm, Signature};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

fn vector() -> Value {
    serde_json::from_str(include_str!(
        "vectors/jose/draft-ietf-jose-pq-composite-sigs-07-ml-dsa-65-es256.json"
    ))
    .unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}

fn draft_keypair(v: &Value) -> CompositeKeypair {
    let seed: [u8; 32] = hex::decode(s(v, "mldsa_seed")).unwrap().try_into().unwrap();
    let d: [u8; 32] = hex::decode(s(v, "ecdsa_d")).unwrap().try_into().unwrap();
    CompositeKeypair::from_seeds(&seed, &d).unwrap()
}

/// The draft's JWK, written in the order this crate emits.
fn draft_jwk_json(v: &Value) -> String {
    let j = &v["jwk"];
    format!(
        r#"{{"kid":"{}","kty":"AKP","alg":"{}","pub":"{}","priv":"{}"}}"#,
        s(j, "kid"),
        s(j, "alg"),
        s(j, "pub"),
        s(j, "priv")
    )
}

fn flip(mut s: Vec<u8>, i: usize) -> Vec<u8> {
    s[i] ^= 0x01;
    s
}

#[test]
fn keys_from_the_draft_seeds_match_the_draft_example() {
    let v = vector();
    let pair = draft_keypair(&v);
    assert_eq!(
        pair.public_key().as_bytes(),
        hex::decode(s(&v, "raw_composite_public_key")).unwrap()
    );
    assert_eq!(
        pair.private_key_bytes().to_vec(),
        Base64UrlUnpadded::decode_vec(s(&v["jwk"], "priv")).unwrap()
    );
    assert_eq!(pair.private_key_bytes().len(), 83);
    assert_eq!(pair.public_key().as_bytes().len(), 2017);
}

#[test]
fn draft_jwk_decodes_and_reencodes_byte_for_byte() {
    let v = vector();
    let json = draft_jwk_json(&v);
    let jwk = AkpJwk::from_json(&json).unwrap();
    assert_eq!(jwk.alg(), JoseAlg::MlDsa65Es256);
    assert_eq!(jwk.to_json(), json);
    // Our own encoding of the same key, with the draft's kid, is the same bytes.
    let ours = draft_keypair(&v).to_jwk().with_kid(s(&v["jwk"], "kid"));
    assert_eq!(ours.to_json(), json);
    // The decoded key is a working keypair.
    assert_eq!(
        jwk.composite_keypair().unwrap().public_key(),
        draft_keypair(&v).public_key()
    );
    // The public form round-trips too and carries no priv.
    let public = jwk.to_public().to_json();
    assert!(!public.contains("priv"));
    assert_eq!(AkpJwk::from_json(&public).unwrap().to_json(), public);
}

/// RFC 7638 over the draft's own key: the draft's `kid` is the SHA-256 thumbprint of
/// `{"alg","kty","pub"}`, which is what RFC 9964 specifies for AKP keys.
#[test]
fn draft_kid_is_the_rfc7638_thumbprint() {
    let v = vector();
    let jwk = AkpJwk::from_json(&draft_jwk_json(&v)).unwrap();
    assert_eq!(jwk.thumbprint_b64(), s(&v["jwk"], "kid"));
    assert_eq!(
        jwk.thumbprint_uri(),
        format!(
            "urn:ietf:params:oauth:jwk-thumbprint:sha-256:{}",
            s(&v["jwk"], "kid")
        )
    );
    assert_eq!(jwk.to_public().thumbprint(), jwk.thumbprint());
}

#[test]
fn message_representative_matches_the_draft() {
    let v = vector();
    let to_be_signed = hex::decode(s(&v, "raw_to_be_signed")).unwrap();
    // The signing input is the JWS header and payload segments.
    let jws = s(&v, "jws");
    let mut parts = jws.split('.');
    let signing_input = format!("{}.{}", parts.next().unwrap(), parts.next().unwrap());
    assert_eq!(to_be_signed, signing_input.as_bytes());

    let m_prime = message_representative(&to_be_signed);
    assert_eq!(
        m_prime,
        hex::decode(s(&v, "raw_message_representative")).unwrap()
    );
    assert_eq!(m_prime.len(), 32 + 33 + 1 + 64);
    assert_eq!(&m_prime[..32], COMPOSITE_PREFIX);
    assert_eq!(&m_prime[32..65], COMPOSITE_LABEL);
    assert_eq!(
        m_prime[65], 0x00,
        "the context length byte is zero for JOSE"
    );
    assert_eq!(&m_prime[66..], Sha512::digest(&to_be_signed).as_slice());
}

#[test]
fn the_drafts_own_jws_verifies() {
    let v = vector();
    let jwk = AkpJwk::from_json(&draft_jwk_json(&v)).unwrap().to_public();
    let out = verify_compact(&jwk, s(&v, "jws")).expect("draft example must verify");
    assert_eq!(out.kid.as_deref(), Some(s(&v["jwk"], "kid")));
    assert_eq!(
        out.payload,
        b"It's a dangerous business, Frodo, going out your door."
    );
    assert_eq!(header_alg(s(&v, "jws")).unwrap(), "ML-DSA-65-ES256");

    // The raw signature value is the one embedded in the JWS.
    let sig = hex::decode(s(&v, "raw_composite_signature")).unwrap();
    let embedded = Base64UrlUnpadded::decode_vec(s(&v, "jws").rsplit('.').next().unwrap()).unwrap();
    assert_eq!(sig, embedded);
    assert!(sig.len() > ML_DSA_65_SIGNATURE_LEN && sig.len() <= ML_DSA_65_SIGNATURE_LEN + 72);
}

#[test]
fn a_one_byte_change_to_the_drafts_jws_fails_everywhere() {
    let v = vector();
    let jwk = AkpJwk::from_json(&draft_jwk_json(&v)).unwrap().to_public();
    let pk = CompositePublicKey::from_bytes(jwk.public_bytes()).unwrap();
    let to_be_signed = hex::decode(s(&v, "raw_to_be_signed")).unwrap();
    let sig = hex::decode(s(&v, "raw_composite_signature")).unwrap();
    pk.verify(&to_be_signed, &sig)
        .expect("control: untouched passes");

    assert!(
        pk.verify(&flip(to_be_signed.clone(), 5), &sig).is_err(),
        "message"
    );
    assert!(
        pk.verify(&to_be_signed, &flip(sig.clone(), 10)).is_err(),
        "ML-DSA half"
    );
    let last = sig.len() - 1;
    assert!(
        pk.verify(&to_be_signed, &flip(sig.clone(), last)).is_err(),
        "ES256 half (s)"
    );
    assert!(
        pk.verify(
            &to_be_signed,
            &flip(sig.clone(), ML_DSA_65_SIGNATURE_LEN + 10)
        )
        .is_err(),
        "ES256 half (r)"
    );
}

/// Pins the pre-hash decision with the draft's data. With the SHA-512 pre-hash of Table 4,
/// Table 6's label and the example, the ML-DSA half verifies; with a SHA-256 pre-hash, the
/// reading the name `ES256` invites, it does not.
#[test]
fn sha512_is_the_pre_hash_and_sha256_would_not_verify() {
    let v = vector();
    let to_be_signed = hex::decode(s(&v, "raw_to_be_signed")).unwrap();
    let sig = hex::decode(s(&v, "raw_composite_signature")).unwrap();
    let pk = draft_keypair(&v).public_key().ml_dsa_public_key();
    let ml = Signature::new(
        SigAlgorithm::MlDsa65,
        sig[..ML_DSA_65_SIGNATURE_LEN].to_vec(),
    );

    let build = |ph: &[u8]| {
        let mut m = Vec::new();
        m.extend_from_slice(COMPOSITE_PREFIX);
        m.extend_from_slice(COMPOSITE_LABEL);
        m.push(0);
        m.extend_from_slice(ph);
        m
    };
    let sha512 = build(&Sha512::digest(&to_be_signed));
    let sha256 = build(&Sha256::digest(&to_be_signed));
    MlDsa65Keypair::verify_ctx(&pk, COMPOSITE_LABEL, &sha512, &ml).expect("SHA-512 pre-hash");
    assert!(MlDsa65Keypair::verify_ctx(&pk, COMPOSITE_LABEL, &sha256, &ml).is_err());
    // The ML-DSA context is the label, not empty.
    assert!(MlDsa65Keypair::verify_ctx(&pk, &[], &sha512, &ml).is_err());
}

/// Table 4 of the draft against the draft's five JOSE examples: the pre-hash length inside
/// each `M'` must be the Table 4 pre-hash. `KNOWN_DEVIATIONS` lists any example that does not
/// match; it is empty because none does not.
#[test]
fn table_4_agrees_with_every_example_in_the_draft() {
    // (alg, Table 4 pre-hash, digest bytes, Table 6 label)
    const TABLE_4: &[(&str, &str, usize, &str)] = &[
        (
            "ML-DSA-44-ES256",
            "SHA256",
            32,
            "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
        ),
        (
            "ML-DSA-65-ES256",
            "SHA512",
            64,
            "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
        ),
        (
            "ML-DSA-65-ES384",
            "SHA512",
            64,
            "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
        ),
        (
            "ML-DSA-87-ES384",
            "SHA512",
            64,
            "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        ),
        (
            "ML-DSA-44-Ed25519",
            "SHA512",
            64,
            "COMPSIG-MLDSA44-Ed25519-SHA512",
        ),
    ];
    // Examples whose M' disagrees with Table 4, as (alg, what differs). The five examples
    // were checked and none disagrees.
    const KNOWN_DEVIATIONS: &[(&str, &str)] = &[];

    let reps: Value = serde_json::from_str(include_str!(
        "vectors/jose/draft-ietf-jose-pq-composite-sigs-07-message-representatives.json"
    ))
    .unwrap();
    for (alg, name, digest_len, label) in TABLE_4 {
        let entry = reps
            .as_object()
            .unwrap()
            .values()
            .find(|e| e["alg"] == *alg)
            .unwrap_or_else(|| panic!("no example for {alg}"));
        let m_prime = hex::decode(s(entry, "raw_message_representative")).unwrap();
        let to_be_signed = hex::decode(s(entry, "raw_to_be_signed")).unwrap();
        let expected_len = 32 + label.len() + 1 + digest_len;
        let ph = &m_prime[32 + label.len() + 1..];
        let matches = m_prime.len() == expected_len
            && &m_prime[..32] == COMPOSITE_PREFIX
            && &m_prime[32..32 + label.len()] == label.as_bytes()
            && m_prime[32 + label.len()] == 0
            && match *name {
                "SHA256" => ph == Sha256::digest(&to_be_signed).as_slice(),
                _ => ph == Sha512::digest(&to_be_signed).as_slice(),
            };
        let known = KNOWN_DEVIATIONS.iter().any(|(a, _)| a == alg);
        assert!(
            matches || known,
            "{alg}: example M' disagrees with Table 4 ({name}) and is not a listed deviation"
        );
        assert!(
            !(matches && known),
            "{alg} is listed as a deviation but matches"
        );
    }
}

fn pair() -> CompositeKeypair {
    let mut seed = [0u8; 32];
    let mut d = [0u8; 32];
    for i in 0..32 {
        seed[i] = 0x10 + i as u8;
        d[i] = 0x80 + i as u8;
    }
    CompositeKeypair::from_seeds(&seed, &d).unwrap()
}

#[test]
fn sign_and_verify_round_trip_through_jws() {
    let jwk = pair().to_jwk().with_thumbprint_kid();
    let token = sign_compact(&jwk, b"{\"hello\":\"world\"}").unwrap();
    let out = verify_compact(&jwk.to_public(), &token).unwrap();
    assert_eq!(out.payload, b"{\"hello\":\"world\"}");
    assert_eq!(out.kid.as_deref(), Some(jwk.thumbprint_uri().as_str()));
    // Deterministic.
    assert_eq!(token, sign_compact(&jwk, b"{\"hello\":\"world\"}").unwrap());
    // Another key refuses it.
    let other = CompositeKeypair::generate(&mut rand::rngs::OsRng)
        .unwrap()
        .to_jwk();
    assert!(verify_compact(&other.to_public(), &token).is_err());
}

#[test]
fn private_key_serialization_is_strict() {
    let good = pair().private_key_bytes().to_vec();
    CompositeKeypair::from_private_key_bytes(&good).expect("control");
    for (label, bad) in [
        ("short", good[..82].to_vec()),
        ("long", [good.clone(), vec![0]].concat()),
        ("version byte", {
            let mut b = good.clone();
            b[32 + 4] = 2;
            b
        }),
        ("curve oid", {
            let mut b = good.clone();
            b[82] ^= 1;
            b
        }),
        ("zero scalar", {
            let mut b = good.clone();
            b[39..71].fill(0);
            b
        }),
    ] {
        assert!(
            CompositeKeypair::from_private_key_bytes(&bad).is_err(),
            "{label}"
        );
    }
}

#[test]
fn public_key_serialization_is_strict() {
    let good = pair().public_key().as_bytes().to_vec();
    CompositePublicKey::from_bytes(&good).expect("control");
    assert!(CompositePublicKey::from_bytes(&good[..2016]).is_err());
    assert!(CompositePublicKey::from_bytes(&[good.clone(), vec![0]].concat()).is_err());
    let mut compressed_tag = good.clone();
    compressed_tag[1952] = 0x02;
    assert!(CompositePublicKey::from_bytes(&compressed_tag).is_err());
    let mut off_curve = good.clone();
    off_curve[2016] ^= 1;
    assert!(CompositePublicKey::from_bytes(&off_curve).is_err());
}

#[test]
fn jwk_priv_of_another_key_is_refused() {
    let a = pair().to_jwk().to_json();
    let b = CompositeKeypair::generate(&mut rand::rngs::OsRng)
        .unwrap()
        .to_jwk()
        .to_json();
    let a_priv = a.find("\"priv\":\"").unwrap();
    let b_priv = b.find("\"priv\":\"").unwrap();
    let mixed = format!("{}{}", &a[..a_priv], &b[b_priv..]);
    AkpJwk::from_json(&a).expect("control");
    assert!(AkpJwk::from_json(&mixed).is_err());
}

// ── Bare algorithms are refused where the composite is expected ──────────────

/// A JWS signed with pure ML-DSA-65 under the composite key's own ML-DSA seed, and a JWS
/// carrying a bare ES256 signature under the composite key's own P-256 key, are refused by
/// the composite verifier. Each verifies under its own algorithm (the controls).
#[test]
fn bare_ml_dsa_and_bare_es256_are_refused_where_the_composite_is_expected() {
    use p256::ecdsa::{
        signature::{Signer, Verifier},
        Signature as P256Sig, SigningKey, VerifyingKey,
    };

    let seed = [0x21u8; 32];
    let d = [0x42u8; 32];
    let pair = CompositeKeypair::from_seeds(&seed, &d).unwrap();
    let composite = pair.to_jwk();
    let composite_pub = composite.to_public();
    let payload = b"payload";

    // Bare ML-DSA-65 token over the composite's ML-DSA key.
    let ml_keypair = MlDsa65Keypair::from_secret_key_bytes(&seed).unwrap();
    let ml_jwk = AkpJwk::from_ml_dsa_65_keypair(&ml_keypair).unwrap();
    let bare_ml = sign_compact(&ml_jwk, payload).unwrap();
    verify_compact(&ml_jwk.to_public(), &bare_ml)
        .expect("control: bare ML-DSA-65 verifies as ML-DSA-65");
    assert!(
        verify_compact(&composite_pub, &bare_ml).is_err(),
        "composite key, bare ML-DSA-65 token"
    );

    // The same bare signature bytes under a composite header: the header says composite but
    // the signature is a bare ML-DSA one, so it is refused on length.
    let ml_sig = Base64UrlUnpadded::decode_vec(bare_ml.rsplit('.').next().unwrap()).unwrap();
    let header = Base64UrlUnpadded::encode_string(br#"{"alg":"ML-DSA-65-ES256"}"#);
    let body = Base64UrlUnpadded::encode_string(payload);
    let forged = format!(
        "{header}.{body}.{}",
        Base64UrlUnpadded::encode_string(&ml_sig)
    );
    assert!(
        verify_compact(&composite_pub, &forged).is_err(),
        "bare ML-DSA bytes in a composite token"
    );

    // Bare ES256 (RFC 7518: r || s, 64 bytes) under the composite's P-256 key.
    let es256_key = SigningKey::from_slice(&d).unwrap();
    let h = Base64UrlUnpadded::encode_string(br#"{"alg":"ES256"}"#);
    let input = format!("{h}.{body}");
    let es_sig: P256Sig = es256_key.sign(input.as_bytes());
    VerifyingKey::from(&es256_key)
        .verify(input.as_bytes(), &es_sig)
        .expect("control: bare ES256 verifies as ES256");
    let es256_token = format!(
        "{input}.{}",
        Base64UrlUnpadded::encode_string(&es_sig.to_bytes())
    );
    assert!(
        verify_compact(&composite_pub, &es256_token).is_err(),
        "ES256 token, composite key"
    );
    assert!(
        verify_compact(&ml_jwk.to_public(), &es256_token).is_err(),
        "ES256 token, ML-DSA key"
    );

    // Same ES256 bytes dressed in a composite header: wrong length, refused.
    let dressed = format!(
        "{header}.{body}.{}",
        Base64UrlUnpadded::encode_string(&es_sig.to_bytes())
    );
    assert!(verify_compact(&composite_pub, &dressed).is_err());

    // The composite token does not verify as bare ML-DSA-65 either (alg mismatch).
    let token = sign_compact(&composite, payload).unwrap();
    verify_compact(&composite_pub, &token).expect("control: composite verifies as composite");
    assert!(verify_compact(&ml_jwk.to_public(), &token).is_err());

    // Anything else in `alg` is refused by both.
    for alg in [
        "none",
        "HS256",
        "ES256",
        "ML-DSA-44",
        "ml-dsa-65-es256",
        "ML-DSA-65-ES256 ",
    ] {
        let h = Base64UrlUnpadded::encode_string(format!("{{\"alg\":\"{alg}\"}}").as_bytes());
        let tok = format!("{h}.{body}.{}", token.rsplit('.').next().unwrap());
        assert!(verify_compact(&composite_pub, &tok).is_err(), "{alg}");
        assert!(verify_compact(&ml_jwk.to_public(), &tok).is_err(), "{alg}");
    }
}

// ── The empty context ────────────────────────────────────────────────────────

/// RFC 9964: ML-DSA signs the JWS signing input with the empty context. A signature made
/// with a non-empty context fails JOSE verification; the empty-context one passes.
#[test]
fn pure_ml_dsa_jws_uses_the_empty_context() {
    let keypair = MlDsa65Keypair::from_secret_key_bytes(&[0x33u8; 32]).unwrap();
    let jwk = AkpJwk::from_ml_dsa_65_keypair(&keypair).unwrap();
    let header = Base64UrlUnpadded::encode_string(br#"{"alg":"ML-DSA-65"}"#);
    let body = Base64UrlUnpadded::encode_string(b"payload");
    let input = format!("{header}.{body}");
    let token =
        |sig: &Signature| format!("{input}.{}", Base64UrlUnpadded::encode_string(&sig.bytes));

    let empty = keypair
        .sign_ctx_deterministic(&[], input.as_bytes())
        .unwrap();
    verify_compact(&jwk.to_public(), &token(&empty)).expect("control: empty context passes");
    // Our own signer produces exactly that signature.
    assert_eq!(sign_compact(&jwk, b"payload").unwrap(), token(&empty));

    let ctx = keypair
        .sign_ctx_deterministic(b"some-app-context", input.as_bytes())
        .unwrap();
    assert!(verify_compact(&jwk.to_public(), &token(&ctx)).is_err());
    // Plain ML-DSA verification with that context accepts it, so the failure is the context.
    MlDsa65Keypair::verify_ctx(
        &jwk.ml_dsa_65_public_key(),
        b"some-app-context",
        input.as_bytes(),
        &ctx,
    )
    .unwrap();
}

#[test]
fn jws_header_rules() {
    let pair = pair();
    let jwk = pair.to_jwk().to_public();
    let body = Base64UrlUnpadded::encode_string(b"x");
    // A token with a valid composite signature over whatever header is given, so that a
    // refusal can only come from the header rule.
    let mk = |header: &str| {
        let h = Base64UrlUnpadded::encode_string(header.as_bytes());
        let input = format!("{h}.{body}");
        let sig = pair.sign(input.as_bytes()).unwrap();
        format!("{input}.{}", Base64UrlUnpadded::encode_string(&sig))
    };
    let good = mk(r#"{"alg":"ML-DSA-65-ES256"}"#);
    verify_compact(&jwk, &good).expect("control");
    verify_compact(
        &jwk,
        &mk(r#"{"alg":"ML-DSA-65-ES256","kid":"k","typ":"JWT"}"#),
    )
    .expect("extra headers are fine");
    assert!(
        verify_compact(&jwk, &mk(r#"{"alg":"ML-DSA-65-ES256","crit":["x"],"x":1}"#)).is_err(),
        "crit"
    );
    assert!(
        verify_compact(&jwk, &mk(r#"{"kid":"a"}"#)).is_err(),
        "no alg"
    );
    assert!(
        verify_compact(
            &jwk,
            &mk(r#"{"alg":"ML-DSA-65-ES256","alg":"ML-DSA-65-ES256"}"#)
        )
        .is_err(),
        "duplicate alg"
    );
    assert!(
        verify_compact(&jwk, &format!("{good}.extra")).is_err(),
        "four parts"
    );
    assert!(verify_compact(&jwk, "a.b").is_err(), "two parts");
    assert!(
        verify_compact(&jwk, &format!("{good}=")).is_err(),
        "padding"
    );
}

/// A known-answer check on the ML-DSA half: deterministic ML-DSA over `M'` with the label as
/// context reproduces the draft's ML-DSA signature byte for byte. The ECDSA half is not
/// compared: the draft's example was not made with an RFC 6979 nonce, so its bytes differ,
/// and both verify.
#[test]
fn ml_dsa_half_reproduces_the_drafts_signature() {
    let v = vector();
    let pair = draft_keypair(&v);
    let to_be_signed = hex::decode(s(&v, "raw_to_be_signed")).unwrap();
    let ours = pair.sign(&to_be_signed).unwrap();
    let theirs = hex::decode(s(&v, "raw_composite_signature")).unwrap();
    assert_eq!(
        ours[..ML_DSA_65_SIGNATURE_LEN],
        theirs[..ML_DSA_65_SIGNATURE_LEN]
    );
    assert_ne!(
        ours[ML_DSA_65_SIGNATURE_LEN..],
        theirs[ML_DSA_65_SIGNATURE_LEN..]
    );
    pair.public_key().verify(&to_be_signed, &ours).unwrap();
}

/// ECDSA is malleable. The draft's own example is high-S, so standard verification accepts it
/// and strict verification refuses it; tokens this crate signs are low-S and pass both.
#[test]
fn strict_verification_refuses_the_drafts_high_s_example_but_not_our_tokens() {
    use pqc_sig::jose::composite::signature_is_low_s;
    use pqc_sig::jose::jws::verify_compact_strict;

    let v = vector();
    let jwk = AkpJwk::from_json(&draft_jwk_json(&v)).unwrap();
    let public = jwk.to_public();
    let draft_sig = hex::decode(s(&v, "raw_composite_signature")).unwrap();
    assert!(!signature_is_low_s(&draft_sig).unwrap());
    verify_compact(&public, s(&v, "jws")).expect("standard verify accepts the draft example");
    assert!(verify_compact_strict(&public, s(&v, "jws")).is_err());

    let ours = sign_compact(&jwk, b"payload").unwrap();
    verify_compact(&public, &ours).unwrap();
    verify_compact_strict(&public, &ours).expect("our own token is low-S");
    let sig = Base64UrlUnpadded::decode_vec(ours.rsplit('.').next().unwrap()).unwrap();
    assert!(signature_is_low_s(&sig).unwrap());
}
