//! AKP JWK decode with the members built from structured fuzz bytes, so mutation reaches the
//! key-length and key-validity checks instead of stopping at base64 or JSON syntax.
//! Never panic; an accepted key must re-encode to the same `pub`, `priv` and `kid`.
//!
//! Input layout (kept hand-parseable so seeds can be built from real keys):
//! `flags(1) pub_len(2, LE) pub priv_len(2, LE) priv kid(rest, UTF-8 lossy)`.
//! flags bit 0: composite alg, bit 1: has priv, bit 2: has kid.
#![no_main]

use base64ct::{Base64UrlUnpadded, Encoding};
use libfuzzer_sys::fuzz_target;
use pqc_sig::jose::AkpJwk;

fn take<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    if data.len() < 2 {
        return None;
    }
    let n = u16::from_le_bytes([data[0], data[1]]) as usize;
    let rest = &data[2..];
    let n = n.min(rest.len());
    let (head, tail) = rest.split_at(n);
    *data = tail;
    Some(head)
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, mut rest)) = data.split_first() else {
        return;
    };
    let composite = flags & 1 != 0;
    let Some(public) = take(&mut rest) else {
        return;
    };
    let Some(private) = take(&mut rest) else {
        return;
    };
    let private = (flags & 2 != 0).then_some(private);
    let kid = (flags & 4 != 0).then(|| String::from_utf8_lossy(rest).into_owned());

    let alg = if composite { "ML-DSA-65-ES256" } else { "ML-DSA-65" };
    let mut obj = serde_json::Map::new();
    obj.insert("kty".into(), "AKP".into());
    obj.insert("alg".into(), alg.into());
    if let Some(kid) = &kid {
        obj.insert("kid".into(), kid.as_str().into());
    }
    obj.insert("pub".into(), Base64UrlUnpadded::encode_string(public).into());
    if let Some(p) = private {
        obj.insert("priv".into(), Base64UrlUnpadded::encode_string(p).into());
    }
    let text = serde_json::Value::Object(obj.clone()).to_string();

    let Ok(jwk) = AkpJwk::from_json(&text) else {
        return;
    };
    let out: serde_json::Value = serde_json::from_str(&jwk.to_json()).unwrap();
    for member in ["pub", "priv", "kid", "alg", "kty"] {
        assert_eq!(obj.get(member), out.get(member), "member {member} changed");
    }
    assert_eq!(jwk.public_bytes(), public);
    assert!(AkpJwk::from_json(&jwk.to_json()).unwrap() == jwk);

    if composite {
        let _ = jwk.composite_public_key();
        let _ = jwk.composite_keypair();
    } else {
        let _ = jwk.ml_dsa_65_keypair();
        let _ = jwk.ml_dsa_65_secret_key();
    }
    let _ = jwk.thumbprint_uri();
});
