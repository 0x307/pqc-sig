//! Compact JWS (RFC 7515) signing and verification with ML-DSA-65 and `ML-DSA-65-ES256`.
//!
//! The rules a verifier enforces here are the ones the Aethel JOSE profile needs:
//!
//! * The protected header's `alg` must equal the `alg` of the key, byte for byte. A token
//!   that says `ML-DSA-65` is refused by a composite key, a token that says `ML-DSA-65-ES256`
//!   is refused by a pure ML-DSA-65 key, and `ES256`, `none`, HMAC and everything else are
//!   refused by both. A bare ES256 signature or a bare ML-DSA-65 signature therefore never
//!   authorises where the composite is expected.
//! * ML-DSA-65 signs and verifies with the empty context (RFC 9964). The composite's
//!   application context is empty too (draft section 4.1).
//! * A header with `crit` is refused, since no extension is understood.

extern crate alloc;
use alloc::{format, string::String, vec::Vec};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::de::IgnoredAny;
use serde::Deserialize;

use crate::error::{SigError, SigResult};
use crate::fips204::MlDsa65Keypair;
use crate::types::{SigAlgorithm, Signature};

use super::jwk::{AkpJwk, JoseAlg};

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    crit: Option<IgnoredAny>,
}

/// The result of a successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The protected header's `kid`, if any.
    pub kid: Option<String>,
    /// The payload bytes.
    pub payload: Vec<u8>,
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(what: &str, s: &str) -> SigResult<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(s).map_err(|e| SigError::Base64Decode(format!("JWS {what}: {e}")))
}

/// Build the protected header JSON for a key: `{"alg":...}` plus `"kid"` when the JWK has one.
fn header_json(jwk: &AkpJwk) -> String {
    let mut out = String::from("{\"alg\":\"");
    out.push_str(jwk.alg().as_str());
    out.push('"');
    if let Some(kid) = jwk.kid() {
        out.push_str(",\"kid\":");
        out.push_str(&serde_json::to_string(kid).unwrap_or_default());
    }
    out.push('}');
    out
}

/// Sign `payload` as a compact JWS with the private key in `jwk`.
pub fn sign_compact(jwk: &AkpJwk, payload: &[u8]) -> SigResult<String> {
    let header = b64(header_json(jwk).as_bytes());
    let signing_input = format!("{header}.{}", b64(payload));
    let signature = match jwk.alg() {
        JoseAlg::MlDsa65 => {
            jwk.ml_dsa_65_keypair()?
                .sign_ctx_deterministic(&[], signing_input.as_bytes())?
                .bytes
        }
        JoseAlg::MlDsa65Es256 => jwk.composite_keypair()?.sign(signing_input.as_bytes())?,
    };
    Ok(format!("{signing_input}.{}", b64(&signature)))
}

/// The `alg` of a compact JWS's protected header, without verifying anything. Use it to pick
/// a key; never to decide what to trust.
pub fn header_alg(token: &str) -> SigResult<String> {
    let first = token.split('.').next().unwrap_or("");
    Ok(parse_header(first)?.alg)
}

fn parse_header(segment: &str) -> SigResult<Header> {
    let bytes = unb64("header", segment)?;
    let header: Header = serde_json::from_slice(&bytes)
        .map_err(|e| SigError::Serialization(format!("JWS header: {e}")))?;
    if header.crit.is_some() {
        return Err(SigError::InvalidSignature(
            "JWS header has crit, which is not understood".into(),
        ));
    }
    Ok(header)
}

/// Verify a compact JWS against `jwk` (its public part is used).
///
/// For `ML-DSA-65-ES256` this accepts a high-S ECDSA half, as the draft requires, so the same
/// message has two valid tokens. If you hash the token or its signature into an identifier,
/// use [`verify_compact_strict`] instead, or hash something else.
pub fn verify_compact(jwk: &AkpJwk, token: &str) -> SigResult<Verified> {
    verify_compact_impl(jwk, token, false)
}

/// Like [`verify_compact`], and refuses a high-S ECDSA half in `ML-DSA-65-ES256` tokens, so
/// each valid token has one canonical form. Identical to [`verify_compact`] for `ML-DSA-65`,
/// whose signatures are not malleable.
pub fn verify_compact_strict(jwk: &AkpJwk, token: &str) -> SigResult<Verified> {
    verify_compact_impl(jwk, token, true)
}

fn verify_compact_impl(jwk: &AkpJwk, token: &str, strict: bool) -> SigResult<Verified> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(SigError::InvalidSignature(format!(
            "compact JWS has {} parts, expected 3",
            parts.len()
        )));
    }
    let header = parse_header(parts[0])?;
    if header.alg != jwk.alg().as_str() {
        return Err(SigError::InvalidSignature(format!(
            "JWS alg {:?} does not match the key's alg {:?}",
            header.alg,
            jwk.alg().as_str()
        )));
    }
    let payload = unb64("payload", parts[1])?;
    let signature = unb64("signature", parts[2])?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    match jwk.alg() {
        JoseAlg::MlDsa65 => MlDsa65Keypair::verify_ctx(
            &jwk.ml_dsa_65_public_key(),
            &[],
            signing_input.as_bytes(),
            &Signature::new(SigAlgorithm::MlDsa65, signature),
        )?,
        JoseAlg::MlDsa65Es256 => {
            let key = jwk.composite_public_key()?;
            if strict {
                key.verify_strict(signing_input.as_bytes(), &signature)?
            } else {
                key.verify(signing_input.as_bytes(), &signature)?
            }
        }
    }
    Ok(Verified {
        kid: header.kid,
        payload,
    })
}
