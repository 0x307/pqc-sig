//! JOSE support: JWK for ML-DSA-65 (RFC 9964, `kty: AKP`) with RFC 7638 and RFC 9278
//! thumbprints.
//!
//! Requires the `jose-composite` feature. The existing `hybrid` feature (Ed25519 and
//! ML-DSA-65) is a separate construction and is untouched by this module.
//!
//! See [`jwk`] for the key encoding.

pub mod jwk;

pub use jwk::{AkpJwk, JoseAlg, THUMBPRINT_URI_PREFIX};

/// The JOSE `alg` value for pure ML-DSA-65 (RFC 9964).
pub const ALG_ML_DSA_65: &str = "ML-DSA-65";
