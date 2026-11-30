//! JOSE support: AKP JWK (RFC 9964) with RFC 7638 and RFC 9278 thumbprints, compact JWS, and
//! the `ML-DSA-65-ES256` composite of `draft-ietf-jose-pq-composite-sigs-07`.
//!
//! Requires the `jose-composite` feature. The existing `hybrid` feature (Ed25519 and
//! ML-DSA-65) is a separate construction and is untouched by this module.
//!
//! * [`jwk`](crate::jose::jwk): AKP JWK encoding and thumbprints.
//! * [`composite`](crate::jose::composite): the `ML-DSA-65-ES256` composite signature.
//! * [`jws`](crate::jose::jws): compact JWS signing and verification for both algorithms.

pub mod composite;
pub mod jwk;
pub mod jws;

pub use composite::{CompositeKeypair, CompositePublicKey, ALG_ML_DSA_65_ES256};
pub use jwk::{AkpJwk, JoseAlg, THUMBPRINT_URI_PREFIX};

/// The JOSE `alg` value for pure ML-DSA-65 (RFC 9964).
pub const ALG_ML_DSA_65: &str = "ML-DSA-65";
