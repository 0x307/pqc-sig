//! JWK encoding for ML-DSA-65 (`kty: AKP`, RFC 9964) and RFC 7638 / RFC 9278 thumbprints.
//!
//! # Wire form
//!
//! An AKP JWK carries `kty` (`"AKP"`), `alg`, `pub` (the raw public key, base64url without
//! padding) and optionally `priv` (the raw private key, base64url) and `kid`. For ML-DSA-65
//! `priv` is the 32-byte seed, as RFC 9964 requires.
//!
//! [`AkpJwk::to_json`] writes members in a fixed order (`kid` when present, then `kty`,
//! `alg`, `pub`, `priv`), compact, with no whitespace. Decoding then encoding again gives the
//! same bytes. Decoding is strict: duplicate members, unknown members, padded or non-canonical
//! base64url, wrong key lengths, and a `priv` that does not derive `pub` are all rejected. The
//! registered optional members `use`, `key_ops` and `ext` are accepted and dropped, because
//! WebCrypto exports add them.
//!
//! # Thumbprints
//!
//! [`AkpJwk::thumbprint`] is the RFC 7638 SHA-256 thumbprint over the required members in
//! lexicographic order, `{"alg":...,"kty":"AKP","pub":...}`, which is the member set RFC 9964
//! names for AKP keys. [`AkpJwk::thumbprint_uri`] wraps it in the RFC 9278 form
//! `urn:ietf:params:oauth:jwk-thumbprint:sha-256:<value>`.

extern crate alloc;
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::de::IgnoredAny;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{SigError, SigResult};
use crate::fips204::MlDsa65Keypair;
use crate::types::{SigAlgorithm, SigPublicKey, SigSecretKey};

use super::composite::{CompositeKeypair, CompositePublicKey, ALG_ML_DSA_65_ES256};
use super::ALG_ML_DSA_65;

/// Prefix of an RFC 9278 JWK thumbprint URI for SHA-256.
pub const THUMBPRINT_URI_PREFIX: &str = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:";

const ML_DSA_65_PUBLIC_LEN: usize = 1952;
const ML_DSA_65_SEED_LEN: usize = 32;

/// The JOSE algorithms a key in this module can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoseAlg {
    /// Pure ML-DSA-65 (RFC 9964).
    MlDsa65,
    /// The composite of ML-DSA-65 and ECDSA over P-256
    /// (`draft-ietf-jose-pq-composite-sigs-07`).
    MlDsa65Es256,
}

impl JoseAlg {
    /// The JOSE `alg` string.
    pub fn as_str(&self) -> &'static str {
        match self {
            JoseAlg::MlDsa65 => ALG_ML_DSA_65,
            JoseAlg::MlDsa65Es256 => ALG_ML_DSA_65_ES256,
        }
    }

    /// Parse a JOSE `alg` string. Only exact, case-sensitive matches are accepted.
    pub fn from_alg_str(s: &str) -> Option<Self> {
        match s {
            ALG_ML_DSA_65 => Some(JoseAlg::MlDsa65),
            ALG_ML_DSA_65_ES256 => Some(JoseAlg::MlDsa65Es256),
            _ => None,
        }
    }
}

/// An AKP JWK. Holds a public key and optionally the matching private key bytes, which are
/// zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AkpJwk {
    #[zeroize(skip)]
    alg: JoseAlg,
    #[zeroize(skip)]
    kid: Option<String>,
    #[zeroize(skip)]
    public: Vec<u8>,
    private: Option<Vec<u8>>,
}

impl core::fmt::Debug for AkpJwk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "AkpJwk {{ alg: {}, kid: {:?}, pub: {} bytes, priv: {} }}",
            self.alg.as_str(),
            self.kid,
            self.public.len(),
            if self.private.is_some() {
                "[REDACTED]"
            } else {
                "none"
            }
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJwk {
    kty: String,
    alg: String,
    kid: Option<String>,
    #[serde(rename = "pub")]
    public: String,
    #[serde(rename = "priv")]
    private: Option<String>,
    #[serde(rename = "use")]
    _use: Option<IgnoredAny>,
    #[serde(rename = "key_ops")]
    _key_ops: Option<IgnoredAny>,
    #[serde(rename = "ext")]
    _ext: Option<IgnoredAny>,
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(field: &str, s: &str) -> SigResult<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(s)
        .map_err(|e| SigError::Base64Decode(format!("JWK member {field}: {e}")))
}

impl AkpJwk {
    /// The public JWK for an ML-DSA-65 public key.
    pub fn from_ml_dsa_65_public(public: &SigPublicKey) -> SigResult<Self> {
        if public.algorithm != SigAlgorithm::MlDsa65 {
            return Err(SigError::InvalidPublicKey(format!(
                "expected ML-DSA-65 key, got {:?}",
                public.algorithm
            )));
        }
        if public.bytes.len() != ML_DSA_65_PUBLIC_LEN {
            return Err(SigError::InvalidPublicKey(format!(
                "ML-DSA-65 public key must be {ML_DSA_65_PUBLIC_LEN} bytes, got {}",
                public.bytes.len()
            )));
        }
        Ok(Self {
            alg: JoseAlg::MlDsa65,
            kid: None,
            public: public.bytes.clone(),
            private: None,
        })
    }

    /// The JWK for an ML-DSA-65 keypair, with the 32-byte seed as `priv`.
    pub fn from_ml_dsa_65_keypair(keypair: &MlDsa65Keypair) -> SigResult<Self> {
        let mut jwk = Self::from_ml_dsa_65_public(&keypair.public_key())?;
        jwk.private = Some(keypair.secret_key().as_bytes().to_vec());
        Ok(jwk)
    }

    /// The public JWK for an `ML-DSA-65-ES256` public key.
    pub fn from_composite_public(public: &CompositePublicKey) -> Self {
        Self {
            alg: JoseAlg::MlDsa65Es256,
            kid: None,
            public: public.as_bytes().to_vec(),
            private: None,
        }
    }

    /// The JWK for an `ML-DSA-65-ES256` keypair; `priv` is the draft's `SerializePrivateKey`.
    pub fn from_composite_keypair(keypair: &CompositeKeypair) -> Self {
        let mut jwk = Self::from_composite_public(&keypair.public_key());
        jwk.private = Some(keypair.private_key_bytes().to_vec());
        jwk
    }

    /// The composite public key, when `alg` is `ML-DSA-65-ES256`.
    pub fn composite_public_key(&self) -> SigResult<CompositePublicKey> {
        if self.alg != JoseAlg::MlDsa65Es256 {
            return Err(SigError::InvalidPublicKey(format!(
                "JWK alg is {}, not {ALG_ML_DSA_65_ES256}",
                self.alg.as_str()
            )));
        }
        CompositePublicKey::from_bytes(&self.public)
    }

    /// The composite keypair, when `alg` is `ML-DSA-65-ES256` and `priv` is present.
    pub fn composite_keypair(&self) -> SigResult<CompositeKeypair> {
        if self.alg != JoseAlg::MlDsa65Es256 {
            return Err(SigError::InvalidSecretKey(format!(
                "JWK alg is {}, not {ALG_ML_DSA_65_ES256}",
                self.alg.as_str()
            )));
        }
        let private = self
            .private
            .as_ref()
            .ok_or_else(|| SigError::InvalidSecretKey("JWK has no priv member".to_string()))?;
        CompositeKeypair::from_private_key_bytes(private)
    }

    /// Set the `kid` member.
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }

    /// Set `kid` to this key's RFC 9278 thumbprint URI.
    pub fn with_thumbprint_kid(self) -> Self {
        let kid = self.thumbprint_uri();
        self.with_kid(kid)
    }

    /// The `alg` of this key.
    pub fn alg(&self) -> JoseAlg {
        self.alg
    }

    /// The `kid`, if set.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// The raw public key bytes (`pub`, decoded).
    pub fn public_bytes(&self) -> &[u8] {
        &self.public
    }

    /// True when the JWK carries a private key.
    pub fn has_private(&self) -> bool {
        self.private.is_some()
    }

    /// The same key without `priv`.
    pub fn to_public(&self) -> Self {
        Self {
            alg: self.alg,
            kid: self.kid.clone(),
            public: self.public.clone(),
            private: None,
        }
    }

    /// The ML-DSA-65 public key.
    pub fn ml_dsa_65_public_key(&self) -> SigPublicKey {
        SigPublicKey::new(SigAlgorithm::MlDsa65, self.public.clone())
    }

    /// The ML-DSA-65 private key as a keypair, if `priv` is present.
    pub fn ml_dsa_65_keypair(&self) -> SigResult<MlDsa65Keypair> {
        let seed = self
            .private
            .as_ref()
            .ok_or_else(|| SigError::InvalidSecretKey("JWK has no priv member".to_string()))?;
        MlDsa65Keypair::from_secret_key_bytes(seed)
    }

    /// The private key as a [`SigSecretKey`], if present.
    pub fn ml_dsa_65_secret_key(&self) -> SigResult<SigSecretKey> {
        let seed = self
            .private
            .as_ref()
            .ok_or_else(|| SigError::InvalidSecretKey("JWK has no priv member".to_string()))?;
        Ok(SigSecretKey::new(SigAlgorithm::MlDsa65, seed.clone()))
    }

    /// Compact JSON, members in the fixed order described in the module docs.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push('{');
        if let Some(kid) = &self.kid {
            out.push_str("\"kid\":");
            // Serializing a string cannot fail.
            out.push_str(&serde_json::to_string(kid).unwrap_or_default());
            out.push(',');
        }
        out.push_str("\"kty\":\"AKP\",\"alg\":\"");
        out.push_str(self.alg.as_str());
        out.push_str("\",\"pub\":\"");
        out.push_str(&b64(&self.public));
        out.push('"');
        if let Some(private) = &self.private {
            out.push_str(",\"priv\":\"");
            out.push_str(&b64(private));
            out.push('"');
        }
        out.push('}');
        out
    }

    /// Parse and validate a JWK. See the module docs for what is rejected.
    pub fn from_json(json: &str) -> SigResult<Self> {
        let raw: RawJwk =
            serde_json::from_str(json).map_err(|e| SigError::Serialization(format!("JWK: {e}")))?;
        if raw.kty != "AKP" {
            return Err(SigError::Serialization(format!(
                "JWK kty must be \"AKP\", got {:?}",
                raw.kty
            )));
        }
        let alg = JoseAlg::from_alg_str(&raw.alg)
            .ok_or_else(|| SigError::Serialization(format!("unsupported JWK alg {:?}", raw.alg)))?;
        let public = unb64("pub", &raw.public)?;
        let private = match &raw.private {
            Some(p) => Some(unb64("priv", p)?),
            None => None,
        };
        let jwk = Self {
            alg,
            kid: raw.kid,
            public,
            private,
        };
        jwk.validate()?;
        Ok(jwk)
    }

    fn validate(&self) -> SigResult<()> {
        match self.alg {
            JoseAlg::MlDsa65Es256 => {
                let public = CompositePublicKey::from_bytes(&self.public)?;
                if let Some(private) = &self.private {
                    let pair = CompositeKeypair::from_private_key_bytes(private)?;
                    if pair.public_key() != public {
                        return Err(SigError::InvalidSecretKey(
                            "JWK priv does not derive its pub".to_string(),
                        ));
                    }
                }
            }
            JoseAlg::MlDsa65 => {
                if self.public.len() != ML_DSA_65_PUBLIC_LEN {
                    return Err(SigError::InvalidPublicKey(format!(
                        "ML-DSA-65 pub must be {ML_DSA_65_PUBLIC_LEN} bytes, got {}",
                        self.public.len()
                    )));
                }
                if let Some(seed) = &self.private {
                    if seed.len() != ML_DSA_65_SEED_LEN {
                        return Err(SigError::InvalidSecretKey(format!(
                            "ML-DSA-65 priv must be the {ML_DSA_65_SEED_LEN}-byte seed, got {}",
                            seed.len()
                        )));
                    }
                    let derived = MlDsa65Keypair::from_secret_key_bytes(seed)?.public_key();
                    if derived.bytes != self.public {
                        return Err(SigError::InvalidSecretKey(
                            "JWK priv does not derive its pub".to_string(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// The exact bytes hashed for the RFC 7638 thumbprint.
    pub fn thumbprint_input(&self) -> String {
        format!(
            "{{\"alg\":\"{}\",\"kty\":\"AKP\",\"pub\":\"{}\"}}",
            self.alg.as_str(),
            b64(&self.public)
        )
    }

    /// The RFC 7638 SHA-256 thumbprint, 32 bytes.
    pub fn thumbprint(&self) -> [u8; 32] {
        let digest = Sha256::digest(self.thumbprint_input().as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// The thumbprint as base64url without padding.
    pub fn thumbprint_b64(&self) -> String {
        b64(&self.thumbprint())
    }

    /// The RFC 9278 thumbprint URI.
    pub fn thumbprint_uri(&self) -> String {
        format!("{THUMBPRINT_URI_PREFIX}{}", self.thumbprint_b64())
    }
}
