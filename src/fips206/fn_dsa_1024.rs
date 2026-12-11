//! FN-DSA-1024 / Falcon-1024 (NIST FIPS 206, Security Level 5)
//!
//! Pure Rust via the `fn-dsa` crate — `no_std` + `alloc`, WASM-compatible.
//!
//! Parameter sizes:
//! - Public key:  1793 bytes
//! - Secret key:  2369 bytes (this crate's encoded signing-key format; not the
//!   raw 2305-byte NIST secret-key size — implementation-defined, like the
//!   ML-DSA seed encoding above)
//! - Signature:   1280 bytes (fixed-length, zero-padded)

extern crate alloc;
use alloc::{format, vec, vec::Vec};

use fn_dsa::{
    sign_key_size, vrfy_key_size, signature_size, FN_DSA_LOGN_1024,
    KeyPairGenerator, KeyPairGenerator1024,
    SigningKey, SigningKey1024,
    VerifyingKey, VerifyingKey1024,
    DomainContext, DOMAIN_NONE, HASH_ID_RAW,
};
#[cfg(feature = "prehash")]
use fn_dsa::{
    HASH_ID_SHA256, HASH_ID_SHA384, HASH_ID_SHA512,
    HASH_ID_SHA3_256, HASH_ID_SHA3_384, HASH_ID_SHA3_512,
    HASH_ID_SHAKE128, HASH_ID_SHAKE256,
};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ctx::check_ctx;
use crate::error::{SigError, SigResult};
#[cfg(feature = "prehash")]
use crate::prehash::{check_prehash, PreHash};
use crate::role::SigningContext;
use crate::types::{SigAlgorithm, SigPublicKey, SigSecretKey, Signature};

/// FN-DSA-1024 / Falcon-1024 keypair (NIST FIPS 206, Security Level 5).
///
/// Requires the `fndsa` feature flag. Pure Rust, WASM-compatible.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FnDsa1024Keypair {
    sign_key: Vec<u8>,
    vrfy_key: Vec<u8>,
}

impl core::fmt::Debug for FnDsa1024Keypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FnDsa1024Keypair([REDACTED])")
    }
}

impl FnDsa1024Keypair {
    /// Security strength in bits (NIST L5). Used to enforce the same pre-hash
    /// collision-strength floor as FIPS 204/205 (FN-DSA's own pre-hash mode is
    /// native, but this crate applies the same rule for consistency).
    pub const SECURITY_STRENGTH_BITS: u32 = 256;

    /// Generate a new FN-DSA-1024 keypair using the provided RNG.
    pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> SigResult<Self> {
        let mut sign_key = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
        let mut vrfy_key = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
        let mut kg = KeyPairGenerator1024::default();
        kg.keygen(FN_DSA_LOGN_1024, rng, &mut sign_key, &mut vrfy_key);
        Ok(Self { sign_key, vrfy_key })
    }

    /// Returns the public (verifying) key.
    pub fn public_key(&self) -> SigPublicKey {
        SigPublicKey::new(SigAlgorithm::FnDsa1024, self.vrfy_key.clone())
    }

    /// Returns the secret (signing) key.
    pub fn secret_key(&self) -> SigSecretKey {
        SigSecretKey::new(SigAlgorithm::FnDsa1024, self.sign_key.clone())
    }

    /// Sign a message using this keypair's secret key.
    pub fn sign<R: CryptoRng + RngCore>(&self, rng: &mut R, message: &[u8]) -> SigResult<Signature> {
        let mut sk = SigningKey1024::decode(&self.sign_key)
            .ok_or_else(|| SigError::InvalidSecretKey("malformed FN-DSA-1024 signing key".into()))?;
        let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
        sk.sign(rng, &DOMAIN_NONE, &HASH_ID_RAW, message, &mut sig)
            .ok_or_else(|| SigError::Signing("fn-dsa signing failed".into()))?;
        Ok(Signature::new(SigAlgorithm::FnDsa1024, sig))
    }

    /// Verify a signature over a message using the given public key.
    pub fn verify(public_key: &SigPublicKey, message: &[u8], signature: &Signature) -> SigResult<()> {
        if public_key.algorithm != SigAlgorithm::FnDsa1024 {
            return Err(SigError::InvalidPublicKey(
                format!("expected FN-DSA-1024 key, got {:?}", public_key.algorithm)
            ));
        }
        if signature.algorithm != SigAlgorithm::FnDsa1024 {
            return Err(SigError::InvalidSignature(
                format!("expected FN-DSA-1024 signature, got {:?}", signature.algorithm)
            ));
        }

        let vk = VerifyingKey1024::decode(&public_key.bytes)
            .ok_or_else(|| SigError::InvalidPublicKey("malformed FN-DSA-1024 public key".into()))?;

        if vk.verify(&signature.bytes, &DOMAIN_NONE, &HASH_ID_RAW, message) {
            Ok(())
        } else {
            Err(SigError::VerificationFailed)
        }
    }

    /// Sign a message with a domain-separation context string (FIPS 206 draft).
    ///
    /// `ctx` binds the signature to a specific application or protocol so that a
    /// signature produced under one context cannot be replayed as valid under another
    /// — see the crate-level "Domain separation" docs. `ctx` must be at most
    /// [`MAX_CONTEXT_LEN`](crate::MAX_CONTEXT_LEN) bytes. FN-DSA has no deterministic
    /// signing variant (matching [`Self::sign`]), so there is no `sign_ctx_deterministic`.
    pub fn sign_ctx<R: CryptoRng + RngCore>(&self, rng: &mut R, ctx: &[u8], message: &[u8]) -> SigResult<Signature> {
        check_ctx(ctx)?;
        let mut sk = SigningKey1024::decode(&self.sign_key)
            .ok_or_else(|| SigError::InvalidSecretKey("malformed FN-DSA-1024 signing key".into()))?;
        let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
        sk.sign(rng, &DomainContext(ctx), &HASH_ID_RAW, message, &mut sig)
            .ok_or_else(|| SigError::Signing("fn-dsa signing failed".into()))?;
        Ok(Signature::new(SigAlgorithm::FnDsa1024, sig))
    }

    /// Verify a signature made with [`Self::sign_ctx`].
    ///
    /// `ctx` must match exactly what was used to sign. An empty `ctx` (`&[]`) verifies
    /// signatures made by [`Self::sign`] (and vice versa).
    pub fn verify_ctx(public_key: &SigPublicKey, ctx: &[u8], message: &[u8], signature: &Signature) -> SigResult<()> {
        check_ctx(ctx)?;
        if public_key.algorithm != SigAlgorithm::FnDsa1024 {
            return Err(SigError::InvalidPublicKey(
                format!("expected FN-DSA-1024 key, got {:?}", public_key.algorithm)
            ));
        }
        if signature.algorithm != SigAlgorithm::FnDsa1024 {
            return Err(SigError::InvalidSignature(
                format!("expected FN-DSA-1024 signature, got {:?}", signature.algorithm)
            ));
        }

        let vk = VerifyingKey1024::decode(&public_key.bytes)
            .ok_or_else(|| SigError::InvalidPublicKey("malformed FN-DSA-1024 public key".into()))?;

        if vk.verify(&signature.bytes, &DomainContext(ctx), &HASH_ID_RAW, message) {
            Ok(())
        } else {
            Err(SigError::VerificationFailed)
        }
    }

    /// Sign a message bound to a mandatory [`SigningContext`].
    pub fn sign_for_role<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        context: &SigningContext<'_>,
        message: &[u8],
    ) -> SigResult<Signature> {
        let ctx_bytes = context.to_fips_context()?;
        self.sign_ctx(rng, &ctx_bytes, message)
    }

    /// Verify a signature bound to a mandatory [`SigningContext`].
    pub fn verify_for_role(
        public_key: &SigPublicKey,
        context: &SigningContext<'_>,
        message: &[u8],
        signature: &Signature,
    ) -> SigResult<()> {
        let ctx_bytes = context.to_fips_context()?;
        Self::verify_ctx(public_key, &ctx_bytes, message, signature)
    }

    /// Sign a pre-computed digest using `fn-dsa`'s native pre-hashed mode (FIPS 206
    /// draft), randomized. Requires the `prehash` feature.
    #[cfg(feature = "prehash")]
    pub fn sign_prehash<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        ctx: &[u8],
        hash: PreHash,
        digest: &[u8],
    ) -> SigResult<Signature> {
        check_ctx(ctx)?;
        check_prehash(hash, digest, Self::SECURITY_STRENGTH_BITS, "FN-DSA-1024")?;
        let hash_id = fn_dsa_hash_id(hash);
        let mut sk = SigningKey1024::decode(&self.sign_key)
            .ok_or_else(|| SigError::InvalidSecretKey("malformed FN-DSA-1024 signing key".into()))?;
        let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
        sk.sign(rng, &DomainContext(ctx), hash_id, digest, &mut sig)
            .ok_or_else(|| SigError::Signing("fn-dsa signing failed".into()))?;
        Ok(Signature::new(SigAlgorithm::FnDsa1024, sig))
    }

    /// Verify a signature made with `sign_prehash`. Requires the `prehash` feature.
    #[cfg(feature = "prehash")]
    pub fn verify_prehash(
        public_key: &SigPublicKey,
        ctx: &[u8],
        hash: PreHash,
        digest: &[u8],
        signature: &Signature,
    ) -> SigResult<()> {
        check_ctx(ctx)?;
        check_prehash(hash, digest, Self::SECURITY_STRENGTH_BITS, "FN-DSA-1024")?;
        if public_key.algorithm != SigAlgorithm::FnDsa1024 {
            return Err(SigError::InvalidPublicKey(
                format!("expected FN-DSA-1024 key, got {:?}", public_key.algorithm)
            ));
        }
        if signature.algorithm != SigAlgorithm::FnDsa1024 {
            return Err(SigError::InvalidSignature(
                format!("expected FN-DSA-1024 signature, got {:?}", signature.algorithm)
            ));
        }

        let vk = VerifyingKey1024::decode(&public_key.bytes)
            .ok_or_else(|| SigError::InvalidPublicKey("malformed FN-DSA-1024 public key".into()))?;

        let hash_id = fn_dsa_hash_id(hash);
        if vk.verify(&signature.bytes, &DomainContext(ctx), hash_id, digest) {
            Ok(())
        } else {
            Err(SigError::VerificationFailed)
        }
    }

    /// Restore a keypair from raw public and secret key bytes.
    pub fn from_key_bytes(pk_bytes: &[u8], sk_bytes: &[u8]) -> SigResult<Self> {
        VerifyingKey1024::decode(pk_bytes)
            .ok_or_else(|| SigError::InvalidPublicKey("malformed FN-DSA-1024 public key".into()))?;
        SigningKey1024::decode(sk_bytes)
            .ok_or_else(|| SigError::InvalidSecretKey("malformed FN-DSA-1024 signing key".into()))?;
        Ok(Self { sign_key: sk_bytes.to_vec(), vrfy_key: pk_bytes.to_vec() })
    }
}

/// Map a [`PreHash`] to the corresponding `fn-dsa` `HashIdentifier` constant.
#[cfg(feature = "prehash")]
fn fn_dsa_hash_id(hash: PreHash) -> &'static fn_dsa::HashIdentifier<'static> {
    match hash {
        PreHash::Sha256 => &HASH_ID_SHA256,
        PreHash::Sha384 => &HASH_ID_SHA384,
        PreHash::Sha512 => &HASH_ID_SHA512,
        PreHash::Sha3_256 => &HASH_ID_SHA3_256,
        PreHash::Sha3_384 => &HASH_ID_SHA3_384,
        PreHash::Sha3_512 => &HASH_ID_SHA3_512,
        PreHash::Shake128 => &HASH_ID_SHAKE128,
        PreHash::Shake256 => &HASH_ID_SHAKE256,
    }
}
