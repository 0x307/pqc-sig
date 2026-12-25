//! FIPS 205 — SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)
//!
//! Implements all 12 parameter sets across two hash families (SHA2 and SHAKE)
//! and three security levels (128/192/256) with two performance modes (s=small, f=fast):
//!
//! SHA2 variants:
//! - [`SlhDsaSha2_128sKeypair`]  — Security Level 1, small signatures (7856 bytes)
//! - [`SlhDsaSha2_128fKeypair`]  — Security Level 1, fast signing (17088 bytes)
//! - [`SlhDsaSha2_192sKeypair`]  — Security Level 3, small signatures (16224 bytes)
//! - [`SlhDsaSha2_192fKeypair`]  — Security Level 3, fast signing (35664 bytes)
//! - [`SlhDsaSha2_256sKeypair`]  — Security Level 5, small signatures (29792 bytes)
//! - [`SlhDsaSha2_256fKeypair`]  — Security Level 5, fast signing (49856 bytes)
//!
//! SHAKE variants:
//! - [`SlhDsaShake128sKeypair`]  — Security Level 1, small signatures (7856 bytes)
//! - [`SlhDsaShake128fKeypair`]  — Security Level 1, fast signing (17088 bytes)
//! - [`SlhDsaShake192sKeypair`]  — Security Level 3, small signatures (16224 bytes)
//! - [`SlhDsaShake192fKeypair`]  — Security Level 3, fast signing (35664 bytes)
//! - [`SlhDsaShake256sKeypair`]  — Security Level 5, small signatures (29792 bytes)
//! - [`SlhDsaShake256fKeypair`]  — Security Level 5, fast signing (49856 bytes)
//!
//! All implementations use the `slh-dsa` crate (RustCrypto), which is:
//! - Pure Rust (no C FFI)
//! - `no_std`-compatible with `alloc`
//! - Directly compilable to `wasm32-unknown-unknown`
//! - Implements NIST FIPS 205 exactly

macro_rules! impl_slh_dsa_keypair {
    (
        $struct_name:ident,
        $param_ty:ident,
        $alg_variant:ident,
        $alg_str:literal,
        $strength_bits:literal,
        $n_len:literal,
        $doc:literal
    ) => {
        extern crate alloc;
        use alloc::format;

        use rand_core::{CryptoRng, RngCore};
        use slh_dsa::signature::{Keypair, Signer, Verifier};
        use slh_dsa::{SigningKey, VerifyingKey, $param_ty};
        use zeroize::Zeroizing;

        use crate::ctx::check_ctx;
        use crate::error::{SigError, SigResult};
        #[cfg(feature = "prehash")]
        use crate::prehash::{check_prehash, frame_prehash, PreHash};
        use crate::role::SigningContext;
        use crate::types::{SigAlgorithm, SigPublicKey, SigSecretKey, Signature};

        #[doc = $doc]
        pub struct $struct_name {
            signing_key: SigningKey<$param_ty>,
        }

        impl core::fmt::Debug for $struct_name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($struct_name), "([REDACTED])"))
            }
        }

        impl $struct_name {
            /// Security strength in bits (FIPS 205 §10.2.2 pre-hash collision-strength floor).
            pub const SECURITY_STRENGTH_BITS: u32 = $strength_bits;

            /// Generate a new keypair using the provided RNG.
            pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> SigResult<Self> {
                let mut sk_seed = Zeroizing::new([0u8; $n_len]);
                let mut sk_prf = Zeroizing::new([0u8; $n_len]);
                let mut pk_seed = [0u8; $n_len];
                rng.fill_bytes(&mut *sk_seed);
                rng.fill_bytes(&mut *sk_prf);
                rng.fill_bytes(&mut pk_seed);
                let signing_key =
                    SigningKey::<$param_ty>::slh_keygen_internal(&*sk_seed, &*sk_prf, &pk_seed);
                Ok(Self { signing_key })
            }

            /// Returns the public (verifying) key.
            pub fn public_key(&self) -> SigPublicKey {
                SigPublicKey::new(
                    SigAlgorithm::$alg_variant,
                    self.signing_key.verifying_key().to_bytes().to_vec(),
                )
            }

            /// Returns the secret (signing) key.
            pub fn secret_key(&self) -> SigSecretKey {
                SigSecretKey::new(
                    SigAlgorithm::$alg_variant,
                    self.signing_key.to_bytes().to_vec(),
                )
            }

            /// Sign a message (randomized signing per FIPS 205).
            pub fn sign<R: CryptoRng + RngCore>(
                &self,
                rng: &mut R,
                message: &[u8],
            ) -> SigResult<Signature> {
                let mut opt_rand = Zeroizing::new([0u8; $n_len]);
                rng.fill_bytes(&mut *opt_rand);
                let sig = self
                    .signing_key
                    .try_sign_with_context(message, &[], Some(&*opt_rand))
                    .map_err(|e| SigError::Signing(format!("{:?}", e)))?;
                Ok(Signature::new(SigAlgorithm::$alg_variant, sig.to_bytes().to_vec()))
            }

            /// Sign a message deterministically.
            pub fn sign_deterministic(&self, message: &[u8]) -> SigResult<Signature> {
                let sig = self
                    .signing_key
                    .try_sign(message)
                    .map_err(|e| SigError::Signing(format!("{:?}", e)))?;
                Ok(Signature::new(SigAlgorithm::$alg_variant, sig.to_bytes().to_vec()))
            }

            /// Verify a signature over a message using the given public key.
            pub fn verify(
                public_key: &SigPublicKey,
                message: &[u8],
                signature: &Signature,
            ) -> SigResult<()> {
                if public_key.algorithm != SigAlgorithm::$alg_variant {
                    return Err(SigError::InvalidPublicKey(format!(
                        concat!("expected ", $alg_str, " key, got {:?}"),
                        public_key.algorithm
                    )));
                }
                if signature.algorithm != SigAlgorithm::$alg_variant {
                    return Err(SigError::InvalidSignature(format!(
                        concat!("expected ", $alg_str, " signature, got {:?}"),
                        signature.algorithm
                    )));
                }
                let vk = VerifyingKey::<$param_ty>::try_from(public_key.bytes.as_slice())
                    .map_err(|e| SigError::InvalidPublicKey(format!("{:?}", e)))?;
                let sig = slh_dsa::Signature::<$param_ty>::try_from(signature.bytes.as_slice())
                    .map_err(|e| SigError::InvalidSignature(format!("{:?}", e)))?;
                vk.verify(message, &sig).map_err(|_| SigError::VerificationFailed)
            }

            /// Sign with a domain-separation context string (FIPS 205 §10.2), randomized.
            pub fn sign_ctx<R: CryptoRng + RngCore>(
                &self,
                rng: &mut R,
                ctx: &[u8],
                message: &[u8],
            ) -> SigResult<Signature> {
                check_ctx(ctx)?;
                let mut opt_rand = Zeroizing::new([0u8; $n_len]);
                rng.fill_bytes(&mut *opt_rand);
                let sig = self
                    .signing_key
                    .try_sign_with_context(message, ctx, Some(&*opt_rand))
                    .map_err(|e| SigError::Signing(format!("{:?}", e)))?;
                Ok(Signature::new(SigAlgorithm::$alg_variant, sig.to_bytes().to_vec()))
            }

            /// Sign deterministically with a domain-separation context string.
            pub fn sign_ctx_deterministic(
                &self,
                ctx: &[u8],
                message: &[u8],
            ) -> SigResult<Signature> {
                check_ctx(ctx)?;
                let sig = self
                    .signing_key
                    .try_sign_with_context(message, ctx, None)
                    .map_err(|e| SigError::Signing(format!("{:?}", e)))?;
                Ok(Signature::new(SigAlgorithm::$alg_variant, sig.to_bytes().to_vec()))
            }

            /// Verify a signature made with `sign_ctx` / `sign_ctx_deterministic`.
            pub fn verify_ctx(
                public_key: &SigPublicKey,
                ctx: &[u8],
                message: &[u8],
                signature: &Signature,
            ) -> SigResult<()> {
                check_ctx(ctx)?;
                if public_key.algorithm != SigAlgorithm::$alg_variant {
                    return Err(SigError::InvalidPublicKey(format!(
                        concat!("expected ", $alg_str, " key, got {:?}"),
                        public_key.algorithm
                    )));
                }
                if signature.algorithm != SigAlgorithm::$alg_variant {
                    return Err(SigError::InvalidSignature(format!(
                        concat!("expected ", $alg_str, " signature, got {:?}"),
                        signature.algorithm
                    )));
                }
                let vk = VerifyingKey::<$param_ty>::try_from(public_key.bytes.as_slice())
                    .map_err(|e| SigError::InvalidPublicKey(format!("{:?}", e)))?;
                let sig = slh_dsa::Signature::<$param_ty>::try_from(signature.bytes.as_slice())
                    .map_err(|e| SigError::InvalidSignature(format!("{:?}", e)))?;
                vk.try_verify_with_context(message, ctx, &sig)
                    .map_err(|_| SigError::VerificationFailed)
            }

            /// Sign a message bound to a mandatory [`SigningContext`], randomized.
            pub fn sign_for_role<R: CryptoRng + RngCore>(
                &self,
                rng: &mut R,
                context: &SigningContext<'_>,
                message: &[u8],
            ) -> SigResult<Signature> {
                let ctx_bytes = context.to_fips_context()?;
                self.sign_ctx(rng, &ctx_bytes, message)
            }

            /// Deterministically sign a message bound to a mandatory [`SigningContext`].
            pub fn sign_for_role_deterministic(
                &self,
                context: &SigningContext<'_>,
                message: &[u8],
            ) -> SigResult<Signature> {
                let ctx_bytes = context.to_fips_context()?;
                self.sign_ctx_deterministic(&ctx_bytes, message)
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

            /// Sign a pre-computed digest using `HashSLH-DSA` (FIPS 205 §10.2.2).
            /// Requires the `prehash` feature.
            #[cfg(feature = "prehash")]
            pub fn sign_prehash<R: CryptoRng + RngCore>(
                &self,
                rng: &mut R,
                ctx: &[u8],
                hash: PreHash,
                digest: &[u8],
            ) -> SigResult<Signature> {
                check_ctx(ctx)?;
                check_prehash(hash, digest, Self::SECURITY_STRENGTH_BITS, $alg_str)?;
                let m_prime = frame_prehash(ctx, hash, digest);
                let mut opt_rand = Zeroizing::new([0u8; $n_len]);
                rng.fill_bytes(&mut *opt_rand);
                let sig = self
                    .signing_key
                    .slh_sign_internal(&[m_prime.as_slice()], Some(&*opt_rand));
                Ok(Signature::new(SigAlgorithm::$alg_variant, sig.to_bytes().to_vec()))
            }

            /// Deterministically sign a pre-computed digest using `HashSLH-DSA`.
            /// Requires the `prehash` feature.
            #[cfg(feature = "prehash")]
            pub fn sign_prehash_deterministic(
                &self,
                ctx: &[u8],
                hash: PreHash,
                digest: &[u8],
            ) -> SigResult<Signature> {
                check_ctx(ctx)?;
                check_prehash(hash, digest, Self::SECURITY_STRENGTH_BITS, $alg_str)?;
                let m_prime = frame_prehash(ctx, hash, digest);
                let sig = self
                    .signing_key
                    .slh_sign_internal(&[m_prime.as_slice()], None);
                Ok(Signature::new(SigAlgorithm::$alg_variant, sig.to_bytes().to_vec()))
            }

            /// Verify a `HashSLH-DSA` signature. Requires the `prehash` feature.
            #[cfg(feature = "prehash")]
            pub fn verify_prehash(
                public_key: &SigPublicKey,
                ctx: &[u8],
                hash: PreHash,
                digest: &[u8],
                signature: &Signature,
            ) -> SigResult<()> {
                check_ctx(ctx)?;
                check_prehash(hash, digest, Self::SECURITY_STRENGTH_BITS, $alg_str)?;
                if public_key.algorithm != SigAlgorithm::$alg_variant {
                    return Err(SigError::InvalidPublicKey(format!(
                        concat!("expected ", $alg_str, " key, got {:?}"),
                        public_key.algorithm
                    )));
                }
                if signature.algorithm != SigAlgorithm::$alg_variant {
                    return Err(SigError::InvalidSignature(format!(
                        concat!("expected ", $alg_str, " signature, got {:?}"),
                        signature.algorithm
                    )));
                }
                let vk = VerifyingKey::<$param_ty>::try_from(public_key.bytes.as_slice())
                    .map_err(|e| SigError::InvalidPublicKey(format!("{:?}", e)))?;
                let sig = slh_dsa::Signature::<$param_ty>::try_from(signature.bytes.as_slice())
                    .map_err(|e| SigError::InvalidSignature(format!("{:?}", e)))?;
                let m_prime = frame_prehash(ctx, hash, digest);
                vk.slh_verify_internal(&[m_prime.as_slice()], &sig)
                    .map_err(|_| SigError::VerificationFailed)
            }

            /// Restore a keypair from raw secret key bytes.
            pub fn from_secret_key_bytes(bytes: &[u8]) -> SigResult<Self> {
                let signing_key = SigningKey::<$param_ty>::try_from(bytes)
                    .map_err(|e| SigError::InvalidSecretKey(format!("{:?}", e)))?;
                Ok(Self { signing_key })
            }
        }
    };
}

pub mod slh_dsa_sha2_128s;
pub mod slh_dsa_sha2_128f;
pub mod slh_dsa_sha2_192s;
pub mod slh_dsa_sha2_192f;
pub mod slh_dsa_sha2_256s;
pub mod slh_dsa_sha2_256f;
pub mod slh_dsa_shake_128s;
pub mod slh_dsa_shake_128f;
pub mod slh_dsa_shake_192s;
pub mod slh_dsa_shake_192f;
pub mod slh_dsa_shake_256s;
pub mod slh_dsa_shake_256f;

pub use slh_dsa_sha2_128s::SlhDsaSha2_128sKeypair;
pub use slh_dsa_sha2_128f::SlhDsaSha2_128fKeypair;
pub use slh_dsa_sha2_192s::SlhDsaSha2_192sKeypair;
pub use slh_dsa_sha2_192f::SlhDsaSha2_192fKeypair;
pub use slh_dsa_sha2_256s::SlhDsaSha2_256sKeypair;
pub use slh_dsa_sha2_256f::SlhDsaSha2_256fKeypair;
pub use slh_dsa_shake_128s::SlhDsaShake128sKeypair;
pub use slh_dsa_shake_128f::SlhDsaShake128fKeypair;
pub use slh_dsa_shake_192s::SlhDsaShake192sKeypair;
pub use slh_dsa_shake_192f::SlhDsaShake192fKeypair;
pub use slh_dsa_shake_256s::SlhDsaShake256sKeypair;
pub use slh_dsa_shake_256f::SlhDsaShake256fKeypair;

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    // ── SHA2 variants ─────────────────────────────────────────────────────────

    #[test]
    fn slh_dsa_sha2_128s_smoke() {
        let keypair = SlhDsaSha2_128sKeypair::generate(&mut OsRng).expect("keygen failed");
        let pk = keypair.public_key();
        let msg = b"test message for SLH-DSA-SHA2-128s";
        let sig = keypair.sign(&mut OsRng, msg).expect("sign failed");
        SlhDsaSha2_128sKeypair::verify(&pk, msg, &sig).expect("verify failed");
    }

    #[test]
    fn slh_dsa_sha2_128f_smoke() {
        let keypair = SlhDsaSha2_128fKeypair::generate(&mut OsRng).expect("keygen failed");
        let pk = keypair.public_key();
        let msg = b"test message for SLH-DSA-SHA2-128f";
        let sig = keypair.sign(&mut OsRng, msg).expect("sign failed");
        SlhDsaSha2_128fKeypair::verify(&pk, msg, &sig).expect("verify failed");
    }

    #[test]
    fn slh_dsa_sha2_192s_smoke() {
        let keypair = SlhDsaSha2_192sKeypair::generate(&mut OsRng).expect("keygen failed");
        let pk = keypair.public_key();
        let msg = b"test message for SLH-DSA-SHA2-192s";
        let sig = keypair.sign(&mut OsRng, msg).expect("sign failed");
        SlhDsaSha2_192sKeypair::verify(&pk, msg, &sig).expect("verify failed");
    }

    #[test]
    fn slh_dsa_sha2_192f_smoke() {
        let keypair = SlhDsaSha2_192fKeypair::generate(&mut OsRng).expect("keygen failed");
        let pk = keypair.public_key();
        let msg = b"test message for SLH-DSA-SHA2-192f";
        let sig = keypair.sign(&mut OsRng, msg).expect("sign failed");
        SlhDsaSha2_192fKeypair::verify(&pk, msg, &sig).expect("verify failed");
    }

    // ── SHAKE variants ────────────────────────────────────────────────────────

    #[test]
    fn slh_dsa_shake_128s_smoke() {
        let keypair = SlhDsaShake128sKeypair::generate(&mut OsRng).expect("keygen failed");
        let pk = keypair.public_key();
        let msg = b"test message for SLH-DSA-SHAKE-128s";
        let sig = keypair.sign(&mut OsRng, msg).expect("sign failed");
        SlhDsaShake128sKeypair::verify(&pk, msg, &sig).expect("verify failed");
    }

    #[test]
    fn slh_dsa_shake_128f_smoke() {
        let keypair = SlhDsaShake128fKeypair::generate(&mut OsRng).expect("keygen failed");
        let pk = keypair.public_key();
        let msg = b"test message for SLH-DSA-SHAKE-128f";
        let sig = keypair.sign(&mut OsRng, msg).expect("sign failed");
        SlhDsaShake128fKeypair::verify(&pk, msg, &sig).expect("verify failed");
    }

    // ── Wrong message fails ───────────────────────────────────────────────────

    #[test]
    fn slh_dsa_sha2_128s_wrong_message_fails() {
        let keypair = SlhDsaSha2_128sKeypair::generate(&mut OsRng).expect("keygen failed");
        let pk = keypair.public_key();
        let sig = keypair.sign(&mut OsRng, b"correct message").expect("sign failed");
        assert!(SlhDsaSha2_128sKeypair::verify(&pk, b"wrong message", &sig).is_err());
    }

    // ── Public key sizes ──────────────────────────────────────────────────────

    #[test]
    fn public_key_sizes() {
        let kp128s = SlhDsaSha2_128sKeypair::generate(&mut OsRng).expect("keygen failed");
        let kp192s = SlhDsaSha2_192sKeypair::generate(&mut OsRng).expect("keygen failed");
        let kp256s = SlhDsaSha2_256sKeypair::generate(&mut OsRng).expect("keygen failed");

        assert_eq!(kp128s.public_key().bytes.len(), 32, "SLH-DSA-SHA2-128s public key must be 32 bytes");
        assert_eq!(kp192s.public_key().bytes.len(), 48, "SLH-DSA-SHA2-192s public key must be 48 bytes");
        assert_eq!(kp256s.public_key().bytes.len(), 64, "SLH-DSA-SHA2-256s public key must be 64 bytes");
    }
}
