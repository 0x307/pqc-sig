//! Pure Post-Quantum Dual-Algorithm Signatures (`FIPS 204 ML-DSA` + `FIPS 205 SLH-DSA`).
//!
//! Composes two mathematically independent NIST post-quantum signature families over the
//! **exact same canonical message bytes** and mandatory [`SigningContext`]:
//!
//! 1. **Module-Lattice (`FIPS 204`)**: `ML-DSA-65` or `ML-DSA-87` (fast verification, compact
//!    signatures, security resting on Module-LWE / Module-SIS).
//! 2. **Stateless Hash-Based (`FIPS 205`)**: `SLH-DSA-SHAKE-192f`/`192s`/`256f`/`256s`
//!    (security resting solely on Keccak/SHAKE preimage and second-preimage resistance, with
//!    zero lattice assumptions).
//!
//! Forging a [`DualSignature`] requires simultaneously breaking **both** FIPS 204 and FIPS 205
//! under the exact same domain-separated [`SigningContext`].

extern crate alloc;
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use serde::{Deserialize, Serialize};
#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{SigError, SigResult};
use crate::types::{SigAlgorithm, SigPublicKey, SigSecretKey, Signature};

#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
use crate::ctx::check_ctx;
#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
use crate::fips204::{MlDsa44Keypair, MlDsa65Keypair, MlDsa87Keypair};
#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
use crate::fips205::{
    SlhDsaSha2_192fKeypair, SlhDsaSha2_192sKeypair, SlhDsaSha2_256fKeypair, SlhDsaSha2_256sKeypair,
    SlhDsaShake128fKeypair, SlhDsaShake128sKeypair, SlhDsaShake192fKeypair, SlhDsaShake192sKeypair,
    SlhDsaShake256fKeypair, SlhDsaShake256sKeypair,
};
#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
use crate::role::{verify_any_ctx, SigningContext};
#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
use rand_core::{CryptoRng, RngCore};

/// Binary framing magic for [`DualPublicKey::to_bytes`] (`"DPK1"`).
pub const DUAL_PUBLIC_KEY_MAGIC: &[u8; 4] = b"DPK1";

/// Binary framing magic for [`DualSignature::to_bytes`] (`"DSG1"`).
pub const DUAL_SIGNATURE_MAGIC: &[u8; 4] = b"DSG1";

/// Policy governing permitted mathematical families, hash profiles, and security floors
/// for [`DualPublicKey`], [`DualSignature`], and [`DualSigner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DualPolicy {
    /// **Recommended production default**: requires `ML-DSA-{65,87}` (`>= 192` bits) paired
    /// with pure-Keccak `SLH-DSA-SHAKE-{192s,192f,256s,256f}` (`>= 192` bits, zero SHA-2).
    #[default]
    PureShakeLevel3,
    /// Pure-Keccak `ML-DSA-{44,65,87}` + `SLH-DSA-SHAKE-*` (`>= 128` bits).
    PureShakeAnyLevel,
    /// Explicit compatibility profile permitting `SLH-DSA-SHA2-{192s,192f,256s,256f}` alongside
    /// `SLH-DSA-SHAKE-*` at `>= 192`-bit security strength.
    AllowLegacySha2SlhLevel3,
}

impl DualPolicy {
    /// Validate that `(lattice, hash_based)` satisfies disjoint family, security-floor, and
    /// hash-profile constraints.
    pub fn validate_algorithms(
        self,
        lattice: SigAlgorithm,
        hash_based: SigAlgorithm,
    ) -> SigResult<()> {
        if !lattice.is_lattice() {
            return Err(SigError::DualPolicyViolation(format!(
                "primary half must be FIPS 204 ML-DSA, got {}",
                lattice.as_str()
            )));
        }
        if !hash_based.is_hash_based() {
            return Err(SigError::DualPolicyViolation(format!(
                "secondary half must be FIPS 205 SLH-DSA (disjoint from lattice), got {}",
                hash_based.as_str()
            )));
        }

        let min_bits = match self {
            DualPolicy::PureShakeLevel3 | DualPolicy::AllowLegacySha2SlhLevel3 => 192,
            DualPolicy::PureShakeAnyLevel => 128,
        };

        if lattice.security_strength_bits() < min_bits {
            return Err(SigError::DualPolicyViolation(format!(
                "lattice algorithm {} ({} bits) is below policy floor ({min_bits} bits)",
                lattice.as_str(),
                lattice.security_strength_bits()
            )));
        }
        if hash_based.security_strength_bits() < min_bits {
            return Err(SigError::DualPolicyViolation(format!(
                "hash-based algorithm {} ({} bits) is below policy floor ({min_bits} bits)",
                hash_based.as_str(),
                hash_based.security_strength_bits()
            )));
        }

        match self {
            DualPolicy::PureShakeLevel3 | DualPolicy::PureShakeAnyLevel => {
                if !hash_based.is_slh_shake() {
                    return Err(SigError::DualPolicyViolation(format!(
                        "policy {:?} requires pure-Keccak SLH-DSA-SHAKE-*, got {}",
                        self,
                        hash_based.as_str()
                    )));
                }
            }
            DualPolicy::AllowLegacySha2SlhLevel3 => {}
        }

        Ok(())
    }
}

/// Combined FIPS 204 (`ML-DSA`) + FIPS 205 (`SLH-DSA`) public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualPublicKey {
    /// FIPS 204 Module-Lattice verifying key (`ML-DSA-65` / `ML-DSA-87`).
    pub lattice: SigPublicKey,
    /// FIPS 205 Stateless Hash-Based verifying key (`SLH-DSA-SHAKE-192f` / `192s` / etc.).
    pub hash_based: SigPublicKey,
}

impl DualPublicKey {
    /// Construct and validate a [`DualPublicKey`] under `policy`.
    pub fn new(
        lattice: SigPublicKey,
        hash_based: SigPublicKey,
        policy: DualPolicy,
    ) -> SigResult<Self> {
        let pk = Self {
            lattice,
            hash_based,
        };
        pk.validate(policy)?;
        Ok(pk)
    }

    /// Structural and policy check on both component public keys.
    pub fn validate(&self, policy: DualPolicy) -> SigResult<()> {
        policy.validate_algorithms(self.lattice.algorithm, self.hash_based.algorithm)?;
        let expected_lat = self.lattice.algorithm.public_key_size();
        if self.lattice.bytes.len() != expected_lat {
            return Err(SigError::InvalidPublicKey(format!(
                "{} public key must be {expected_lat} bytes, got {}",
                self.lattice.algorithm.as_str(),
                self.lattice.bytes.len()
            )));
        }
        let expected_hash = self.hash_based.algorithm.public_key_size();
        if self.hash_based.bytes.len() != expected_hash {
            return Err(SigError::InvalidPublicKey(format!(
                "{} public key must be {expected_hash} bytes, got {}",
                self.hash_based.algorithm.as_str(),
                self.hash_based.bytes.len()
            )));
        }
        Ok(())
    }

    /// Serialize to canonical binary wire bytes:
    /// `b"DPK1" || u8(lat_alg) || u16_be(lat_len) || lat_bytes || u8(hash_alg) || u16_be(hash_len) || hash_bytes`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(10 + self.lattice.bytes.len() + self.hash_based.bytes.len());
        out.extend_from_slice(DUAL_PUBLIC_KEY_MAGIC);
        out.push(self.lattice.algorithm.to_wire_id());
        out.extend_from_slice(&(self.lattice.bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.lattice.bytes);
        out.push(self.hash_based.algorithm.to_wire_id());
        out.extend_from_slice(&(self.hash_based.bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.hash_based.bytes);
        out
    }

    /// Decode from canonical binary wire bytes and validate against `policy`.
    pub fn from_bytes(bytes: &[u8], policy: DualPolicy) -> SigResult<Self> {
        if bytes.len() < 10 || &bytes[..4] != DUAL_PUBLIC_KEY_MAGIC {
            return Err(SigError::InvalidPublicKey(
                "malformed DualPublicKey magic or header".into(),
            ));
        }
        let lat_alg = SigAlgorithm::from_wire_id(bytes[4])?;
        let lat_len = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
        if bytes.len() < 7 + lat_len + 3 {
            return Err(SigError::InvalidPublicKey(
                "truncated DualPublicKey lattice key".into(),
            ));
        }
        let lat_bytes = bytes[7..7 + lat_len].to_vec();
        let offset = 7 + lat_len;
        let hash_alg = SigAlgorithm::from_wire_id(bytes[offset])?;
        let hash_len = u16::from_be_bytes([bytes[offset + 1], bytes[offset + 2]]) as usize;
        if bytes.len() != offset + 3 + hash_len {
            return Err(SigError::InvalidPublicKey(
                "DualPublicKey length mismatch".into(),
            ));
        }
        let hash_bytes = bytes[offset + 3..].to_vec();
        Self::new(
            SigPublicKey::new(lat_alg, lat_bytes),
            SigPublicKey::new(hash_alg, hash_bytes),
            policy,
        )
    }

    /// Serialize to JSON string.
    pub fn to_json(&self) -> SigResult<String> {
        serde_json::to_string(self).map_err(|e| SigError::Serialization(e.to_string()))
    }

    /// Deserialize from JSON string and validate against `policy`.
    pub fn from_json(json: &str, policy: DualPolicy) -> SigResult<Self> {
        let parsed: Self =
            serde_json::from_str(json).map_err(|e| SigError::Serialization(e.to_string()))?;
        parsed.validate(policy)?;
        Ok(parsed)
    }

    /// Verify a [`DualSignature`] bound to a mandatory [`SigningContext`] over the exact same
    /// `canonical_message` bytes. Both halves MUST verify; fails closed if either fails.
    #[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
    pub fn verify_for_role(
        &self,
        policy: DualPolicy,
        context: &SigningContext<'_>,
        canonical_message: &[u8],
        signature: &DualSignature,
    ) -> SigResult<()> {
        let ctx_bytes = context.to_fips_context()?;
        self.verify_ctx(policy, &ctx_bytes, canonical_message, signature)
    }

    /// Low-level context-bound dual verification. Refuses empty `ctx` (`!ctx.is_empty()`).
    #[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
    pub fn verify_ctx(
        &self,
        policy: DualPolicy,
        ctx: &[u8],
        canonical_message: &[u8],
        signature: &DualSignature,
    ) -> SigResult<()> {
        if ctx.is_empty() {
            return Err(SigError::InvalidSigningContext(
                "dual-signature verification refuses empty domain context".into(),
            ));
        }
        check_ctx(ctx)?;
        self.validate(policy)?;
        if signature.lattice.algorithm != self.lattice.algorithm {
            return Err(SigError::DualLatticeFailed);
        }
        if signature.hash_based.algorithm != self.hash_based.algorithm {
            return Err(SigError::DualHashBasedFailed);
        }

        verify_any_ctx(&self.lattice, ctx, canonical_message, &signature.lattice)
            .map_err(|_| SigError::DualLatticeFailed)?;
        verify_any_ctx(
            &self.hash_based,
            ctx,
            canonical_message,
            &signature.hash_based,
        )
        .map_err(|_| SigError::DualHashBasedFailed)?;
        Ok(())
    }
}

/// Combined FIPS 204 (`ML-DSA`) + FIPS 205 (`SLH-DSA`) signature over identical canonical bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualSignature {
    /// FIPS 204 Module-Lattice signature.
    pub lattice: Signature,
    /// FIPS 205 Stateless Hash-Based signature.
    pub hash_based: Signature,
}

impl DualSignature {
    /// Serialize to canonical binary wire bytes:
    /// `b"DSG1" || u8(lat_alg) || u32_be(lat_len) || lat_bytes || u8(hash_alg) || u32_be(hash_len) || hash_bytes`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(14 + self.lattice.bytes.len() + self.hash_based.bytes.len());
        out.extend_from_slice(DUAL_SIGNATURE_MAGIC);
        out.push(self.lattice.algorithm.to_wire_id());
        out.extend_from_slice(&(self.lattice.bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.lattice.bytes);
        out.push(self.hash_based.algorithm.to_wire_id());
        out.extend_from_slice(&(self.hash_based.bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.hash_based.bytes);
        out
    }

    /// Decode from canonical binary wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> SigResult<Self> {
        if bytes.len() < 14 || &bytes[..4] != DUAL_SIGNATURE_MAGIC {
            return Err(SigError::InvalidSignature(
                "malformed DualSignature magic or header".into(),
            ));
        }
        let lat_alg = SigAlgorithm::from_wire_id(bytes[4])?;
        let lat_len = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) as usize;
        if lat_len != lat_alg.signature_size() || bytes.len() < 9 + lat_len + 5 {
            return Err(SigError::InvalidSignature(
                "invalid DualSignature lattice length".into(),
            ));
        }
        let lat_bytes = bytes[9..9 + lat_len].to_vec();
        let offset = 9 + lat_len;
        let hash_alg = SigAlgorithm::from_wire_id(bytes[offset])?;
        let hash_len = u32::from_be_bytes([
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
        ]) as usize;
        if hash_len != hash_alg.signature_size() || bytes.len() != offset + 5 + hash_len {
            return Err(SigError::InvalidSignature(
                "invalid DualSignature hash-based length".into(),
            ));
        }
        let hash_bytes = bytes[offset + 5..].to_vec();
        Ok(Self {
            lattice: Signature::new(lat_alg, lat_bytes),
            hash_based: Signature::new(hash_alg, hash_bytes),
        })
    }

    /// Serialize to JSON string.
    pub fn to_json(&self) -> SigResult<String> {
        serde_json::to_string(self).map_err(|e| SigError::Serialization(e.to_string()))
    }

    /// Deserialize from JSON string.
    pub fn from_json(json: &str) -> SigResult<Self> {
        serde_json::from_str(json).map_err(|e| SigError::Serialization(e.to_string()))
    }
}

#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
enum LatticeHalf {
    MlDsa44(MlDsa44Keypair),
    MlDsa65(MlDsa65Keypair),
    MlDsa87(MlDsa87Keypair),
}

#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
impl LatticeHalf {
    fn public_key(&self) -> SigPublicKey {
        match self {
            LatticeHalf::MlDsa44(k) => k.public_key(),
            LatticeHalf::MlDsa65(k) => k.public_key(),
            LatticeHalf::MlDsa87(k) => k.public_key(),
        }
    }

    fn secret_key(&self) -> SigSecretKey {
        match self {
            LatticeHalf::MlDsa44(k) => k.secret_key(),
            LatticeHalf::MlDsa65(k) => k.secret_key(),
            LatticeHalf::MlDsa87(k) => k.secret_key(),
        }
    }

    fn sign_ctx_deterministic(&self, ctx: &[u8], msg: &[u8]) -> SigResult<Signature> {
        match self {
            LatticeHalf::MlDsa44(k) => k.sign_ctx_deterministic(ctx, msg),
            LatticeHalf::MlDsa65(k) => k.sign_ctx_deterministic(ctx, msg),
            LatticeHalf::MlDsa87(k) => k.sign_ctx_deterministic(ctx, msg),
        }
    }
}

#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
enum HashBasedHalf {
    Shake128s(SlhDsaShake128sKeypair),
    Shake128f(SlhDsaShake128fKeypair),
    Shake192s(SlhDsaShake192sKeypair),
    Shake192f(SlhDsaShake192fKeypair),
    Shake256s(SlhDsaShake256sKeypair),
    Shake256f(SlhDsaShake256fKeypair),
    Sha2_192s(SlhDsaSha2_192sKeypair),
    Sha2_192f(SlhDsaSha2_192fKeypair),
    Sha2_256s(SlhDsaSha2_256sKeypair),
    Sha2_256f(SlhDsaSha2_256fKeypair),
}

#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
impl HashBasedHalf {
    fn public_key(&self) -> SigPublicKey {
        match self {
            HashBasedHalf::Shake128s(k) => k.public_key(),
            HashBasedHalf::Shake128f(k) => k.public_key(),
            HashBasedHalf::Shake192s(k) => k.public_key(),
            HashBasedHalf::Shake192f(k) => k.public_key(),
            HashBasedHalf::Shake256s(k) => k.public_key(),
            HashBasedHalf::Shake256f(k) => k.public_key(),
            HashBasedHalf::Sha2_192s(k) => k.public_key(),
            HashBasedHalf::Sha2_192f(k) => k.public_key(),
            HashBasedHalf::Sha2_256s(k) => k.public_key(),
            HashBasedHalf::Sha2_256f(k) => k.public_key(),
        }
    }

    fn secret_key(&self) -> SigSecretKey {
        match self {
            HashBasedHalf::Shake128s(k) => k.secret_key(),
            HashBasedHalf::Shake128f(k) => k.secret_key(),
            HashBasedHalf::Shake192s(k) => k.secret_key(),
            HashBasedHalf::Shake192f(k) => k.secret_key(),
            HashBasedHalf::Shake256s(k) => k.secret_key(),
            HashBasedHalf::Shake256f(k) => k.secret_key(),
            HashBasedHalf::Sha2_192s(k) => k.secret_key(),
            HashBasedHalf::Sha2_192f(k) => k.secret_key(),
            HashBasedHalf::Sha2_256s(k) => k.secret_key(),
            HashBasedHalf::Sha2_256f(k) => k.secret_key(),
        }
    }

    fn sign_ctx<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        ctx: &[u8],
        msg: &[u8],
    ) -> SigResult<Signature> {
        match self {
            HashBasedHalf::Shake128s(k) => k.sign_ctx(rng, ctx, msg),
            HashBasedHalf::Shake128f(k) => k.sign_ctx(rng, ctx, msg),
            HashBasedHalf::Shake192s(k) => k.sign_ctx(rng, ctx, msg),
            HashBasedHalf::Shake192f(k) => k.sign_ctx(rng, ctx, msg),
            HashBasedHalf::Shake256s(k) => k.sign_ctx(rng, ctx, msg),
            HashBasedHalf::Shake256f(k) => k.sign_ctx(rng, ctx, msg),
            HashBasedHalf::Sha2_192s(k) => k.sign_ctx(rng, ctx, msg),
            HashBasedHalf::Sha2_192f(k) => k.sign_ctx(rng, ctx, msg),
            HashBasedHalf::Sha2_256s(k) => k.sign_ctx(rng, ctx, msg),
            HashBasedHalf::Sha2_256f(k) => k.sign_ctx(rng, ctx, msg),
        }
    }

    fn sign_ctx_deterministic(&self, ctx: &[u8], msg: &[u8]) -> SigResult<Signature> {
        match self {
            HashBasedHalf::Shake128s(k) => k.sign_ctx_deterministic(ctx, msg),
            HashBasedHalf::Shake128f(k) => k.sign_ctx_deterministic(ctx, msg),
            HashBasedHalf::Shake192s(k) => k.sign_ctx_deterministic(ctx, msg),
            HashBasedHalf::Shake192f(k) => k.sign_ctx_deterministic(ctx, msg),
            HashBasedHalf::Shake256s(k) => k.sign_ctx_deterministic(ctx, msg),
            HashBasedHalf::Shake256f(k) => k.sign_ctx_deterministic(ctx, msg),
            HashBasedHalf::Sha2_192s(k) => k.sign_ctx_deterministic(ctx, msg),
            HashBasedHalf::Sha2_192f(k) => k.sign_ctx_deterministic(ctx, msg),
            HashBasedHalf::Sha2_256s(k) => k.sign_ctx_deterministic(ctx, msg),
            HashBasedHalf::Sha2_256f(k) => k.sign_ctx_deterministic(ctx, msg),
        }
    }
}

/// Zeroize-on-drop exportable secret bundle for persisting a [`DualSigner`] across restarts
/// (must always be encrypted at rest by the caller, e.g. via `pqc-kem::pure_aead_wrap::seal_with_key_pure`).
#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DualSignerSecrets {
    #[zeroize(skip)]
    pub policy: DualPolicy,
    #[zeroize(skip)]
    pub lattice_algorithm: SigAlgorithm,
    pub lattice_secret_bytes: Vec<u8>,
    pub lattice_custody_domain: String,
    #[zeroize(skip)]
    pub hash_algorithm: SigAlgorithm,
    pub hash_secret_bytes: Vec<u8>,
    pub hash_custody_domain: String,
}

#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
impl core::fmt::Debug for DualSignerSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DualSignerSecrets")
            .field("policy", &self.policy)
            .field("lattice_algorithm", &self.lattice_algorithm)
            .field("hash_algorithm", &self.hash_algorithm)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

/// Dual-algorithm post-quantum signer enforcing independent keys, custody domains, and
/// identical canonical signing inputs across FIPS 204 (`ML-DSA`) and FIPS 205 (`SLH-DSA`).
#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
pub struct DualSigner {
    policy: DualPolicy,
    lattice_custody_domain: String,
    hash_custody_domain: String,
    lattice: LatticeHalf,
    hash_based: HashBasedHalf,
}

#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
impl core::fmt::Debug for DualSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DualSigner")
            .field("policy", &self.policy)
            .field("lattice_custody_domain", &self.lattice_custody_domain)
            .field("hash_custody_domain", &self.hash_custody_domain)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
fn verify_disjoint_custody_and_entropy(
    lattice_custody_domain: &str,
    hash_custody_domain: &str,
    lattice_seed: &[u8],
    hash_sk: &[u8],
) -> SigResult<()> {
    let lat_dom = lattice_custody_domain.trim();
    let hash_dom = hash_custody_domain.trim();
    if lat_dom.is_empty() || hash_dom.is_empty() {
        return Err(SigError::DualPolicyViolation(
            "both lattice and hash-based custody domain labels must be non-empty".into(),
        ));
    }
    if lat_dom == hash_dom {
        return Err(SigError::DualPolicyViolation(format!(
            "lattice and hash-based keys must reside in distinct custody/failure domains (both used '{lat_dom}')"
        )));
    }
    if lattice_seed.len() >= 16 && lattice_seed.iter().all(|&b| b == lattice_seed[0]) {
        return Err(SigError::DualPolicyViolation(
            "degenerate constant lattice seed rejected".into(),
        ));
    }
    if hash_sk.len() >= 16 && hash_sk[..16].iter().all(|&b| b == hash_sk[0]) {
        return Err(SigError::DualPolicyViolation(
            "degenerate constant hash-based secret key rejected".into(),
        ));
    }
    // Reject any 16-byte substring overlap between the lattice seed and SLH-DSA secret key.
    if lattice_seed.len() >= 16 && hash_sk.len() >= 16 {
        for window in lattice_seed.windows(16) {
            if hash_sk.windows(16).any(|hw| hw == window) {
                return Err(SigError::DualPolicyViolation(
                    "lattice seed and SLH-DSA secret key share overlapping entropy bytes".into(),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]
impl DualSigner {
    /// Generate the recommended fast V3 production pair:
    /// `ML-DSA-65` + `SLH-DSA-SHAKE-192f` under [`DualPolicy::PureShakeLevel3`].
    pub fn generate_ml_dsa_65_shake_192f<R: CryptoRng + RngCore>(
        rng: &mut R,
        lattice_custody_domain: &str,
        hash_custody_domain: &str,
    ) -> SigResult<Self> {
        Self::generate_with_policy(
            rng,
            DualPolicy::PureShakeLevel3,
            SigAlgorithm::MlDsa65,
            lattice_custody_domain,
            SigAlgorithm::SlhDsaShake192f,
            hash_custody_domain,
        )
    }

    /// Generate the compact V3 governance/checkpoint pair:
    /// `ML-DSA-65` + `SLH-DSA-SHAKE-192s` under [`DualPolicy::PureShakeLevel3`].
    pub fn generate_ml_dsa_65_shake_192s<R: CryptoRng + RngCore>(
        rng: &mut R,
        lattice_custody_domain: &str,
        hash_custody_domain: &str,
    ) -> SigResult<Self> {
        Self::generate_with_policy(
            rng,
            DualPolicy::PureShakeLevel3,
            SigAlgorithm::MlDsa65,
            lattice_custody_domain,
            SigAlgorithm::SlhDsaShake192s,
            hash_custody_domain,
        )
    }

    /// Generate a dual signer for the requested `(lattice_alg, hash_alg)` under `policy`
    /// with distinct custody domain labels.
    pub fn generate_with_policy<R: CryptoRng + RngCore>(
        rng: &mut R,
        policy: DualPolicy,
        lattice_alg: SigAlgorithm,
        lattice_custody_domain: &str,
        hash_alg: SigAlgorithm,
        hash_custody_domain: &str,
    ) -> SigResult<Self> {
        policy.validate_algorithms(lattice_alg, hash_alg)?;
        if lattice_custody_domain.trim().is_empty() || hash_custody_domain.trim().is_empty() {
            return Err(SigError::DualPolicyViolation(
                "custody domain labels must be non-empty".into(),
            ));
        }
        if lattice_custody_domain.trim() == hash_custody_domain.trim() {
            return Err(SigError::DualPolicyViolation(format!(
                "lattice and hash-based keys must have distinct custody domains (got '{}')",
                lattice_custody_domain.trim()
            )));
        }

        let (lattice, lat_sk) = match lattice_alg {
            SigAlgorithm::MlDsa44 => {
                let kp = MlDsa44Keypair::generate(rng)?;
                let sk = kp.secret_key();
                (LatticeHalf::MlDsa44(kp), sk)
            }
            SigAlgorithm::MlDsa65 => {
                let kp = MlDsa65Keypair::generate(rng)?;
                let sk = kp.secret_key();
                (LatticeHalf::MlDsa65(kp), sk)
            }
            SigAlgorithm::MlDsa87 => {
                let kp = MlDsa87Keypair::generate(rng)?;
                let sk = kp.secret_key();
                (LatticeHalf::MlDsa87(kp), sk)
            }
            other => {
                return Err(SigError::DualPolicyViolation(format!(
                    "unsupported lattice algorithm {}",
                    other.as_str()
                )))
            }
        };

        let (hash_based, hash_sk) = match hash_alg {
            SigAlgorithm::SlhDsaShake128s => {
                let kp = SlhDsaShake128sKeypair::generate(rng)?;
                let sk = kp.secret_key();
                (HashBasedHalf::Shake128s(kp), sk)
            }
            SigAlgorithm::SlhDsaShake128f => {
                let kp = SlhDsaShake128fKeypair::generate(rng)?;
                let sk = kp.secret_key();
                (HashBasedHalf::Shake128f(kp), sk)
            }
            SigAlgorithm::SlhDsaShake192s => {
                let kp = SlhDsaShake192sKeypair::generate(rng)?;
                let sk = kp.secret_key();
                (HashBasedHalf::Shake192s(kp), sk)
            }
            SigAlgorithm::SlhDsaShake192f => {
                let kp = SlhDsaShake192fKeypair::generate(rng)?;
                let sk = kp.secret_key();
                (HashBasedHalf::Shake192f(kp), sk)
            }
            SigAlgorithm::SlhDsaShake256s => {
                let kp = SlhDsaShake256sKeypair::generate(rng)?;
                let sk = kp.secret_key();
                (HashBasedHalf::Shake256s(kp), sk)
            }
            SigAlgorithm::SlhDsaShake256f => {
                let kp = SlhDsaShake256fKeypair::generate(rng)?;
                let sk = kp.secret_key();
                (HashBasedHalf::Shake256f(kp), sk)
            }
            SigAlgorithm::SlhDsaSha2_192s => {
                let kp = SlhDsaSha2_192sKeypair::generate(rng)?;
                let sk = kp.secret_key();
                (HashBasedHalf::Sha2_192s(kp), sk)
            }
            SigAlgorithm::SlhDsaSha2_192f => {
                let kp = SlhDsaSha2_192fKeypair::generate(rng)?;
                let sk = kp.secret_key();
                (HashBasedHalf::Sha2_192f(kp), sk)
            }
            SigAlgorithm::SlhDsaSha2_256s => {
                let kp = SlhDsaSha2_256sKeypair::generate(rng)?;
                let sk = kp.secret_key();
                (HashBasedHalf::Sha2_256s(kp), sk)
            }
            SigAlgorithm::SlhDsaSha2_256f => {
                let kp = SlhDsaSha2_256fKeypair::generate(rng)?;
                let sk = kp.secret_key();
                (HashBasedHalf::Sha2_256f(kp), sk)
            }
            other => {
                return Err(SigError::DualPolicyViolation(format!(
                    "unsupported dual SLH-DSA algorithm {}",
                    other.as_str()
                )))
            }
        };

        verify_disjoint_custody_and_entropy(
            lattice_custody_domain,
            hash_custody_domain,
            lat_sk.as_bytes(),
            hash_sk.as_bytes(),
        )?;

        Ok(Self {
            policy,
            lattice_custody_domain: lattice_custody_domain.trim().to_string(),
            hash_custody_domain: hash_custody_domain.trim().to_string(),
            lattice,
            hash_based,
        })
    }

    /// Restore a [`DualSigner`] from persisted secret material, enforcing `policy`,
    /// disjoint custody domains, and non-overlapping secret entropy.
    pub fn from_seeds_checked(
        policy: DualPolicy,
        lattice_alg: SigAlgorithm,
        lattice_seed: &[u8],
        lattice_custody_domain: &str,
        hash_alg: SigAlgorithm,
        hash_secret_bytes: &[u8],
        hash_custody_domain: &str,
    ) -> SigResult<Self> {
        policy.validate_algorithms(lattice_alg, hash_alg)?;
        verify_disjoint_custody_and_entropy(
            lattice_custody_domain,
            hash_custody_domain,
            lattice_seed,
            hash_secret_bytes,
        )?;

        let lattice = match lattice_alg {
            SigAlgorithm::MlDsa44 => {
                LatticeHalf::MlDsa44(MlDsa44Keypair::from_secret_key_bytes(lattice_seed)?)
            }
            SigAlgorithm::MlDsa65 => {
                LatticeHalf::MlDsa65(MlDsa65Keypair::from_secret_key_bytes(lattice_seed)?)
            }
            SigAlgorithm::MlDsa87 => {
                LatticeHalf::MlDsa87(MlDsa87Keypair::from_secret_key_bytes(lattice_seed)?)
            }
            other => {
                return Err(SigError::DualPolicyViolation(format!(
                    "unsupported lattice algorithm {}",
                    other.as_str()
                )))
            }
        };

        let hash_based = match hash_alg {
            SigAlgorithm::SlhDsaShake128s => HashBasedHalf::Shake128s(
                SlhDsaShake128sKeypair::from_secret_key_bytes(hash_secret_bytes)?,
            ),
            SigAlgorithm::SlhDsaShake128f => HashBasedHalf::Shake128f(
                SlhDsaShake128fKeypair::from_secret_key_bytes(hash_secret_bytes)?,
            ),
            SigAlgorithm::SlhDsaShake192s => HashBasedHalf::Shake192s(
                SlhDsaShake192sKeypair::from_secret_key_bytes(hash_secret_bytes)?,
            ),
            SigAlgorithm::SlhDsaShake192f => HashBasedHalf::Shake192f(
                SlhDsaShake192fKeypair::from_secret_key_bytes(hash_secret_bytes)?,
            ),
            SigAlgorithm::SlhDsaShake256s => HashBasedHalf::Shake256s(
                SlhDsaShake256sKeypair::from_secret_key_bytes(hash_secret_bytes)?,
            ),
            SigAlgorithm::SlhDsaShake256f => HashBasedHalf::Shake256f(
                SlhDsaShake256fKeypair::from_secret_key_bytes(hash_secret_bytes)?,
            ),
            SigAlgorithm::SlhDsaSha2_192s => HashBasedHalf::Sha2_192s(
                SlhDsaSha2_192sKeypair::from_secret_key_bytes(hash_secret_bytes)?,
            ),
            SigAlgorithm::SlhDsaSha2_192f => HashBasedHalf::Sha2_192f(
                SlhDsaSha2_192fKeypair::from_secret_key_bytes(hash_secret_bytes)?,
            ),
            SigAlgorithm::SlhDsaSha2_256s => HashBasedHalf::Sha2_256s(
                SlhDsaSha2_256sKeypair::from_secret_key_bytes(hash_secret_bytes)?,
            ),
            SigAlgorithm::SlhDsaSha2_256f => HashBasedHalf::Sha2_256f(
                SlhDsaSha2_256fKeypair::from_secret_key_bytes(hash_secret_bytes)?,
            ),
            other => {
                return Err(SigError::DualPolicyViolation(format!(
                    "unsupported dual SLH-DSA algorithm {}",
                    other.as_str()
                )))
            }
        };

        Ok(Self {
            policy,
            lattice_custody_domain: lattice_custody_domain.trim().to_string(),
            hash_custody_domain: hash_custody_domain.trim().to_string(),
            lattice,
            hash_based,
        })
    }

    /// Active policy enforced by this signer.
    pub fn policy(&self) -> DualPolicy {
        self.policy
    }

    /// Custody/failure-domain label for the FIPS 204 lattice key.
    pub fn lattice_custody_domain(&self) -> &str {
        &self.lattice_custody_domain
    }

    /// Custody/failure-domain label for the FIPS 205 hash-based key.
    pub fn hash_custody_domain(&self) -> &str {
        &self.hash_custody_domain
    }

    /// Combined public key.
    pub fn public_key(&self) -> DualPublicKey {
        DualPublicKey {
            lattice: self.lattice.public_key(),
            hash_based: self.hash_based.public_key(),
        }
    }

    /// Export both secret halves into a zeroize-on-drop [`DualSignerSecrets`] bundle for
    /// encrypted-at-rest persistence without dropping down to raw algorithm modules.
    pub fn export_secrets(&self) -> DualSignerSecrets {
        let lat_sk = self.lattice.secret_key();
        let hash_sk = self.hash_based.secret_key();
        DualSignerSecrets {
            policy: self.policy,
            lattice_algorithm: lat_sk.algorithm,
            lattice_secret_bytes: lat_sk.as_bytes().to_vec(),
            lattice_custody_domain: self.lattice_custody_domain.clone(),
            hash_algorithm: hash_sk.algorithm,
            hash_secret_bytes: hash_sk.as_bytes().to_vec(),
            hash_custody_domain: self.hash_custody_domain.clone(),
        }
    }

    /// Restore a [`DualSigner`] from a [`DualSignerSecrets`] bundle, enforcing policy, disjoint
    /// custody domains, and non-overlapping secret entropy fail-closed.
    pub fn from_secrets(secrets: &DualSignerSecrets) -> SigResult<Self> {
        Self::from_seeds_checked(
            secrets.policy,
            secrets.lattice_algorithm,
            &secrets.lattice_secret_bytes,
            &secrets.lattice_custody_domain,
            secrets.hash_algorithm,
            &secrets.hash_secret_bytes,
            &secrets.hash_custody_domain,
        )
    }

    /// Sign the **exact same `canonical_message` bytes** under `context` with both keys
    /// (randomized on the SLH-DSA half).
    pub fn sign_for_role<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        context: &SigningContext<'_>,
        canonical_message: &[u8],
    ) -> SigResult<DualSignature> {
        let ctx_bytes = context.to_fips_context()?;
        self.sign_ctx(rng, &ctx_bytes, canonical_message)
    }

    /// Deterministically sign the **exact same `canonical_message` bytes** under `context`
    /// with both keys.
    pub fn sign_for_role_deterministic(
        &self,
        context: &SigningContext<'_>,
        canonical_message: &[u8],
    ) -> SigResult<DualSignature> {
        let ctx_bytes = context.to_fips_context()?;
        self.sign_ctx_deterministic(&ctx_bytes, canonical_message)
    }

    /// Low-level context-bound dual signing. Refuses empty `ctx`.
    pub fn sign_ctx<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        ctx: &[u8],
        canonical_message: &[u8],
    ) -> SigResult<DualSignature> {
        if ctx.is_empty() {
            return Err(SigError::InvalidSigningContext(
                "dual-signature signing refuses empty domain context".into(),
            ));
        }
        check_ctx(ctx)?;
        let lattice = self
            .lattice
            .sign_ctx_deterministic(ctx, canonical_message)?;
        let hash_based = self.hash_based.sign_ctx(rng, ctx, canonical_message)?;
        Ok(DualSignature {
            lattice,
            hash_based,
        })
    }

    /// Low-level deterministic context-bound dual signing. Refuses empty `ctx`.
    pub fn sign_ctx_deterministic(
        &self,
        ctx: &[u8],
        canonical_message: &[u8],
    ) -> SigResult<DualSignature> {
        if ctx.is_empty() {
            return Err(SigError::InvalidSigningContext(
                "dual-signature signing refuses empty domain context".into(),
            ));
        }
        check_ctx(ctx)?;
        let lattice = self
            .lattice
            .sign_ctx_deterministic(ctx, canonical_message)?;
        let hash_based = self
            .hash_based
            .sign_ctx_deterministic(ctx, canonical_message)?;
        Ok(DualSignature {
            lattice,
            hash_based,
        })
    }
}
