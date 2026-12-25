//! `ML-DSA-65-ES256`: the JOSE composite of ML-DSA-65 and ECDSA over P-256.
//!
//! Specified by `draft-ietf-jose-pq-composite-sigs-07` (JOSE and COSE Composite Signatures
//! for ML-DSA, 23 November 2026, expires 27 May 2027, an Internet-Draft and not yet an RFC;
//! its IANA `alg` values are requested, not assigned). The draft takes key generation,
//! signing, verification and all serialization from RFC 10073 (LAMPS Composite ML-DSA) and
//! adds only the JOSE rules. This module follows both.
//!
//! No third-party verifier for this algorithm exists yet, so interoperability rests on the
//! draft's own Appendix A.1 example, which `tests/jose_composite.rs` verifies.
//!
//! # Construction
//!
//! For a message `M` (for JWS, the signing input `ASCII(b64u(header)) "." ASCII(b64u(payload))`):
//!
//! ```text
//! M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)
//! Prefix = "CompositeAlgorithmSignatures2025"          (32 bytes)
//! Label  = "COMPSIG-MLDSA65-ECDSA-P256-SHA512"         (33 bytes)
//! ctx    = empty, so len(ctx) = 0x00                   (draft section 4.1)
//!
//! mldsaSig = ML-DSA-65.Sign(mldsaSK, M', ctx = Label)   (pure ML-DSA, deterministic here)
//! tradSig  = ECDSA-P256-SHA256.Sign(ecdsaSK, M')        (RFC 6979 nonce)
//! signature = mldsaSig (3309 bytes) || DER Ecdsa-Sig-Value (at most 72 bytes)
//! ```
//!
//! Verification rebuilds `M'` and requires **both** halves to verify. The ML-DSA context
//! here is the composite `Label`, as RFC 10073 requires; the draft's "empty context" rule
//! (RFC 9964 for the pure algorithm) applies to the application context `ctx` inside `M'`,
//! which is why `len(ctx)` is always zero. [`CompositeKeypair::sign`] has no context
//! parameter.
//!
//! # ECDSA malleability
//!
//! **ECDSA signatures are malleable.** If `(r, s)` verifies, so does `(r, n - s)`, and anyone
//! can compute the second without the key. The ML-DSA half is not malleable, but the
//! composite as a whole is: the same message has two valid composite signatures, differing
//! only in `s`. This module handles it like this:
//!
//! * [`CompositeKeypair::sign`] always emits low-S (`s <= n / 2`).
//! * [`CompositePublicKey::verify`] accepts both, because the draft requires it (its own
//!   Appendix A.1 signature is high-S).
//! * [`CompositePublicKey::verify_strict`] and
//!   [`jws::verify_compact_strict`](super::jws::verify_compact_strict) refuse high-S.
//!   [`signature_is_low_s`] tells you which a signature is.
//!
//! **Anyone who hashes a signature to make an identifier (a token id, a replay-cache key, a
//! content address) must verify with `verify_strict`, or must not hash the signature.**
//! Hash the signed bytes or a nonce instead.
//!
//! # Keys
//!
//! * Public key, 2017 bytes: ML-DSA-65 public key (1952) then the X9.62 uncompressed P-256
//!   point (65).
//! * Private key, 83 bytes: the ML-DSA-65 seed (32) then an RFC 5915 `ECPrivateKey` of exactly
//!   the 51-byte form in the draft's Table 3 (curve parameters present, no public key).
//!
//! Key generation runs both component generators. Component keys are never reused: the
//! only way to build a keypair from existing material is [`CompositeKeypair::from_seeds`],
//! for callers (a key-derivation scheme) that derive both components together.
//!
//! # Pre-hash: which rule this module follows
//!
//! The draft's Table 4 lists SHA-512 for `ML-DSA-65-ES256`, which looks wrong next to the
//! name's `ES256` and next to `ML-DSA-44-ES256`, listed with SHA-256. It is not wrong:
//!
//! * The "pre-hash" in Table 4 is the composite-level `PH` in `M'` (RFC 10073 section 3.2),
//!   chosen to match the ML-DSA parameter set (`SHA-512` for ML-DSA-65 and ML-DSA-87,
//!   `SHA-256` for ML-DSA-44). RFC 10073 section 10.1 states the reason: SHA-512 keeps the
//!   composite at ML-DSA-65's security level. The `256` in `ES256` is the hash ECDSA applies
//!   *inside* its own signing step, to `M'`, and is a separate hash.
//! * Table 6 of the draft and RFC 10073's `id-MLDSA65-ECDSA-P256-SHA512` carry the label
//!   `COMPSIG-MLDSA65-ECDSA-P256-SHA512`, and the label is part of `M'`. A SHA-256 pre-hash
//!   would contradict the label, which both documents fix.
//! * The draft's own Appendix A.1 example for `ML-DSA-65-ES256` has a 130-byte `M'`, which is
//!   32 + 33 + 1 + 64, so SHA-512. The examples for the other four algorithms also agree
//!   with Table 4.
//!
//! So the normative text (section 4, "performed exactly as specified in RFC 10073", plus
//! Tables 4 and 6) is consistent, only the algorithm name is easy to misread, and this module
//! uses SHA-512 as the pre-hash and SHA-256 inside ECDSA. `tests/jose_composite.rs` pins that
//! with the draft's example, and lists the example data that does not match the draft text as
//! known deviations.

extern crate alloc;
use alloc::{format, string::ToString, vec::Vec};

use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature as EcdsaSignature, SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey,
};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::error::{SigError, SigResult};
use crate::fips204::MlDsa65Keypair;
use crate::types::{SigAlgorithm, SigPublicKey, Signature};

use super::jwk::AkpJwk;

/// The JOSE `alg` value.
pub const ALG_ML_DSA_65_ES256: &str = "ML-DSA-65-ES256";

/// RFC 10073 prefix, the ASCII bytes of `CompositeAlgorithmSignatures2025`.
pub const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// RFC 10073 label for ML-DSA-65 with ECDSA P-256 and a SHA-512 pre-hash. It is part of
/// `M'` and is also the ML-DSA context string.
pub const COMPOSITE_LABEL: &[u8; 33] = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";

/// Length of the ML-DSA-65 public key inside a composite public key.
pub const ML_DSA_65_PUBLIC_LEN: usize = 1952;
/// Length of an uncompressed P-256 point.
pub const P256_POINT_LEN: usize = 65;
/// Composite public key length.
pub const COMPOSITE_PUBLIC_KEY_LEN: usize = ML_DSA_65_PUBLIC_LEN + P256_POINT_LEN;
/// ML-DSA-65 seed length.
pub const ML_DSA_65_SEED_LEN: usize = 32;
/// Length of the draft's Table 3 `ECPrivateKey` for P-256.
pub const P256_ECPRIVATEKEY_LEN: usize = 51;
/// Composite private key length.
pub const COMPOSITE_PRIVATE_KEY_LEN: usize = ML_DSA_65_SEED_LEN + P256_ECPRIVATEKEY_LEN;
/// ML-DSA-65 signature length.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// Longest DER `Ecdsa-Sig-Value` for P-256.
pub const P256_DER_SIGNATURE_MAX_LEN: usize = 72;

// ECPrivateKey for P-256, Table 3: bytes before d, then d, then bytes after d.
const EC_PRIVATE_KEY_BEFORE: [u8; 7] = [0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
const EC_PRIVATE_KEY_AFTER: [u8; 12] = [
    0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
];

/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
///
/// `ctx` is always empty for JOSE. The parameter is crate-private so that no caller can sign
/// with another value.
pub(crate) fn message_representative_ctx(ctx: &[u8], message: &[u8]) -> SigResult<Vec<u8>> {
    if ctx.len() > 255 {
        return Err(SigError::ContextTooLong { len: ctx.len() });
    }
    let mut out = Vec::with_capacity(32 + 33 + 1 + ctx.len() + 64);
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(COMPOSITE_LABEL);
    out.push(ctx.len() as u8);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&Sha512::digest(message));
    Ok(out)
}

/// The message representative `M'` for JOSE (empty context).
pub fn message_representative(message: &[u8]) -> Vec<u8> {
    // The empty context cannot exceed the length limit.
    message_representative_ctx(&[], message).unwrap_or_default()
}

// ── ECDSA encodings (draft section 4.2) ──────────────────────────────────────

fn der_integer(out: &mut Vec<u8>, raw: &[u8]) {
    let mut i = 0;
    while i + 1 < raw.len() && raw[i] == 0 {
        i += 1;
    }
    let trimmed = &raw[i..];
    out.push(0x02);
    if trimmed[0] >= 0x80 {
        out.push(trimmed.len() as u8 + 1);
        out.push(0x00);
    } else {
        out.push(trimmed.len() as u8);
    }
    out.extend_from_slice(trimmed);
}

/// Encode `r || s` (64 bytes) as a DER `Ecdsa-Sig-Value`.
fn ecdsa_sig_to_der(rs: &[u8; 64]) -> Vec<u8> {
    let mut body = Vec::with_capacity(70);
    der_integer(&mut body, &rs[..32]);
    der_integer(&mut body, &rs[32..]);
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(0x30);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    out
}

fn bad_sig(why: &str) -> SigError {
    SigError::InvalidSignature(format!("ECDSA Ecdsa-Sig-Value: {why}"))
}

fn der_read_integer<'a>(input: &'a [u8], rest: &mut &'a [u8]) -> SigResult<[u8; 32]> {
    if input.len() < 3 || input[0] != 0x02 {
        return Err(bad_sig("expected INTEGER"));
    }
    let len = input[1] as usize;
    if len == 0 || len >= 0x80 || input.len() < 2 + len {
        return Err(bad_sig("bad INTEGER length"));
    }
    let value = &input[2..2 + len];
    *rest = &input[2 + len..];
    if value[0] & 0x80 != 0 {
        return Err(bad_sig("negative INTEGER"));
    }
    if value.len() > 1 && value[0] == 0 && value[1] & 0x80 == 0 {
        return Err(bad_sig("non-minimal INTEGER"));
    }
    let stripped = if value[0] == 0 { &value[1..] } else { value };
    if stripped.len() > 32 {
        return Err(bad_sig("INTEGER longer than 32 bytes"));
    }
    let mut out = [0u8; 32];
    out[32 - stripped.len()..].copy_from_slice(stripped);
    Ok(out)
}

/// Decode a DER `Ecdsa-Sig-Value` in exactly the form the draft's section 4.2.1 produces.
/// Anything else is rejected.
fn ecdsa_sig_from_der(der: &[u8]) -> SigResult<[u8; 64]> {
    if der.len() < 8 || der.len() > P256_DER_SIGNATURE_MAX_LEN || der[0] != 0x30 {
        return Err(bad_sig("expected SEQUENCE of at most 72 bytes"));
    }
    if der[1] as usize != der.len() - 2 {
        return Err(bad_sig("SEQUENCE length does not match"));
    }
    let mut rest: &[u8] = &[];
    let r = der_read_integer(&der[2..], &mut rest)?;
    let mut tail: &[u8] = &[];
    let s = der_read_integer(rest, &mut tail)?;
    if !tail.is_empty() {
        return Err(bad_sig("trailing bytes"));
    }
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&r);
    out[32..].copy_from_slice(&s);
    Ok(out)
}

// ── Low-S (ECDSA malleability) ───────────────────────────────────────────────

/// The P-256 group order `n`, big-endian.
const P256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];
/// `n >> 1`, the largest `s` that counts as low-S.
const P256_HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

/// True when `s` (the second half of `r || s`) is above `n / 2`.
fn s_is_high(rs: &[u8; 64]) -> bool {
    rs[32..] > P256_HALF_ORDER[..]
}

/// Replace `s` with `n - s`. `s` must be in `1..n`.
fn negate_s(rs: &mut [u8; 64]) {
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = P256_ORDER[i] as i16 - rs[32 + i] as i16 - borrow;
        if d < 0 {
            rs[32 + i] = (d + 256) as u8;
            borrow = 1;
        } else {
            rs[32 + i] = d as u8;
            borrow = 0;
        }
    }
}

/// Whether the ECDSA half of a composite signature has a low `s` (at most `n / 2`).
///
/// Returns `Err` when the signature is not well formed. ECDSA signatures are malleable, so a
/// signature must not be used as an identifier unless this is true and the verifier was
/// [`CompositePublicKey::verify_strict`].
pub fn signature_is_low_s(signature: &[u8]) -> SigResult<bool> {
    if signature.len() <= ML_DSA_65_SIGNATURE_LEN
        || signature.len() > ML_DSA_65_SIGNATURE_LEN + P256_DER_SIGNATURE_MAX_LEN
    {
        return Err(SigError::InvalidSignature(format!(
            "ML-DSA-65-ES256 signature has bad length {}",
            signature.len()
        )));
    }
    let rs = ecdsa_sig_from_der(&signature[ML_DSA_65_SIGNATURE_LEN..])?;
    Ok(!s_is_high(&rs))
}

// ── Keys ─────────────────────────────────────────────────────────────────────

/// An `ML-DSA-65-ES256` public key (2017 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct CompositePublicKey {
    bytes: Vec<u8>,
    ecdsa: EcdsaVerifyingKey,
}

impl core::fmt::Debug for CompositePublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CompositePublicKey({} bytes)", self.bytes.len())
    }
}

impl CompositePublicKey {
    /// Parse `mldsaPK || X9.62 uncompressed point`. The point must be on the curve.
    pub fn from_bytes(bytes: &[u8]) -> SigResult<Self> {
        if bytes.len() != COMPOSITE_PUBLIC_KEY_LEN {
            return Err(SigError::InvalidPublicKey(format!(
                "ML-DSA-65-ES256 public key must be {COMPOSITE_PUBLIC_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let point = &bytes[ML_DSA_65_PUBLIC_LEN..];
        if point[0] != 0x04 {
            return Err(SigError::InvalidPublicKey(
                "P-256 point must be uncompressed (0x04)".to_string(),
            ));
        }
        let ecdsa = EcdsaVerifyingKey::from_sec1_bytes(point).map_err(|_| {
            SigError::InvalidPublicKey("P-256 point is not on the curve".to_string())
        })?;
        Ok(Self {
            bytes: bytes.to_vec(),
            ecdsa,
        })
    }

    /// The serialized public key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The ML-DSA-65 half.
    pub fn ml_dsa_public_key(&self) -> SigPublicKey {
        SigPublicKey::new(
            SigAlgorithm::MlDsa65,
            self.bytes[..ML_DSA_65_PUBLIC_LEN].to_vec(),
        )
    }

    /// The public JWK for this key.
    pub fn to_jwk(&self) -> AkpJwk {
        AkpJwk::from_composite_public(self)
    }

    /// Verify a composite signature over `message`. Both halves must verify.
    ///
    /// This accepts an ECDSA half with either `s` or `n - s`, as the draft requires (its own
    /// Appendix A.1 signature has a high `s`). ECDSA signatures are therefore malleable:
    /// anyone can turn a valid signature into a second valid one without the key. Do not hash
    /// or compare signatures as identifiers after this call. Use
    /// [`verify_strict`](Self::verify_strict), or do not hash the signature.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> SigResult<()> {
        self.verify_ctx(&[], message, signature)
    }

    /// Like [`verify`](Self::verify), and also refuses an ECDSA half whose `s` is above
    /// `n / 2` (a "high-S" signature). Every signature [`CompositeKeypair::sign`] makes is
    /// low-S, so this accepts exactly one encoding of each signature this crate produced.
    /// It rejects the draft's own Appendix A.1 example, which is high-S.
    pub fn verify_strict(&self, message: &[u8], signature: &[u8]) -> SigResult<()> {
        let (pq, classical) = self.verify_halves_impl(&[], message, signature, true)?;
        if pq && classical {
            Ok(())
        } else {
            Err(SigError::VerificationFailed)
        }
    }

    pub(crate) fn verify_ctx(&self, ctx: &[u8], message: &[u8], signature: &[u8]) -> SigResult<()> {
        let (pq, classical) = self.verify_halves(ctx, message, signature)?;
        if pq && classical {
            Ok(())
        } else {
            Err(SigError::VerificationFailed)
        }
    }

    /// Verify both halves independently, returning `(ml_dsa_ok, ecdsa_ok)`. `Err` only for a
    /// signature that is not well formed.
    pub(crate) fn verify_halves(
        &self,
        ctx: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> SigResult<(bool, bool)> {
        self.verify_halves_impl(ctx, message, signature, false)
    }

    fn verify_halves_impl(
        &self,
        ctx: &[u8],
        message: &[u8],
        signature: &[u8],
        strict: bool,
    ) -> SigResult<(bool, bool)> {
        if signature.len() <= ML_DSA_65_SIGNATURE_LEN
            || signature.len() > ML_DSA_65_SIGNATURE_LEN + P256_DER_SIGNATURE_MAX_LEN
        {
            return Err(SigError::InvalidSignature(format!(
                "ML-DSA-65-ES256 signature must be {}..={} bytes, got {}",
                ML_DSA_65_SIGNATURE_LEN + 8,
                ML_DSA_65_SIGNATURE_LEN + P256_DER_SIGNATURE_MAX_LEN,
                signature.len()
            )));
        }
        let (pq_bytes, der) = signature.split_at(ML_DSA_65_SIGNATURE_LEN);
        let rs = ecdsa_sig_from_der(der)?;
        if strict && s_is_high(&rs) {
            return Err(bad_sig(
                "s is above n/2 (high-S), refused by strict verification",
            ));
        }
        let ecdsa_sig = EcdsaSignature::from_slice(&rs)
            .map_err(|_| bad_sig("r or s is zero or not below the group order"))?;

        let m_prime = message_representative_ctx(ctx, message)?;
        let pq_ok = MlDsa65Keypair::verify_ctx(
            &self.ml_dsa_public_key(),
            COMPOSITE_LABEL,
            &m_prime,
            &Signature::new(SigAlgorithm::MlDsa65, pq_bytes.to_vec()),
        )
        .is_ok();
        let classical_ok = self.ecdsa.verify(&m_prime, &ecdsa_sig).is_ok();
        Ok((pq_ok, classical_ok))
    }
}

/// An `ML-DSA-65-ES256` keypair.
pub struct CompositeKeypair {
    ml_dsa: MlDsa65Keypair,
    ecdsa: EcdsaSigningKey,
}

impl core::fmt::Debug for CompositeKeypair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CompositeKeypair([REDACTED])")
    }
}

impl CompositeKeypair {
    /// Generate a fresh keypair; both component generators run.
    pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> SigResult<Self> {
        let ml_dsa = MlDsa65Keypair::generate(rng)?;
        // Rejection sampling: a uniform 32-byte string is a valid scalar with overwhelming
        // probability, and the loop is bounded in practice.
        let mut d = Zeroizing::new([0u8; 32]);
        loop {
            rng.fill_bytes(&mut d[..]);
            if let Ok(ecdsa) = EcdsaSigningKey::from_slice(&d[..]) {
                return Ok(Self { ml_dsa, ecdsa });
            }
        }
    }

    /// Build a keypair from an ML-DSA-65 seed and a P-256 scalar `d`, both of which the
    /// caller derived together for this key. `d` must be in `1..n`.
    pub fn from_seeds(ml_dsa_seed: &[u8; 32], ecdsa_d: &[u8; 32]) -> SigResult<Self> {
        let ml_dsa = MlDsa65Keypair::from_secret_key_bytes(ml_dsa_seed)?;
        let ecdsa = EcdsaSigningKey::from_slice(ecdsa_d)
            .map_err(|_| SigError::InvalidSecretKey("P-256 scalar is out of range".to_string()))?;
        Ok(Self { ml_dsa, ecdsa })
    }

    /// The public key.
    pub fn public_key(&self) -> CompositePublicKey {
        let mut bytes = self.ml_dsa.public_key().bytes;
        bytes.extend_from_slice(self.ecdsa.verifying_key().to_sec1_point(false).as_bytes());
        // The point comes from our own key, so it parses.
        CompositePublicKey {
            bytes,
            ecdsa: *self.ecdsa.verifying_key(),
        }
    }

    /// `SerializePrivateKey`: the ML-DSA seed then the 51-byte `ECPrivateKey`.
    pub fn private_key_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(COMPOSITE_PRIVATE_KEY_LEN));
        out.extend_from_slice(self.ml_dsa.secret_key().as_bytes());
        out.extend_from_slice(&EC_PRIVATE_KEY_BEFORE);
        out.extend_from_slice(self.ecdsa.to_bytes().as_slice());
        out.extend_from_slice(&EC_PRIVATE_KEY_AFTER);
        out
    }

    /// `DeserializePrivateKey`. Rejects any `ECPrivateKey` that is not the exact Table 3 form,
    /// including one with the optional public key field.
    pub fn from_private_key_bytes(bytes: &[u8]) -> SigResult<Self> {
        if bytes.len() != COMPOSITE_PRIVATE_KEY_LEN {
            return Err(SigError::InvalidSecretKey(format!(
                "ML-DSA-65-ES256 private key must be {COMPOSITE_PRIVATE_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let (seed, ec) = bytes.split_at(ML_DSA_65_SEED_LEN);
        if ec[..7] != EC_PRIVATE_KEY_BEFORE || ec[39..] != EC_PRIVATE_KEY_AFTER {
            return Err(SigError::InvalidSecretKey(
                "ECPrivateKey is not the exact P-256 form of the draft's Table 3".to_string(),
            ));
        }
        let mut d = Zeroizing::new([0u8; 32]);
        d.copy_from_slice(&ec[7..39]);
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(seed);
        Self::from_seeds(&s, &d)
    }

    /// The private JWK (`alg: ML-DSA-65-ES256`).
    pub fn to_jwk(&self) -> AkpJwk {
        AkpJwk::from_composite_keypair(self)
    }

    /// Sign `message`. Deterministic: ECDSA uses an RFC 6979 nonce and ML-DSA its
    /// deterministic mode.
    pub fn sign(&self, message: &[u8]) -> SigResult<Vec<u8>> {
        self.sign_ctx(&[], message)
    }

    pub(crate) fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> SigResult<Vec<u8>> {
        let m_prime = message_representative_ctx(ctx, message)?;
        let pq = self
            .ml_dsa
            .sign_ctx_deterministic(COMPOSITE_LABEL, &m_prime)?;
        let classical: EcdsaSignature = self
            .ecdsa
            .try_sign(&m_prime)
            .map_err(|e| SigError::Signing(format!("ECDSA: {e}")))?;
        let mut rs: [u8; 64] = classical.to_bytes().into();
        // Always emit low-S, whatever the signer returned, so a signature has one canonical form.
        if s_is_high(&rs) {
            negate_s(&mut rs);
        }
        let mut out = pq.bytes;
        out.extend_from_slice(&ecdsa_sig_to_der(&rs));
        Ok(out)
    }

    /// Sign only the ECDSA half over `M'` of `message`, for tests that build a mixed signature.
    #[cfg(test)]
    pub(crate) fn sign_ecdsa_half(&self, ctx: &[u8], message: &[u8]) -> Vec<u8> {
        let m_prime = message_representative_ctx(ctx, message).unwrap();
        let sig: EcdsaSignature = self.ecdsa.try_sign(&m_prime).unwrap();
        ecdsa_sig_to_der(&sig.to_bytes().into())
    }

    /// Sign only the ML-DSA half over `M'` of `message`, for tests that build a mixed signature.
    #[cfg(test)]
    pub(crate) fn sign_ml_dsa_half(&self, ctx: &[u8], message: &[u8]) -> Vec<u8> {
        let m_prime = message_representative_ctx(ctx, message).unwrap();
        self.ml_dsa
            .sign_ctx_deterministic(COMPOSITE_LABEL, &m_prime)
            .unwrap()
            .bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kp() -> CompositeKeypair {
        let mut seed = [0u8; 32];
        let mut d = [0u8; 32];
        for i in 0..32 {
            seed[i] = i as u8;
            d[i] = 0x40 + i as u8;
        }
        CompositeKeypair::from_seeds(&seed, &d).unwrap()
    }

    #[test]
    fn untouched_signature_verifies() {
        let k = kp();
        let sig = k.sign(b"msg").unwrap();
        assert_eq!(
            k.public_key().verify_halves(&[], b"msg", &sig).unwrap(),
            (true, true)
        );
        k.public_key().verify(b"msg", &sig).unwrap();
    }

    /// Both halves must verify: swap in a valid signature of the other half over different
    /// bytes. The test also shows the swapped half is itself valid for the bytes it signed,
    /// so the failure is the wrong-bytes check and not a malformed half.
    #[test]
    fn replacing_either_half_with_a_valid_signature_over_other_bytes_fails() {
        let k = kp();
        let pk = k.public_key();
        let good = k.sign(b"signed bytes").unwrap();
        assert_eq!(
            pk.verify_halves(&[], b"signed bytes", &good).unwrap(),
            (true, true)
        );

        // ES256 half replaced: a valid ECDSA signature (same key) over different bytes.
        let other_ecdsa = k.sign_ecdsa_half(&[], b"different bytes");
        let mut swapped = good[..ML_DSA_65_SIGNATURE_LEN].to_vec();
        swapped.extend_from_slice(&other_ecdsa);
        assert_eq!(
            pk.verify_halves(
                &[],
                b"different bytes",
                &k.sign(b"different bytes").unwrap()
            )
            .unwrap(),
            (true, true),
            "control: the replacement half is valid for its own bytes"
        );
        assert_eq!(
            pk.verify_halves(&[], b"signed bytes", &swapped).unwrap(),
            (true, false)
        );
        assert!(pk.verify(b"signed bytes", &swapped).is_err());

        // ML-DSA half replaced: a valid ML-DSA signature (same key, same label) over different bytes.
        let other_pq = k.sign_ml_dsa_half(&[], b"different bytes");
        let mut swapped = other_pq;
        swapped.extend_from_slice(&good[ML_DSA_65_SIGNATURE_LEN..]);
        assert_eq!(
            pk.verify_halves(&[], b"signed bytes", &swapped).unwrap(),
            (false, true)
        );
        assert!(pk.verify(b"signed bytes", &swapped).is_err());
    }

    #[test]
    fn non_empty_context_does_not_verify_as_jose() {
        let k = kp();
        let pk = k.public_key();
        let with_ctx = k.sign_ctx(b"app-ctx", b"msg").unwrap();
        // It verifies only with the same non-empty context (control), never as JOSE.
        pk.verify_ctx(b"app-ctx", b"msg", &with_ctx).unwrap();
        assert_eq!(
            pk.verify_halves(&[], b"msg", &with_ctx).unwrap(),
            (false, false)
        );
        assert!(pk.verify(b"msg", &with_ctx).is_err());
        pk.verify(b"msg", &k.sign(b"msg").unwrap()).unwrap();
    }

    #[test]
    fn der_round_trip_covers_every_length_class() {
        // r, s with leading zero bytes and with the high bit set.
        let cases: [([u8; 32], [u8; 32]); 4] = [
            ([0x4F; 32], [0x4F; 32]),
            ([0xF3; 32], [0xF3; 32]),
            (
                {
                    let mut a = [0x55; 32];
                    a[0] = 0;
                    a
                },
                [0x7F; 32],
            ),
            (
                {
                    let mut a = [0x55; 32];
                    a[0] = 0;
                    a[1] = 0;
                    a[2] = 0x80;
                    a
                },
                {
                    let mut b = [0x01; 32];
                    b[0] = 0;
                    b
                },
            ),
        ];
        for (r, s) in cases {
            let mut rs = [0u8; 64];
            rs[..32].copy_from_slice(&r);
            rs[32..].copy_from_slice(&s);
            let der = ecdsa_sig_to_der(&rs);
            assert!(der.len() <= P256_DER_SIGNATURE_MAX_LEN);
            assert_eq!(ecdsa_sig_from_der(&der).unwrap(), rs);
        }
    }

    #[test]
    fn der_matches_the_draft_worked_example_lengths() {
        // Section 4.2.1: r = 00 07 ... (31 bytes), s = 4F ... (32 bytes) gives 30 43.
        let mut rs = [0x4Fu8; 64];
        rs[0] = 0x00;
        rs[1] = 0x07;
        let der = ecdsa_sig_to_der(&rs);
        assert_eq!(&der[..4], &[0x30, 0x43, 0x02, 0x1F]);
        assert_eq!(der.len(), 69);
    }

    #[test]
    fn negate_s_is_an_involution_and_flips_the_class() {
        let mut rs = [0u8; 64];
        rs[0] = 0x11;
        for (i, b) in rs[32..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let low = !s_is_high(&rs);
        let original = rs;
        negate_s(&mut rs);
        assert_eq!(s_is_high(&rs), low, "n - s lands on the other side of n/2");
        assert_eq!(rs[..32], original[..32], "r is untouched");
        negate_s(&mut rs);
        assert_eq!(rs, original);
        // The boundary: s = n/2 is low, and n - n/2 = n/2 + 1 is high.
        let mut edge = [0u8; 64];
        edge[32..].copy_from_slice(&P256_HALF_ORDER);
        assert!(!s_is_high(&edge));
        negate_s(&mut edge);
        assert!(s_is_high(&edge));
    }

    /// The draft example signature is high-S: `verify` accepts it and `verify_strict` refuses
    /// it. Flipping `s` to `n - s` and re-encoding minimally gives a second valid signature
    /// that both accept.
    #[test]
    fn draft_signature_is_high_s_and_its_flip_is_low_s() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/vectors/jose/draft-ietf-jose-pq-composite-sigs-07-ml-dsa-65-es256.json"
        ))
        .unwrap();
        let sig = hex::decode(v["raw_composite_signature"].as_str().unwrap()).unwrap();
        let tbs = hex::decode(v["raw_to_be_signed"].as_str().unwrap()).unwrap();
        let pk = CompositePublicKey::from_bytes(
            &hex::decode(v["raw_composite_public_key"].as_str().unwrap()).unwrap(),
        )
        .unwrap();

        assert!(!signature_is_low_s(&sig).unwrap());
        pk.verify(&tbs, &sig)
            .expect("standard verify accepts the draft example");
        assert!(
            pk.verify_strict(&tbs, &sig).is_err(),
            "strict verify refuses high-S"
        );

        let mut rs = ecdsa_sig_from_der(&sig[ML_DSA_65_SIGNATURE_LEN..]).unwrap();
        negate_s(&mut rs);
        let mut flipped = sig[..ML_DSA_65_SIGNATURE_LEN].to_vec();
        flipped.extend_from_slice(&ecdsa_sig_to_der(&rs));
        assert_ne!(flipped, sig);
        assert!(signature_is_low_s(&flipped).unwrap());
        pk.verify(&tbs, &flipped)
            .expect("the flipped copy is also a valid signature");
        pk.verify_strict(&tbs, &flipped).expect("and it is low-S");
    }

    #[test]
    fn our_signatures_are_always_low_s_and_pass_strict() {
        for n in 0u8..40 {
            let mut seed = [n; 32];
            let mut d = [0x30u8; 32];
            seed[0] = n;
            d[1] = n;
            let k = CompositeKeypair::from_seeds(&seed, &d).unwrap();
            let msg = [n, 1, 2, 3];
            let sig = k.sign(&msg).unwrap();
            assert!(signature_is_low_s(&sig).unwrap(), "seed {n}");
            k.public_key().verify_strict(&msg, &sig).unwrap();
            // The high-S twin of our own signature verifies normally and fails strictly.
            let mut rs = ecdsa_sig_from_der(&sig[ML_DSA_65_SIGNATURE_LEN..]).unwrap();
            negate_s(&mut rs);
            let mut twin = sig[..ML_DSA_65_SIGNATURE_LEN].to_vec();
            twin.extend_from_slice(&ecdsa_sig_to_der(&rs));
            k.public_key().verify(&msg, &twin).unwrap();
            assert!(k.public_key().verify_strict(&msg, &twin).is_err());
        }
    }

    #[test]
    fn der_rejects_non_canonical_forms() {
        let mut rs = [0x4Fu8; 64];
        rs[0] = 0xF3;
        let good = ecdsa_sig_to_der(&rs);
        ecdsa_sig_from_der(&good).expect("control");
        // Trailing byte.
        let mut bad = good.clone();
        bad.push(0);
        assert!(ecdsa_sig_from_der(&bad).is_err());
        // Wrong SEQUENCE length.
        let mut bad = good.clone();
        bad[1] -= 1;
        assert!(ecdsa_sig_from_der(&bad).is_err());
        // Non-minimal INTEGER: 00 prefix on a value below 0x80.
        let mut bad = Vec::new();
        bad.extend_from_slice(&[0x30, 0x08, 0x02, 0x02, 0x00, 0x01, 0x02, 0x02, 0x00, 0x01]);
        assert!(ecdsa_sig_from_der(&bad).is_err());
        // Negative INTEGER (high bit set, no 00 prefix).
        let bad = [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];
        assert!(ecdsa_sig_from_der(&bad).is_err());
        // Long-form length.
        let bad = [0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
        assert!(ecdsa_sig_from_der(&bad).is_err());
    }
}
