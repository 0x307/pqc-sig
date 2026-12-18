//! WASM/JS bindings for `pqc-sig`, via `wasm-bindgen`.
//!
//! This crate IS the final linked artifact (`crate-type = ["cdylib"]`, see
//! Cargo.toml) — the standalone `.wasm` module `build-wasm.ps1` produces. It
//! depends on `pqc-sig` as an ordinary `no_std` library and supplies the
//! `#[global_allocator]`/`#[panic_handler]` lang items that a standalone
//! `no_std` binary needs (`pqc-sig` itself never does — see its own
//! src/lib.rs).
//!
//! All byte arrays cross the WASM boundary as `Uint8Array`.
//! All errors are returned as JavaScript `Error` objects (via `Result<T, JsValue>`).
//!
//! # Usage from JavaScript
//! ```javascript
//! import init, {
//!   WasmMlDsa65Keypair,
//!   ml_dsa_65_verify,
//! } from './pqc_sig.js';
//!
//! await init();
//!
//! const keypair = new WasmMlDsa65Keypair();
//! const pubKeyBytes = keypair.public_key_bytes();
//! const signature = keypair.sign(new TextEncoder().encode("Hello, world!"));
//! const valid = ml_dsa_65_verify(pubKeyBytes, new TextEncoder().encode("Hello, world!"), signature);
//! ```
//!
//! ## Domain separation and pre-hash (0.4.0)
//!
//! Every keypair resource covered by these bindings (ML-DSA ×3, SLH-DSA ×12 — the same
//! subset the rest of this module covers; FN-DSA and hybrid have no bindings here, same
//! as before) also exposes `sign_ctx`/`sign_prehash`, with matching free `*_verify_ctx`/
//! `*_verify_prehash` functions, mirroring `pqc_sig`'s Rust-side `sign_ctx`/
//! `sign_prehash` API (see the crate-level docs in the `pqc-sig` crate). `sign_prehash`/
//! `*_verify_prehash` take the pre-hash function as its [`pqc_sig::prehash::PreHash::name`]
//! string (e.g. `"SHA-512"`, `"SHAKE256"`).
//!
//! ```javascript
//! const kp = new WasmMlDsa65Keypair();
//! const ctxSig = kp.sign_ctx(new TextEncoder().encode("8gentz-agent-v1"), message);
//! ml_dsa_65_verify_ctx(kp.public_key_bytes(), new TextEncoder().encode("8gentz-agent-v1"), message, ctxSig);
//!
//! const digest = /* caller-computed SHA-512 digest */;
//! const phSig = kp.sign_prehash(new TextEncoder().encode("8gentz-module-v1"), "SHA-512", digest);
//! ml_dsa_65_verify_prehash(kp.public_key_bytes(), new TextEncoder().encode("8gentz-module-v1"), "SHA-512", digest, phSig);
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

#[cfg(not(feature = "std"))]
extern crate alloc;
#[cfg(not(feature = "std"))]
use alloc::{string::{String, ToString}, vec::Vec, format};

// ── no_std runtime hooks ─────────────────────────────────────────────────────
// Unlike pqc-sig (an ordinary rlib library that must never claim these --
// see its src/lib.rs), this crate's crate-type is unconditionally
// ["cdylib"]: it IS the final linked artifact by construction, so it's
// always correct for it to supply them when std is off.

#[cfg(not(feature = "std"))]
#[global_allocator]
static ALLOC: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // Trap instead of spinning: `loop {}` hung the host's JS thread on any
    // panic (an RNG failure, an `.unwrap()`, OOM). The `unreachable`
    // instruction surfaces as a `RuntimeError` the caller can catch.
    #[cfg(target_arch = "wasm32")]
    core::arch::wasm32::unreachable();
    #[cfg(not(target_arch = "wasm32"))]
    loop {}
}

use wasm_bindgen::prelude::*;

use pqc_sig::fips204::{MlDsa44Keypair, MlDsa65Keypair, MlDsa87Keypair};
use pqc_sig::fips205::{
    SlhDsaSha2_128sKeypair, SlhDsaSha2_128fKeypair,
    SlhDsaSha2_192sKeypair, SlhDsaSha2_192fKeypair,
    SlhDsaSha2_256sKeypair, SlhDsaSha2_256fKeypair,
    SlhDsaShake128sKeypair, SlhDsaShake128fKeypair,
    SlhDsaShake192sKeypair, SlhDsaShake192fKeypair,
    SlhDsaShake256sKeypair, SlhDsaShake256fKeypair,
};
use pqc_sig::prehash::PreHash;
use pqc_sig::types::{SigAlgorithm, SigPublicKey, Signature};

// ── RNG for WASM ──────────────────────────────────────────────────────────────
// In WASM, entropy comes from window.crypto.getRandomValues() via getrandom
// 0.4's `wasm_js` backend. Not `rand_core::OsRng` + getrandom 0.2: that
// combination pulls in `js-sys`'s default (`std`) feature transitively
// (getrandom 0.2.17's own wasm32 `js-sys` dependency edge doesn't disable
// it), which links real `std` into this artifact -- fatal for the no_std
// build, whose whole point is supplying std's lang items itself (above).
// getrandom 0.4's `wasm_js` backend disables default features throughout
// its own dependency edges, so it doesn't have this problem.

struct WasmCryptoRng;

impl rand_core::RngCore for WasmCryptoRng {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("browser CSPRNG (getrandom) failed");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        getrandom::fill(dest).map_err(|_| {
            rand_core::Error::from(
                core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap(),
            )
        })
    }
}

impl rand_core::CryptoRng for WasmCryptoRng {}

fn wasm_rng() -> WasmCryptoRng {
    WasmCryptoRng
}

// ── Error Conversion ──────────────────────────────────────────────────────────

fn to_js_error(e: pqc_sig::SigError) -> JsValue {
    JsValue::from_str(&e.to_string())
}

// ── Pre-hash name parsing (0.4.0) ───────────────────────────────────────────
// Maps the wire-friendly string form used at the WASM/JS boundary to
// `pqc_sig::prehash::PreHash`. The accepted strings are exactly
// `PreHash::name()`'s outputs, so `pqc_sig_version()`-style symmetry holds:
// whatever a Rust caller sees from `.name()`, a JS caller can pass back in.

fn parse_prehash(name: &str) -> Result<PreHash, JsValue> {
    match name {
        "SHA-256" => Ok(PreHash::Sha256),
        "SHA-384" => Ok(PreHash::Sha384),
        "SHA-512" => Ok(PreHash::Sha512),
        "SHA3-256" => Ok(PreHash::Sha3_256),
        "SHA3-384" => Ok(PreHash::Sha3_384),
        "SHA3-512" => Ok(PreHash::Sha3_512),
        "SHAKE128" => Ok(PreHash::Shake128),
        "SHAKE256" => Ok(PreHash::Shake256),
        other => Err(JsValue::from_str(&format!(
            "unknown pre-hash name '{}': expected one of SHA-256, SHA-384, SHA-512, \
             SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256",
            other
        ))),
    }
}

// ── ML-DSA-44 ─────────────────────────────────────────────────────────────────

/// ML-DSA-44 keypair for WASM environments (Security Level 2).
#[wasm_bindgen]
pub struct WasmMlDsa44Keypair {
    inner: MlDsa44Keypair,
}

#[wasm_bindgen]
impl WasmMlDsa44Keypair {
    /// Generate a new ML-DSA-44 keypair using the browser's Web Crypto entropy source.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmMlDsa44Keypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = MlDsa44Keypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }

    /// Returns the public key as raw bytes (1312 bytes).
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.inner.public_key().bytes
    }

    /// Returns the public key as a base64url string.
    #[wasm_bindgen]
    pub fn public_key_base64url(&self) -> String {
        self.inner.public_key().to_base64url()
    }

    /// Sign a message, returning the signature bytes (2420 bytes).
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }

    /// Sign a message with a domain-separation context string (FIPS 204 §5.2).
    /// `ctx` must be at most 255 bytes, or this rejects with `ContextTooLong`. An
    /// empty `ctx` is byte-identical to [`Self::sign`].
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }

    /// Sign a pre-computed digest using the `HashML-DSA` construction (FIPS 204 §5.4).
    /// `hash` is a [`pqc_sig::prehash::PreHash::name`] string (e.g. `"SHA-512"`).
    /// Rejects with `PreHashTooWeak`/`InvalidDigestLength` as appropriate.
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an ML-DSA-44 signature.
///
/// Returns `true` if valid, `false` if invalid.
#[wasm_bindgen]
pub fn ml_dsa_44_verify(
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa44, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa44, signature_bytes.to_vec());
    MlDsa44Keypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an ML-DSA-44 signature made with [`WasmMlDsa44Keypair::sign_ctx`].
///
/// Returns `Ok(())` if valid; the rejected `Err` carries the specific reason
/// (wrong context, `ContextTooLong`, verification failure, ...).
#[wasm_bindgen]
pub fn ml_dsa_44_verify_ctx(
    public_key_bytes: &[u8],
    ctx: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa44, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa44, signature_bytes.to_vec());
    MlDsa44Keypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an ML-DSA-44 signature made with [`WasmMlDsa44Keypair::sign_prehash`].
#[wasm_bindgen]
pub fn ml_dsa_44_verify_prehash(
    public_key_bytes: &[u8],
    ctx: &[u8],
    hash: &str,
    digest: &[u8],
    signature_bytes: &[u8],
) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa44, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa44, signature_bytes.to_vec());
    MlDsa44Keypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── ML-DSA-65 ─────────────────────────────────────────────────────────────────

/// ML-DSA-65 keypair for WASM environments (Security Level 3, recommended).
#[wasm_bindgen]
pub struct WasmMlDsa65Keypair {
    inner: MlDsa65Keypair,
}

#[wasm_bindgen]
impl WasmMlDsa65Keypair {
    /// Generate a new ML-DSA-65 keypair using the browser's Web Crypto entropy source.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmMlDsa65Keypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = MlDsa65Keypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }

    /// Returns the public key as raw bytes (1952 bytes).
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.inner.public_key().bytes
    }

    /// Returns the public key as a base64url string.
    #[wasm_bindgen]
    pub fn public_key_base64url(&self) -> String {
        self.inner.public_key().to_base64url()
    }

    /// Returns the public key as a JSON string (for DID Documents).
    #[wasm_bindgen]
    pub fn public_key_json(&self) -> Result<String, JsValue> {
        self.inner.public_key().to_json().map_err(to_js_error)
    }

    /// Sign a message, returning the signature bytes (3309 bytes).
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }

    /// Sign a message and return the signature as a JSON string.
    #[wasm_bindgen]
    pub fn sign_json(&self, message: &[u8]) -> Result<String, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        sig.to_json().map_err(to_js_error)
    }

    /// Sign a message with a domain-separation context string (FIPS 204 §5.2).
    /// `ctx` must be at most 255 bytes, or this rejects with `ContextTooLong`. An
    /// empty `ctx` is byte-identical to [`Self::sign`].
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }

    /// Sign a pre-computed digest using the `HashML-DSA` construction (FIPS 204 §5.4).
    /// `hash` is a [`pqc_sig::prehash::PreHash::name`] string (e.g. `"SHA-512"`).
    /// Rejects with `PreHashTooWeak`/`InvalidDigestLength` as appropriate.
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an ML-DSA-65 signature.
///
/// Returns `true` if valid, `false` if invalid.
#[wasm_bindgen]
pub fn ml_dsa_65_verify(
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa65, signature_bytes.to_vec());
    MlDsa65Keypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an ML-DSA-65 signature made with [`WasmMlDsa65Keypair::sign_ctx`].
#[wasm_bindgen]
pub fn ml_dsa_65_verify_ctx(
    public_key_bytes: &[u8],
    ctx: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa65, signature_bytes.to_vec());
    MlDsa65Keypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an ML-DSA-65 signature made with [`WasmMlDsa65Keypair::sign_prehash`].
#[wasm_bindgen]
pub fn ml_dsa_65_verify_prehash(
    public_key_bytes: &[u8],
    ctx: &[u8],
    hash: &str,
    digest: &[u8],
    signature_bytes: &[u8],
) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa65, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa65, signature_bytes.to_vec());
    MlDsa65Keypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── ML-DSA-87 ─────────────────────────────────────────────────────────────────

/// ML-DSA-87 keypair for WASM environments (Security Level 5).
#[wasm_bindgen]
pub struct WasmMlDsa87Keypair {
    inner: MlDsa87Keypair,
}

#[wasm_bindgen]
impl WasmMlDsa87Keypair {
    /// Generate a new ML-DSA-87 keypair using the browser's Web Crypto entropy source.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmMlDsa87Keypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = MlDsa87Keypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }

    /// Returns the public key as raw bytes (2592 bytes).
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.inner.public_key().bytes
    }

    /// Returns the public key as a base64url string.
    #[wasm_bindgen]
    pub fn public_key_base64url(&self) -> String {
        self.inner.public_key().to_base64url()
    }

    /// Sign a message, returning the signature bytes (4627 bytes).
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }

    /// Sign a message with a domain-separation context string (FIPS 204 §5.2).
    /// `ctx` must be at most 255 bytes, or this rejects with `ContextTooLong`. An
    /// empty `ctx` is byte-identical to [`Self::sign`].
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }

    /// Sign a pre-computed digest using the `HashML-DSA` construction (FIPS 204 §5.4).
    /// `hash` is a [`pqc_sig::prehash::PreHash::name`] string (e.g. `"SHA-512"`).
    /// Rejects with `PreHashTooWeak`/`InvalidDigestLength` as appropriate.
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an ML-DSA-87 signature.
///
/// Returns `true` if valid, `false` if invalid.
#[wasm_bindgen]
pub fn ml_dsa_87_verify(
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa87, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa87, signature_bytes.to_vec());
    MlDsa87Keypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an ML-DSA-87 signature made with [`WasmMlDsa87Keypair::sign_ctx`].
#[wasm_bindgen]
pub fn ml_dsa_87_verify_ctx(
    public_key_bytes: &[u8],
    ctx: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa87, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa87, signature_bytes.to_vec());
    MlDsa87Keypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an ML-DSA-87 signature made with [`WasmMlDsa87Keypair::sign_prehash`].
#[wasm_bindgen]
pub fn ml_dsa_87_verify_prehash(
    public_key_bytes: &[u8],
    ctx: &[u8],
    hash: &str,
    digest: &[u8],
    signature_bytes: &[u8],
) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::MlDsa87, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::MlDsa87, signature_bytes.to_vec());
    MlDsa87Keypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHA2-128s ─────────────────────────────────────────────────────────

/// SLH-DSA-SHA2-128s keypair for WASM environments (Security Level 1, small signatures).
///
/// Note: SLH-DSA signatures are large (7856 bytes for this parameter set).
#[wasm_bindgen]
pub struct WasmSlhDsaSha2_128sKeypair {
    inner: SlhDsaSha2_128sKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaSha2_128sKeypair {
    /// Generate a new SLH-DSA-SHA2-128s keypair.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaSha2_128sKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaSha2_128sKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }

    /// Returns the public key as raw bytes (32 bytes).
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.inner.public_key().bytes
    }

    /// Sign a message, returning the signature bytes (7856 bytes).
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }

    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }

    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHA2-128s signature.
#[wasm_bindgen]
pub fn slh_dsa_sha2_128s_verify(
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_128s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_128s, signature_bytes.to_vec());
    SlhDsaSha2_128sKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHA2-128s signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_128s_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_128s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_128s, signature_bytes.to_vec());
    SlhDsaSha2_128sKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHA2-128s signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_128s_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_128s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_128s, signature_bytes.to_vec());
    SlhDsaSha2_128sKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHA2-128f ─────────────────────────────────────────────────────────

/// SLH-DSA-SHA2-128f keypair for WASM environments (Security Level 1, fast signing).
#[wasm_bindgen]
pub struct WasmSlhDsaSha2_128fKeypair {
    inner: SlhDsaSha2_128fKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaSha2_128fKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaSha2_128fKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaSha2_128fKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHA2-128f signature.
#[wasm_bindgen]
pub fn slh_dsa_sha2_128f_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_128f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_128f, signature_bytes.to_vec());
    SlhDsaSha2_128fKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHA2-128f signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_128f_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_128f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_128f, signature_bytes.to_vec());
    SlhDsaSha2_128fKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHA2-128f signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_128f_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_128f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_128f, signature_bytes.to_vec());
    SlhDsaSha2_128fKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHAKE-128s ────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-128s keypair for WASM environments (Security Level 1, small signatures).
#[wasm_bindgen]
pub struct WasmSlhDsaShake128sKeypair {
    inner: SlhDsaShake128sKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaShake128sKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaShake128sKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaShake128sKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHAKE-128s signature.
#[wasm_bindgen]
pub fn slh_dsa_shake_128s_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake128s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake128s, signature_bytes.to_vec());
    SlhDsaShake128sKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHAKE-128s signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_shake_128s_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake128s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake128s, signature_bytes.to_vec());
    SlhDsaShake128sKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHAKE-128s signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_shake_128s_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake128s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake128s, signature_bytes.to_vec());
    SlhDsaShake128sKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHAKE-128f ────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-128f keypair for WASM environments (Security Level 1, fast signing).
#[wasm_bindgen]
pub struct WasmSlhDsaShake128fKeypair {
    inner: SlhDsaShake128fKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaShake128fKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaShake128fKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaShake128fKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHAKE-128f signature.
#[wasm_bindgen]
pub fn slh_dsa_shake_128f_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake128f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake128f, signature_bytes.to_vec());
    SlhDsaShake128fKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHAKE-128f signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_shake_128f_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake128f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake128f, signature_bytes.to_vec());
    SlhDsaShake128fKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHAKE-128f signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_shake_128f_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake128f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake128f, signature_bytes.to_vec());
    SlhDsaShake128fKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHA2-192s ─────────────────────────────────────────────────────────

/// SLH-DSA-SHA2-192s keypair for WASM environments (Security Level 3, small signatures).
#[wasm_bindgen]
pub struct WasmSlhDsaSha2_192sKeypair {
    inner: SlhDsaSha2_192sKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaSha2_192sKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaSha2_192sKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaSha2_192sKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHA2-192s signature.
#[wasm_bindgen]
pub fn slh_dsa_sha2_192s_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_192s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_192s, signature_bytes.to_vec());
    SlhDsaSha2_192sKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHA2-192s signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_192s_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_192s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_192s, signature_bytes.to_vec());
    SlhDsaSha2_192sKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHA2-192s signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_192s_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_192s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_192s, signature_bytes.to_vec());
    SlhDsaSha2_192sKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHA2-192f ─────────────────────────────────────────────────────────

/// SLH-DSA-SHA2-192f keypair for WASM environments (Security Level 3, fast signing).
#[wasm_bindgen]
pub struct WasmSlhDsaSha2_192fKeypair {
    inner: SlhDsaSha2_192fKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaSha2_192fKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaSha2_192fKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaSha2_192fKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHA2-192f signature.
#[wasm_bindgen]
pub fn slh_dsa_sha2_192f_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_192f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_192f, signature_bytes.to_vec());
    SlhDsaSha2_192fKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHA2-192f signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_192f_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_192f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_192f, signature_bytes.to_vec());
    SlhDsaSha2_192fKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHA2-192f signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_192f_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_192f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_192f, signature_bytes.to_vec());
    SlhDsaSha2_192fKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHA2-256s ─────────────────────────────────────────────────────────

/// SLH-DSA-SHA2-256s keypair for WASM environments (Security Level 5, small signatures).
#[wasm_bindgen]
pub struct WasmSlhDsaSha2_256sKeypair {
    inner: SlhDsaSha2_256sKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaSha2_256sKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaSha2_256sKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaSha2_256sKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHA2-256s signature.
#[wasm_bindgen]
pub fn slh_dsa_sha2_256s_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_256s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_256s, signature_bytes.to_vec());
    SlhDsaSha2_256sKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHA2-256s signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_256s_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_256s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_256s, signature_bytes.to_vec());
    SlhDsaSha2_256sKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHA2-256s signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_256s_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_256s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_256s, signature_bytes.to_vec());
    SlhDsaSha2_256sKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHA2-256f ─────────────────────────────────────────────────────────

/// SLH-DSA-SHA2-256f keypair for WASM environments (Security Level 5, fast signing).
#[wasm_bindgen]
pub struct WasmSlhDsaSha2_256fKeypair {
    inner: SlhDsaSha2_256fKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaSha2_256fKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaSha2_256fKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaSha2_256fKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHA2-256f signature.
#[wasm_bindgen]
pub fn slh_dsa_sha2_256f_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_256f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_256f, signature_bytes.to_vec());
    SlhDsaSha2_256fKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHA2-256f signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_256f_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_256f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_256f, signature_bytes.to_vec());
    SlhDsaSha2_256fKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHA2-256f signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_sha2_256f_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaSha2_256f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaSha2_256f, signature_bytes.to_vec());
    SlhDsaSha2_256fKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHAKE-192s ────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-192s keypair for WASM environments (Security Level 3, small signatures).
#[wasm_bindgen]
pub struct WasmSlhDsaShake192sKeypair {
    inner: SlhDsaShake192sKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaShake192sKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaShake192sKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaShake192sKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHAKE-192s signature.
#[wasm_bindgen]
pub fn slh_dsa_shake_192s_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake192s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake192s, signature_bytes.to_vec());
    SlhDsaShake192sKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHAKE-192s signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_shake_192s_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake192s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake192s, signature_bytes.to_vec());
    SlhDsaShake192sKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHAKE-192s signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_shake_192s_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake192s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake192s, signature_bytes.to_vec());
    SlhDsaShake192sKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHAKE-192f ────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-192f keypair for WASM environments (Security Level 3, fast signing).
#[wasm_bindgen]
pub struct WasmSlhDsaShake192fKeypair {
    inner: SlhDsaShake192fKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaShake192fKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaShake192fKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaShake192fKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHAKE-192f signature.
#[wasm_bindgen]
pub fn slh_dsa_shake_192f_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake192f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake192f, signature_bytes.to_vec());
    SlhDsaShake192fKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHAKE-192f signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_shake_192f_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake192f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake192f, signature_bytes.to_vec());
    SlhDsaShake192fKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHAKE-192f signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_shake_192f_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake192f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake192f, signature_bytes.to_vec());
    SlhDsaShake192fKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHAKE-256s ────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-256s keypair for WASM environments (Security Level 5, small signatures).
#[wasm_bindgen]
pub struct WasmSlhDsaShake256sKeypair {
    inner: SlhDsaShake256sKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaShake256sKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaShake256sKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaShake256sKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHAKE-256s signature.
#[wasm_bindgen]
pub fn slh_dsa_shake_256s_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake256s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake256s, signature_bytes.to_vec());
    SlhDsaShake256sKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHAKE-256s signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_shake_256s_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake256s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake256s, signature_bytes.to_vec());
    SlhDsaShake256sKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHAKE-256s signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_shake_256s_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake256s, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake256s, signature_bytes.to_vec());
    SlhDsaShake256sKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── SLH-DSA-SHAKE-256f ────────────────────────────────────────────────────────

/// SLH-DSA-SHAKE-256f keypair for WASM environments (Security Level 5, fast signing).
#[wasm_bindgen]
pub struct WasmSlhDsaShake256fKeypair {
    inner: SlhDsaShake256fKeypair,
}

#[wasm_bindgen]
impl WasmSlhDsaShake256fKeypair {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<WasmSlhDsaShake256fKeypair, JsValue> {
        let mut rng = wasm_rng();
        let inner = SlhDsaShake256fKeypair::generate(&mut rng).map_err(to_js_error)?;
        Ok(Self { inner })
    }
    #[wasm_bindgen]
    pub fn public_key_bytes(&self) -> Vec<u8> { self.inner.public_key().bytes }
    #[wasm_bindgen]
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign(&mut rng, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a message with a domain-separation context string (FIPS 205 §10.2).
    #[wasm_bindgen]
    pub fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let sig = self.inner.sign_ctx(&mut rng, ctx, message).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
    /// Sign a pre-computed digest using the `HashSLH-DSA` construction (FIPS 205 §10.2.2).
    #[wasm_bindgen]
    pub fn sign_prehash(&self, ctx: &[u8], hash: &str, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
        let mut rng = wasm_rng();
        let hash = parse_prehash(hash)?;
        let sig = self.inner.sign_prehash(&mut rng, ctx, hash, digest).map_err(to_js_error)?;
        Ok(sig.bytes)
    }
}

/// Verify an SLH-DSA-SHAKE-256f signature.
#[wasm_bindgen]
pub fn slh_dsa_shake_256f_verify(public_key_bytes: &[u8], message: &[u8], signature_bytes: &[u8]) -> bool {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake256f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake256f, signature_bytes.to_vec());
    SlhDsaShake256fKeypair::verify(&pk, message, &sig).is_ok()
}

/// Verify an SLH-DSA-SHAKE-256f signature made with `sign_ctx`.
#[wasm_bindgen]
pub fn slh_dsa_shake_256f_verify_ctx(public_key_bytes: &[u8], ctx: &[u8], message: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake256f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake256f, signature_bytes.to_vec());
    SlhDsaShake256fKeypair::verify_ctx(&pk, ctx, message, &sig).map_err(to_js_error)
}

/// Verify an SLH-DSA-SHAKE-256f signature made with `sign_prehash`.
#[wasm_bindgen]
pub fn slh_dsa_shake_256f_verify_prehash(public_key_bytes: &[u8], ctx: &[u8], hash: &str, digest: &[u8], signature_bytes: &[u8]) -> Result<(), JsValue> {
    let hash = parse_prehash(hash)?;
    let pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake256f, public_key_bytes.to_vec());
    let sig = Signature::new(SigAlgorithm::SlhDsaShake256f, signature_bytes.to_vec());
    SlhDsaShake256fKeypair::verify_prehash(&pk, ctx, hash, digest, &sig).map_err(to_js_error)
}

// ── Utility Functions ─────────────────────────────────────────────────────────

/// Returns the crate version string.
#[wasm_bindgen]
pub fn pqc_sig_version() -> String {
    pqc_sig::VERSION.into()
}

/// Returns the primary algorithm identifier string.
#[wasm_bindgen]
pub fn primary_algorithm() -> String {
    pqc_sig::PRIMARY_ALGORITHM.into()
}

/// Returns the expected public key size in bytes for the given algorithm name.
///
/// Returns 0 for unknown algorithm names.
#[wasm_bindgen]
pub fn public_key_size_for_algorithm(algorithm: &str) -> u32 {
    match algorithm {
        "ML-DSA-44"          => 1312,
        "ML-DSA-65"          => 1952,
        "ML-DSA-87"          => 2592,
        "SLH-DSA-SHA2-128s"  => 32,
        "SLH-DSA-SHA2-128f"  => 32,
        "SLH-DSA-SHA2-192s"  => 48,
        "SLH-DSA-SHA2-192f"  => 48,
        "SLH-DSA-SHA2-256s"  => 64,
        "SLH-DSA-SHA2-256f"  => 64,
        "SLH-DSA-SHAKE-128s" => 32,
        "SLH-DSA-SHAKE-128f" => 32,
        "SLH-DSA-SHAKE-192s" => 48,
        "SLH-DSA-SHAKE-192f" => 48,
        "SLH-DSA-SHAKE-256s" => 64,
        "SLH-DSA-SHAKE-256f" => 64,
        _ => 0,
    }
}

/// Returns the maximum signature size in bytes for the given algorithm name.
///
/// Returns 0 for unknown algorithm names.
#[wasm_bindgen]
pub fn signature_size_for_algorithm(algorithm: &str) -> u32 {
    match algorithm {
        "ML-DSA-44"          => 2420,
        "ML-DSA-65"          => 3309,
        "ML-DSA-87"          => 4627,
        "SLH-DSA-SHA2-128s"  => 7856,
        "SLH-DSA-SHA2-128f"  => 17088,
        "SLH-DSA-SHA2-192s"  => 16224,
        "SLH-DSA-SHA2-192f"  => 35664,
        "SLH-DSA-SHA2-256s"  => 29792,
        "SLH-DSA-SHA2-256f"  => 49856,
        "SLH-DSA-SHAKE-128s" => 7856,
        "SLH-DSA-SHAKE-128f" => 17088,
        "SLH-DSA-SHAKE-192s" => 16224,
        "SLH-DSA-SHAKE-192f" => 35664,
        "SLH-DSA-SHAKE-256s" => 29792,
        "SLH-DSA-SHAKE-256f" => 49856,
        _ => 0,
    }
}
