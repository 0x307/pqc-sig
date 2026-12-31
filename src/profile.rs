//! Cryptographic security profiles (`StandardPqc`, `Cnsa20Strict`) and downgrade-proof
//! signature verification entrypoints.
//!
//! Provides a single audited enforcement point for NIST Level 3+ Pure-PQ (`StandardPqc`)
//! and strict NSA CNSA 2.0 Level-5 (`Cnsa20Strict`: `ML-DSA-87` only, rejecting `ML-DSA-65`
//! and all weaker algorithms fail-closed).

extern crate alloc;
use alloc::format;

use serde::{Deserialize, Serialize};

use crate::error::{SigError, SigResult};
use crate::types::{SigAlgorithm, SigPublicKey, Signature};

/// Canonical Pure-PQ security profile governing permitted signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityProfile {
    /// Standard Pure-PQ floor: NIST security category >= 3 (`>= 192-bit` security strength,
    /// e.g. `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-*-192*`, `SLH-DSA-*-256*`, `FN-DSA-1024`).
    StandardPqc,
    /// Strict NSA CNSA 2.0 Level-5 profile: permits `ML-DSA-87` (FIPS 204) exclusively and
    /// rejects `ML-DSA-65`, `ML-DSA-44`, and all non-CNSA algorithms fail-closed.
    Cnsa20Strict,
}

impl SecurityProfile {
    /// Canonical kebab-case label for this security profile.
    pub const fn as_str(&self) -> &'static str {
        match self {
            SecurityProfile::StandardPqc => "standard-pqc",
            SecurityProfile::Cnsa20Strict => "cnsa-2.0-strict",
        }
    }

    /// Minimum NIST security category required by this profile (`3` or `5`).
    pub const fn min_nist_level(&self) -> u8 {
        match self {
            SecurityProfile::StandardPqc => 3,
            SecurityProfile::Cnsa20Strict => 5,
        }
    }

    /// Returns `true` if `alg` is permitted under this security profile.
    pub const fn allows(&self, alg: SigAlgorithm) -> bool {
        match self {
            SecurityProfile::StandardPqc => alg.nist_security_level() >= 3,
            SecurityProfile::Cnsa20Strict => alg.is_cnsa_2_0_strict(),
        }
    }

    /// Fail-closed check verifying that `alg` satisfies this security profile.
    pub fn require_algorithm(&self, alg: SigAlgorithm) -> SigResult<()> {
        if self.allows(alg) {
            Ok(())
        } else {
            Err(SigError::ProfileViolation {
                profile: self.as_str(),
                algorithm: alg.as_str(),
            })
        }
    }

    /// Fail-closed check verifying that `public_key` satisfies this security profile.
    pub fn require_public_key(&self, public_key: &SigPublicKey) -> SigResult<()> {
        self.require_algorithm(public_key.algorithm)
    }

    /// Fail-closed check verifying both that `public_key` and `signature` agree on algorithm
    /// and that the algorithm satisfies this security profile.
    pub fn require_key_and_signature(
        &self,
        public_key: &SigPublicKey,
        signature: &Signature,
    ) -> SigResult<()> {
        self.require_algorithm(public_key.algorithm)?;
        if signature.algorithm != public_key.algorithm {
            return Err(SigError::InvalidSignature(format!(
                "signature algorithm {} does not match public key algorithm {}",
                signature.algorithm.as_str(),
                public_key.algorithm.as_str()
            )));
        }
        Ok(())
    }
}

/// Verify a domain-separated Pure-PQ signature under `profile`, rejecting any algorithm
/// downgrade or key/signature algorithm mismatch fail-closed before invoking verification.
#[allow(unused_variables)]
pub fn verify_ctx_with_profile(
    profile: SecurityProfile,
    public_key: &SigPublicKey,
    ctx: &[u8],
    message: &[u8],
    signature: &Signature,
) -> SigResult<()> {
    profile.require_key_and_signature(public_key, signature)?;

    match public_key.algorithm {
        SigAlgorithm::MlDsa65 => {
            #[cfg(feature = "ml-dsa")]
            {
                crate::fips204::MlDsa65Keypair::verify_ctx(public_key, ctx, message, signature)
            }
            #[cfg(not(feature = "ml-dsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "ml-dsa".into(),
                })
            }
        }
        SigAlgorithm::MlDsa87 => {
            #[cfg(feature = "ml-dsa")]
            {
                crate::fips204::MlDsa87Keypair::verify_ctx(public_key, ctx, message, signature)
            }
            #[cfg(not(feature = "ml-dsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "ml-dsa".into(),
                })
            }
        }
        SigAlgorithm::SlhDsaSha2_192s => {
            #[cfg(feature = "slh-dsa")]
            {
                crate::fips205::SlhDsaSha2_192sKeypair::verify_ctx(
                    public_key, ctx, message, signature,
                )
            }
            #[cfg(not(feature = "slh-dsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "slh-dsa".into(),
                })
            }
        }
        SigAlgorithm::SlhDsaSha2_192f => {
            #[cfg(feature = "slh-dsa")]
            {
                crate::fips205::SlhDsaSha2_192fKeypair::verify_ctx(
                    public_key, ctx, message, signature,
                )
            }
            #[cfg(not(feature = "slh-dsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "slh-dsa".into(),
                })
            }
        }
        SigAlgorithm::SlhDsaSha2_256s => {
            #[cfg(feature = "slh-dsa")]
            {
                crate::fips205::SlhDsaSha2_256sKeypair::verify_ctx(
                    public_key, ctx, message, signature,
                )
            }
            #[cfg(not(feature = "slh-dsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "slh-dsa".into(),
                })
            }
        }
        SigAlgorithm::SlhDsaSha2_256f => {
            #[cfg(feature = "slh-dsa")]
            {
                crate::fips205::SlhDsaSha2_256fKeypair::verify_ctx(
                    public_key, ctx, message, signature,
                )
            }
            #[cfg(not(feature = "slh-dsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "slh-dsa".into(),
                })
            }
        }
        SigAlgorithm::SlhDsaShake192s => {
            #[cfg(feature = "slh-dsa")]
            {
                crate::fips205::SlhDsaShake192sKeypair::verify_ctx(
                    public_key, ctx, message, signature,
                )
            }
            #[cfg(not(feature = "slh-dsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "slh-dsa".into(),
                })
            }
        }
        SigAlgorithm::SlhDsaShake192f => {
            #[cfg(feature = "slh-dsa")]
            {
                crate::fips205::SlhDsaShake192fKeypair::verify_ctx(
                    public_key, ctx, message, signature,
                )
            }
            #[cfg(not(feature = "slh-dsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "slh-dsa".into(),
                })
            }
        }
        SigAlgorithm::SlhDsaShake256s => {
            #[cfg(feature = "slh-dsa")]
            {
                crate::fips205::SlhDsaShake256sKeypair::verify_ctx(
                    public_key, ctx, message, signature,
                )
            }
            #[cfg(not(feature = "slh-dsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "slh-dsa".into(),
                })
            }
        }
        SigAlgorithm::SlhDsaShake256f => {
            #[cfg(feature = "slh-dsa")]
            {
                crate::fips205::SlhDsaShake256fKeypair::verify_ctx(
                    public_key, ctx, message, signature,
                )
            }
            #[cfg(not(feature = "slh-dsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "slh-dsa".into(),
                })
            }
        }
        SigAlgorithm::FnDsa1024 => {
            #[cfg(feature = "fndsa")]
            {
                crate::fips206::FnDsa1024Keypair::verify_ctx(public_key, ctx, message, signature)
            }
            #[cfg(not(feature = "fndsa"))]
            {
                Err(SigError::AlgorithmNotAvailable {
                    name: public_key.algorithm.as_str().into(),
                    feature: "fndsa".into(),
                })
            }
        }
        other => Err(SigError::ProfileViolation {
            profile: profile.as_str(),
            algorithm: other.as_str(),
        }),
    }
}

/// Verify a Pure-PQ signature with empty context under `profile`, failing closed on downgrade.
pub fn verify_with_profile(
    profile: SecurityProfile,
    public_key: &SigPublicKey,
    message: &[u8],
    signature: &Signature,
) -> SigResult<()> {
    verify_ctx_with_profile(profile, public_key, &[], message, signature)
}
