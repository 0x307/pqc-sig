//! Role-specific domain-bound signing contexts (V3 mandatory domain separation).
//!
//! Binds every signature to an injective, length-prefixed FIPS 204/205/206 context
//! tuple `(protocol, version, network, role, object_type)` so signatures produced for
//! one role, protocol revision, network, or object type can never verify under another.

extern crate alloc;
use alloc::{format, vec::Vec};

use serde::{Deserialize, Deserializer, Serialize};

use crate::ctx::MAX_CONTEXT_LEN;
use crate::error::{SigError, SigResult};
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
use crate::types::{SigAlgorithm, SigPublicKey, Signature};

/// Canonical prefix tag for `SigningContext::to_fips_context` (`12` bytes).
pub const ROLE_CONTEXT_WIRE_PREFIX: &[u8; 12] = b"0x307-ctx-v1";

/// Security-critical signing role bound into a [`SigningContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum SignerRole {
    /// Governance root / credential & trust-anchor issuer.
    GovernanceIssuer,
    /// Live credential or validator revocation authority.
    RevocationAuthority,
    /// Reproducible binary / WASM release attester.
    ReleaseAttester,
    /// Per-validator Sentinel admission proof signer.
    ValidatorAdmission,
    /// Validator consensus / gossip message signer.
    ValidatorConsensus,
    /// Long-lived Sentinel identity signer.
    SentinelIdentity,
    /// Ephemeral Sentinel `VFS3` handshake offer signer.
    SentinelOffer,
    /// Append-only Key Transparency log tree-head authority.
    KeyLogAuthority,
    /// Independent Key Transparency checkpoint witness.
    KeyLogWitness,
    /// Committee post-compromise recovery (`CommitteeKemUpdate`) signer.
    CommitteeUpdater,
    /// Delegated agent authority / step-up signer.
    AgentDelegator,
    /// Immutable compliance & regulatory audit log signer.
    AuditLogger,
    /// Independent legal/financial compliance escrow authority.
    ComplianceEscrow,
    /// Application-defined custom role label (must be non-empty ASCII).
    #[serde(skip)]
    Custom(&'static str),
}

impl SignerRole {
    /// Canonical non-empty wire string for this role.
    pub const fn as_str(&self) -> &'static str {
        match self {
            SignerRole::GovernanceIssuer => "governance-issuer",
            SignerRole::RevocationAuthority => "revocation-authority",
            SignerRole::ReleaseAttester => "release-attester",
            SignerRole::ValidatorAdmission => "validator-admission",
            SignerRole::ValidatorConsensus => "validator-consensus",
            SignerRole::SentinelIdentity => "sentinel-identity",
            SignerRole::SentinelOffer => "sentinel-offer",
            SignerRole::KeyLogAuthority => "key-log-authority",
            SignerRole::KeyLogWitness => "key-log-witness",
            SignerRole::CommitteeUpdater => "committee-updater",
            SignerRole::AgentDelegator => "agent-delegator",
            SignerRole::AuditLogger => "audit-logger",
            SignerRole::ComplianceEscrow => "compliance-escrow",
            SignerRole::Custom(label) => label,
        }
    }
}

impl<'de> Deserialize<'de> for SignerRole {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = alloc::string::String::deserialize(deserializer)?;
        match s.as_str() {
            "GovernanceIssuer" | "governance-issuer" => Ok(SignerRole::GovernanceIssuer),
            "RevocationAuthority" | "revocation-authority" => Ok(SignerRole::RevocationAuthority),
            "ReleaseAttester" | "release-attester" => Ok(SignerRole::ReleaseAttester),
            "ValidatorAdmission" | "validator-admission" => Ok(SignerRole::ValidatorAdmission),
            "ValidatorConsensus" | "validator-consensus" => Ok(SignerRole::ValidatorConsensus),
            "SentinelIdentity" | "sentinel-identity" => Ok(SignerRole::SentinelIdentity),
            "SentinelOffer" | "sentinel-offer" => Ok(SignerRole::SentinelOffer),
            "KeyLogAuthority" | "key-log-authority" => Ok(SignerRole::KeyLogAuthority),
            "KeyLogWitness" | "key-log-witness" => Ok(SignerRole::KeyLogWitness),
            "CommitteeUpdater" | "committee-updater" => Ok(SignerRole::CommitteeUpdater),
            "AgentDelegator" | "agent-delegator" => Ok(SignerRole::AgentDelegator),
            "AuditLogger" | "audit-logger" => Ok(SignerRole::AuditLogger),
            "ComplianceEscrow" | "compliance-escrow" => Ok(SignerRole::ComplianceEscrow),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &[
                    "GovernanceIssuer",
                    "RevocationAuthority",
                    "ReleaseAttester",
                    "ValidatorAdmission",
                    "ValidatorConsensus",
                    "SentinelIdentity",
                    "SentinelOffer",
                    "KeyLogAuthority",
                    "KeyLogWitness",
                    "CommitteeUpdater",
                    "AgentDelegator",
                    "AuditLogger",
                    "ComplianceEscrow",
                ],
            )),
        }
    }
}

/// Mandatory domain-separation context binding `(protocol, version, network, role, object_type)`.
///
/// Every field is validated to be non-empty printable ASCII (`0x21..=0x7E`, no NUL or
/// whitespace/control ambiguity), `version` must be `>= 1`, and the resulting injective
/// length-prefixed FIPS 204/205 context byte string is capped at [`MAX_CONTEXT_LEN`] (`255` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SigningContext<'a> {
    /// Protocol identifier (e.g. `"aethel"`, `"erand-nats"`, `"witan"`, `"pqc-certs"`).
    pub protocol: &'a str,
    /// Protocol major/wire version (`>= 1`, e.g. `3`).
    pub version: u16,
    /// Network / deployment identifier (e.g. `"mainnet"`, `"testnet"`, `"devnet"`).
    pub network: &'a str,
    /// Role of the key producing the signature.
    pub role: SignerRole,
    /// Specific signed object type (e.g. `"sentinel-offer-vfs3"`, `"sth-checkpoint-v1"`).
    pub object_type: &'a str,
}

fn validate_label(field_name: &str, value: &str) -> SigResult<()> {
    if value.is_empty() {
        return Err(SigError::InvalidSigningContext(format!(
            "mandatory field '{field_name}' must not be empty"
        )));
    }
    if value.len() > 127 {
        return Err(SigError::InvalidSigningContext(format!(
            "field '{field_name}' exceeds 127 bytes ({})",
            value.len()
        )));
    }
    for &b in value.as_bytes() {
        if !(0x21..=0x7E).contains(&b) {
            return Err(SigError::InvalidSigningContext(format!(
                "field '{field_name}' contains non-printable or whitespace byte 0x{b:02x}"
            )));
        }
    }
    Ok(())
}

impl<'a> SigningContext<'a> {
    /// Construct a new role-bound signing context.
    pub const fn new(
        protocol: &'a str,
        version: u16,
        network: &'a str,
        role: SignerRole,
        object_type: &'a str,
    ) -> Self {
        Self {
            protocol,
            version,
            network,
            role,
            object_type,
        }
    }

    /// Validate all fields and encode the injective length-prefixed FIPS 204/205 `ctx` bytes:
    ///
    /// `b"0x307-ctx-v1" || be16(version) || u8(len(protocol)) || protocol || u8(len(network)) || network || u8(len(role)) || role || u8(len(object_type)) || object_type`
    pub fn to_fips_context(&self) -> SigResult<Vec<u8>> {
        if self.version == 0 {
            return Err(SigError::InvalidSigningContext(
                "protocol version must be >= 1".into(),
            ));
        }
        let role_str = self.role.as_str();
        validate_label("protocol", self.protocol)?;
        validate_label("network", self.network)?;
        validate_label("role", role_str)?;
        validate_label("object_type", self.object_type)?;

        let total_len = ROLE_CONTEXT_WIRE_PREFIX.len()
            + 2
            + 1
            + self.protocol.len()
            + 1
            + self.network.len()
            + 1
            + role_str.len()
            + 1
            + self.object_type.len();

        if total_len > MAX_CONTEXT_LEN {
            return Err(SigError::ContextTooLong { len: total_len });
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(ROLE_CONTEXT_WIRE_PREFIX);
        out.extend_from_slice(&self.version.to_be_bytes());
        for part in [self.protocol, self.network, role_str, self.object_type] {
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
        debug_assert_eq!(out.len(), total_len);
        Ok(out)
    }
}

/// Dispatch FIPS context-bound verification across any enabled [`SigAlgorithm`].
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
pub fn verify_any_ctx(
    public_key: &SigPublicKey,
    ctx: &[u8],
    message: &[u8],
    signature: &Signature,
) -> SigResult<()> {
    if public_key.algorithm != signature.algorithm {
        return Err(SigError::InvalidSignature(format!(
            "algorithm mismatch between public key ({:?}) and signature ({:?})",
            public_key.algorithm, signature.algorithm
        )));
    }
    match public_key.algorithm {
        #[cfg(feature = "ml-dsa")]
        SigAlgorithm::MlDsa44 => {
            crate::fips204::MlDsa44Keypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "ml-dsa")]
        SigAlgorithm::MlDsa65 => {
            crate::fips204::MlDsa65Keypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "ml-dsa")]
        SigAlgorithm::MlDsa87 => {
            crate::fips204::MlDsa87Keypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(not(feature = "ml-dsa"))]
        SigAlgorithm::MlDsa44 | SigAlgorithm::MlDsa65 | SigAlgorithm::MlDsa87 => {
            Err(SigError::AlgorithmNotAvailable {
                name: public_key.algorithm.as_str().into(),
                feature: "ml-dsa".into(),
            })
        }

        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_128s => {
            crate::fips205::SlhDsaSha2_128sKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_128f => {
            crate::fips205::SlhDsaSha2_128fKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_192s => {
            crate::fips205::SlhDsaSha2_192sKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_192f => {
            crate::fips205::SlhDsaSha2_192fKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_256s => {
            crate::fips205::SlhDsaSha2_256sKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaSha2_256f => {
            crate::fips205::SlhDsaSha2_256fKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake128s => {
            crate::fips205::SlhDsaShake128sKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake128f => {
            crate::fips205::SlhDsaShake128fKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake192s => {
            crate::fips205::SlhDsaShake192sKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake192f => {
            crate::fips205::SlhDsaShake192fKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake256s => {
            crate::fips205::SlhDsaShake256sKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "slh-dsa")]
        SigAlgorithm::SlhDsaShake256f => {
            crate::fips205::SlhDsaShake256fKeypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(not(feature = "slh-dsa"))]
        SigAlgorithm::SlhDsaSha2_128s
        | SigAlgorithm::SlhDsaSha2_128f
        | SigAlgorithm::SlhDsaSha2_192s
        | SigAlgorithm::SlhDsaSha2_192f
        | SigAlgorithm::SlhDsaSha2_256s
        | SigAlgorithm::SlhDsaSha2_256f
        | SigAlgorithm::SlhDsaShake128s
        | SigAlgorithm::SlhDsaShake128f
        | SigAlgorithm::SlhDsaShake192s
        | SigAlgorithm::SlhDsaShake192f
        | SigAlgorithm::SlhDsaShake256s
        | SigAlgorithm::SlhDsaShake256f => Err(SigError::AlgorithmNotAvailable {
            name: public_key.algorithm.as_str().into(),
            feature: "slh-dsa".into(),
        }),

        #[cfg(feature = "fndsa")]
        SigAlgorithm::FnDsa512 => {
            crate::fips206::FnDsa512Keypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(feature = "fndsa")]
        SigAlgorithm::FnDsa1024 => {
            crate::fips206::FnDsa1024Keypair::verify_ctx(public_key, ctx, message, signature)
        }
        #[cfg(not(feature = "fndsa"))]
        SigAlgorithm::FnDsa512 | SigAlgorithm::FnDsa1024 => Err(SigError::AlgorithmNotAvailable {
            name: public_key.algorithm.as_str().into(),
            feature: "fndsa".into(),
        }),
    }
}

/// Verify a signature bound to a mandatory [`SigningContext`].
#[cfg(any(feature = "ml-dsa", feature = "slh-dsa", feature = "fndsa"))]
pub fn verify_for_role(
    public_key: &SigPublicKey,
    context: &SigningContext<'_>,
    message: &[u8],
    signature: &Signature,
) -> SigResult<()> {
    let ctx_bytes = context.to_fips_context()?;
    verify_any_ctx(public_key, &ctx_bytes, message, signature)
}
