#![cfg(all(feature = "ml-dsa", feature = "slh-dsa"))]

use pqc_sig::{DualPolicy, DualSigner, SignerRole, SigningContext};
use rand::rngs::OsRng;

#[test]
fn dual_signer_export_restore_and_audit_roles() {
    let signer = DualSigner::generate_ml_dsa_65_shake_192f(
        &mut OsRng,
        "audit-lattice-domain",
        "audit-hash-domain",
    )
    .expect("generate dual signer");
    let secrets = signer.export_secrets();
    assert!(format!("{secrets:?}").contains("REDACTED"));

    // Serialize + deserialize roundtrip
    let json = serde_json::to_string(&secrets).expect("serialize secrets");
    let decoded = serde_json::from_str(&json).expect("deserialize secrets");
    let restored = DualSigner::from_secrets(&decoded).expect("restore dual signer");
    assert_eq!(restored.public_key(), signer.public_key());

    // First-class serializable AuditLogger & ComplianceEscrow roles
    let role_val = serde_json::to_value(SignerRole::AuditLogger).unwrap();
    let role_rt: SignerRole = serde_json::from_value(role_val).unwrap();
    assert_eq!(role_rt, SignerRole::AuditLogger);
    assert_eq!(SignerRole::AuditLogger.as_str(), "audit-logger");
    assert_eq!(SignerRole::ComplianceEscrow.as_str(), "compliance-escrow");

    let ctx = SigningContext::new(
        "audit-app",
        1,
        "aethel",
        SignerRole::AuditLogger,
        "sealed-audit-v1",
    );
    let sig = restored
        .sign_for_role(&mut OsRng, &ctx, b"canonical-audit-transcript")
        .expect("sign");
    signer
        .public_key()
        .verify_for_role(
            DualPolicy::PureShakeLevel3,
            &ctx,
            b"canonical-audit-transcript",
            &sig,
        )
        .expect("verify with original pubkey");
}
