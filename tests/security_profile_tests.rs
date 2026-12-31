use pqc_sig::{
    MlDsa44Keypair, MlDsa65Keypair, MlDsa87Keypair, SecurityProfile, SigAlgorithm, SigError,
    verify_ctx_with_profile, verify_with_profile,
};
use rand::rngs::OsRng;

#[test]
fn cnsa_2_0_strict_accepts_mldsa87_and_blocks_downgrade_fail_closed() {
    let kp87 = MlDsa87Keypair::generate(&mut OsRng).unwrap();
    let kp65 = MlDsa65Keypair::generate(&mut OsRng).unwrap();
    let kp44 = MlDsa44Keypair::generate(&mut OsRng).unwrap();

    let pk87 = kp87.public_key();
    let pk65 = kp65.public_key();
    let pk44 = kp44.public_key();

    assert!(SigAlgorithm::MlDsa87.is_cnsa_2_0_strict());
    assert!(!SigAlgorithm::MlDsa65.is_cnsa_2_0_strict());
    assert!(!SigAlgorithm::MlDsa44.is_cnsa_2_0_strict());
    assert_eq!(SigAlgorithm::MlDsa87.nist_security_level(), 5);
    assert_eq!(SigAlgorithm::MlDsa65.nist_security_level(), 3);
    assert_eq!(SigAlgorithm::MlDsa44.nist_security_level(), 2);

    let ctx = b"0x307/cnsa-2.0-strict-test/v1";
    let msg = b"high-assurance post-quantum payload";

    let sig87 = kp87.sign_ctx_deterministic(ctx, msg).unwrap();
    let sig65 = kp65.sign_ctx_deterministic(ctx, msg).unwrap();
    let sig44 = kp44.sign_ctx_deterministic(ctx, msg).unwrap();

    // ML-DSA-87 succeeds under both Cnsa20Strict and StandardPqc
    verify_ctx_with_profile(SecurityProfile::Cnsa20Strict, &pk87, ctx, msg, &sig87).unwrap();
    verify_ctx_with_profile(SecurityProfile::StandardPqc, &pk87, ctx, msg, &sig87).unwrap();

    // Plain (empty ctx) verification works cleanly
    let plain_sig87 = kp87.sign_deterministic(msg).unwrap();
    verify_with_profile(SecurityProfile::Cnsa20Strict, &pk87, msg, &plain_sig87).unwrap();

    // Downgrade to ML-DSA-65 or ML-DSA-44 MUST fail closed under Cnsa20Strict
    assert_eq!(
        verify_ctx_with_profile(SecurityProfile::Cnsa20Strict, &pk65, ctx, msg, &sig65),
        Err(SigError::ProfileViolation {
            profile: "cnsa-2.0-strict",
            algorithm: "ML-DSA-65",
        })
    );
    assert_eq!(
        verify_ctx_with_profile(SecurityProfile::Cnsa20Strict, &pk44, ctx, msg, &sig44),
        Err(SigError::ProfileViolation {
            profile: "cnsa-2.0-strict",
            algorithm: "ML-DSA-44",
        })
    );

    // StandardPqc allows ML-DSA-65 but blocks Level-2 ML-DSA-44
    verify_ctx_with_profile(SecurityProfile::StandardPqc, &pk65, ctx, msg, &sig65).unwrap();
    assert_eq!(
        verify_ctx_with_profile(SecurityProfile::StandardPqc, &pk44, ctx, msg, &sig44),
        Err(SigError::ProfileViolation {
            profile: "standard-pqc",
            algorithm: "ML-DSA-44",
        })
    );

    // Key/signature algorithm mismatch fails closed
    assert!(matches!(
        verify_ctx_with_profile(SecurityProfile::Cnsa20Strict, &pk87, ctx, msg, &sig65),
        Err(SigError::InvalidSignature(_))
    ));

    // Wrong domain context or tampered payload fails closed
    assert_eq!(
        verify_ctx_with_profile(SecurityProfile::Cnsa20Strict, &pk87, b"wrong-ctx", msg, &sig87),
        Err(SigError::VerificationFailed)
    );
    assert_eq!(
        verify_ctx_with_profile(SecurityProfile::Cnsa20Strict, &pk87, ctx, b"tampered", &sig87),
        Err(SigError::VerificationFailed)
    );
}
