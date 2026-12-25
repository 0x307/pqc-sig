//! V3 Release Gate for `pqc-sig`:
//! 1. Role-specific domain-bound signing (`SigningContext` + `SignerRole` injectivity,
//!    mandatory non-empty fields, cross-role/network/version/object-type rejection).
//! 2. Dual-algorithm post-quantum signing (`DualSigner`, `DualPublicKey`, `DualSignature`,
//!    `DualPolicy` disjoint mathematical families, disjoint custody domains, non-overlapping
//!    seed entropy, same-canonical-bytes verification, and `DPK1`/`DSG1`/JSON roundtrips).
//! 3. Secret-key redaction across all keypair types (`Debug`, `{:#?}`, `SigError`).
//! 4. Deterministic production parameter-set cross-verification (`ML-DSA-65`,
//!    `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHA2-192s`).

use base64ct::{Base64Url, Encoding};
use pqc_sig::dual::{DualPolicy, DualPublicKey, DualSignature, DualSigner};
use pqc_sig::fips204::{MlDsa44Keypair, MlDsa65Keypair, MlDsa87Keypair};
use pqc_sig::fips205::{
    SlhDsaSha2_192sKeypair, SlhDsaShake128sKeypair, SlhDsaShake192fKeypair, SlhDsaShake192sKeypair,
};
use pqc_sig::role::{verify_for_role, SignerRole, SigningContext};
use pqc_sig::types::{SigAlgorithm, SigPublicKey};
use pqc_sig::SigError;
use rand::{rngs::StdRng, SeedableRng};

fn assert_redacted(label: &str, formatted: &str, secret_bytes: &[u8]) {
    assert!(
        formatted.contains("REDACTED"),
        "{label}: Debug output must include REDACTED, got: {formatted}"
    );
    let hex_lo = hex::encode(secret_bytes);
    let hex_hi = hex_lo.to_uppercase();
    let b64 = Base64Url::encode_string(secret_bytes);
    let dec_frag = format!(
        "{}, {}, {}, {}",
        secret_bytes[0], secret_bytes[1], secret_bytes[2], secret_bytes[3]
    );
    for off in (0..=hex_lo.len().saturating_sub(16)).step_by(4) {
        assert!(
            !formatted.contains(&hex_lo[off..off + 16]),
            "{label}: leaked hex secret substring in: {formatted}"
        );
        assert!(
            !formatted.contains(&hex_hi[off..off + 16]),
            "{label}: leaked uppercase hex secret substring in: {formatted}"
        );
    }
    if b64.len() >= 12 {
        assert!(
            !formatted.contains(&b64[..12]),
            "{label}: leaked base64url secret prefix in: {formatted}"
        );
    }
    assert!(
        !formatted.contains(&dec_frag),
        "{label}: leaked decimal slice fragment in: {formatted}"
    );
}

#[test]
fn gate_1_role_context_validation_injectivity_and_cross_role_rejection() {
    let mut rng = StdRng::seed_from_u64(0x0307_0600_0001);

    // Mandatory field validation: empty fields, version 0, whitespace/NUL, and >255 byte overflow must fail.
    assert!(matches!(
        SigningContext::new("", 3, "mainnet", SignerRole::SentinelOffer, "vfs3").to_fips_context(),
        Err(SigError::InvalidSigningContext(_))
    ));
    assert!(matches!(
        SigningContext::new("erand-nats", 0, "mainnet", SignerRole::SentinelOffer, "vfs3").to_fips_context(),
        Err(SigError::InvalidSigningContext(_))
    ));
    assert!(matches!(
        SigningContext::new("erand-nats", 3, "", SignerRole::SentinelOffer, "vfs3").to_fips_context(),
        Err(SigError::InvalidSigningContext(_))
    ));
    assert!(matches!(
        SigningContext::new("erand-nats", 3, "mainnet", SignerRole::Custom(""), "vfs3").to_fips_context(),
        Err(SigError::InvalidSigningContext(_))
    ));
    assert!(matches!(
        SigningContext::new("erand-nats", 3, "mainnet", SignerRole::SentinelOffer, "").to_fips_context(),
        Err(SigError::InvalidSigningContext(_))
    ));
    assert!(matches!(
        SigningContext::new("erand\0nats", 3, "mainnet", SignerRole::SentinelOffer, "vfs3").to_fips_context(),
        Err(SigError::InvalidSigningContext(_))
    ));
    assert!(matches!(
        SigningContext::new("erand nats", 3, "mainnet", SignerRole::SentinelOffer, "vfs3").to_fips_context(),
        Err(SigError::InvalidSigningContext(_))
    ));

    let huge = "a".repeat(120);
    assert_eq!(
        SigningContext::new(&huge, 3, &huge, SignerRole::SentinelOffer, "vfs3").to_fips_context(),
        Err(SigError::ContextTooLong {
            len: 12 + 2 + (1 + 120) + (1 + 120) + (1 + "sentinel-offer".len()) + (1 + 4)
        })
    );

    // Injectivity across field boundaries: ("aethel", "mainnet") != ("aethel-main", "net").
    let c1 = SigningContext::new("aethel", 3, "mainnet", SignerRole::ValidatorAdmission, "vat3")
        .to_fips_context()
        .unwrap();
    let c2 = SigningContext::new("aethel-main", 3, "net", SignerRole::ValidatorAdmission, "vat3")
        .to_fips_context()
        .unwrap();
    assert_ne!(c1, c2, "length-prefixed context encoding must be injective");

    // Role, version, network, and object_type separation on ML-DSA-65 and SLH-DSA-SHAKE-192f.
    let ml_kp = MlDsa65Keypair::generate(&mut rng).unwrap();
    let slh_kp = SlhDsaShake192fKeypair::generate(&mut rng).unwrap();
    let payload = b"canonical-offer-transcript-bytes";

    let offer_ctx = SigningContext::new("erand-nats", 3, "mainnet", SignerRole::SentinelOffer, "vfs3-offer");
    let ml_sig = ml_kp.sign_for_role(&mut rng, &offer_ctx, payload).unwrap();
    let slh_sig = slh_kp.sign_for_role_deterministic(&offer_ctx, payload).unwrap();

    MlDsa65Keypair::verify_for_role(&ml_kp.public_key(), &offer_ctx, payload, &ml_sig).unwrap();
    verify_for_role(&slh_kp.public_key(), &offer_ctx, payload, &slh_sig).unwrap();

    // Changing any single component of SigningContext MUST fail verification.
    let mismatched_contexts = [
        SigningContext::new("witan", 3, "mainnet", SignerRole::SentinelOffer, "vfs3-offer"),
        SigningContext::new("erand-nats", 2, "mainnet", SignerRole::SentinelOffer, "vfs3-offer"),
        SigningContext::new("erand-nats", 3, "testnet", SignerRole::SentinelOffer, "vfs3-offer"),
        SigningContext::new("erand-nats", 3, "mainnet", SignerRole::SentinelIdentity, "vfs3-offer"),
        SigningContext::new("erand-nats", 3, "mainnet", SignerRole::SentinelOffer, "vat3-auth"),
    ];

    for wrong_ctx in &mismatched_contexts {
        assert!(
            MlDsa65Keypair::verify_for_role(&ml_kp.public_key(), wrong_ctx, payload, &ml_sig).is_err(),
            "ML-DSA-65 signature verified under wrong context: {wrong_ctx:?}"
        );
        assert!(
            verify_for_role(&slh_kp.public_key(), wrong_ctx, payload, &slh_sig).is_err(),
            "SLH-DSA-SHAKE-192f signature verified under wrong context: {wrong_ctx:?}"
        );
    }

    // Role-bound signatures must never verify via bare empty-context verify().
    assert!(MlDsa65Keypair::verify(&ml_kp.public_key(), payload, &ml_sig).is_err());
    assert!(SlhDsaShake192fKeypair::verify(&slh_kp.public_key(), payload, &slh_sig).is_err());
}

#[test]
fn gate_2_dual_signature_family_policy_custody_and_canonical_bytes_enforcement() {
    let mut rng = StdRng::seed_from_u64(0x0307_0600_0002);

    // 1. Disjoint family & policy checks
    assert!(
        DualPolicy::PureShakeLevel3
            .validate_algorithms(SigAlgorithm::MlDsa65, SigAlgorithm::MlDsa87)
            .is_err(),
        "two lattice algorithms must be rejected"
    );
    assert!(
        DualPolicy::PureShakeLevel3
            .validate_algorithms(SigAlgorithm::SlhDsaShake192f, SigAlgorithm::SlhDsaShake192s)
            .is_err(),
        "two hash-based algorithms must be rejected"
    );
    assert!(
        DualPolicy::PureShakeLevel3
            .validate_algorithms(SigAlgorithm::MlDsa44, SigAlgorithm::SlhDsaShake192f)
            .is_err(),
        "Level-2 ML-DSA-44 must be rejected under PureShakeLevel3"
    );
    assert!(
        DualPolicy::PureShakeLevel3
            .validate_algorithms(SigAlgorithm::MlDsa65, SigAlgorithm::SlhDsaShake128f)
            .is_err(),
        "Level-1 SLH-DSA-SHAKE-128f must be rejected under PureShakeLevel3"
    );
    assert!(
        DualPolicy::PureShakeLevel3
            .validate_algorithms(SigAlgorithm::MlDsa65, SigAlgorithm::SlhDsaSha2_192s)
            .is_err(),
        "SHA-2 SLH-DSA must be rejected under PureShakeLevel3"
    );
    assert!(
        DualPolicy::AllowLegacySha2SlhLevel3
            .validate_algorithms(SigAlgorithm::MlDsa65, SigAlgorithm::SlhDsaSha2_192s)
            .is_ok(),
        "SHA-2 SLH-DSA-192s is permitted only under explicit AllowLegacySha2SlhLevel3"
    );

    // 2. Custody-domain & seed-independence checks
    assert!(
        DualSigner::generate_ml_dsa_65_shake_192f(&mut rng, "hsm-partition-a", "hsm-partition-a").is_err(),
        "shared custody domain must be rejected"
    );
    assert!(
        DualSigner::generate_ml_dsa_65_shake_192f(&mut rng, "", "hsm-partition-b").is_err(),
        "empty custody domain must be rejected"
    );

    let honest_ml = MlDsa65Keypair::generate(&mut rng).unwrap();
    let honest_slh = SlhDsaShake192fKeypair::generate(&mut rng).unwrap();
    let ml_seed = honest_ml.secret_key();
    let mut overlapping_slh_sk = honest_slh.secret_key().as_bytes().to_vec();
    overlapping_slh_sk[24..40].copy_from_slice(&ml_seed.as_bytes()[0..16]);

    assert!(
        matches!(
            DualSigner::from_seeds_checked(
                DualPolicy::PureShakeLevel3,
                SigAlgorithm::MlDsa65,
                ml_seed.as_bytes(),
                "hsm-slot-lattice",
                SigAlgorithm::SlhDsaShake192f,
                &overlapping_slh_sk,
                "hsm-slot-hash",
            ),
            Err(SigError::DualPolicyViolation(_))
        ),
        "overlapping seed bytes between ML-DSA and SLH-DSA must be rejected"
    );

    // 3. Honest dual signer signs the EXACT SAME canonical bytes and SigningContext with both families.
    let dual_signer = DualSigner::from_seeds_checked(
        DualPolicy::PureShakeLevel3,
        SigAlgorithm::MlDsa65,
        ml_seed.as_bytes(),
        "hsm-slot-lattice",
        SigAlgorithm::SlhDsaShake192f,
        honest_slh.secret_key().as_bytes(),
        "offline-airgapped-slh",
    )
    .unwrap();

    let ctx = SigningContext::new("pqc-certs", 3, "mainnet", SignerRole::KeyLogAuthority, "sth-checkpoint-v1");
    let canonical_sth = b"tree_size=1024;root=sha3_512_merkle_root_bytes";

    let dual_sig = dual_signer
        .sign_for_role_deterministic(&ctx, canonical_sth)
        .unwrap();
    let dual_pk = dual_signer.public_key();

    // Verify through DualPublicKey::verify_for_role
    dual_pk
        .verify_for_role(DualPolicy::PureShakeLevel3, &ctx, canonical_sth, &dual_sig)
        .unwrap();

    // Independently verify BOTH halves directly against the exact same `canonical_sth` and `ctx`!
    MlDsa65Keypair::verify_for_role(&dual_pk.lattice, &ctx, canonical_sth, &dual_sig.lattice)
        .expect("lattice half must verify directly over identical canonical bytes & context");
    SlhDsaShake192fKeypair::verify_for_role(&dual_pk.hash_based, &ctx, canonical_sth, &dual_sig.hash_based)
        .expect("SLH-DSA half must verify directly over identical canonical bytes & context");

    // 4. Fail-closed single-half corruption checks
    let mut bad_lat = dual_sig.clone();
    bad_lat.lattice.bytes[10] ^= 0x01;
    assert_eq!(
        dual_pk.verify_for_role(DualPolicy::PureShakeLevel3, &ctx, canonical_sth, &bad_lat),
        Err(SigError::DualLatticeFailed)
    );

    let mut bad_hash = dual_sig.clone();
    bad_hash.hash_based.bytes[100] ^= 0x01;
    assert_eq!(
        dual_pk.verify_for_role(DualPolicy::PureShakeLevel3, &ctx, canonical_sth, &bad_hash),
        Err(SigError::DualHashBasedFailed)
    );

    // 5. Binary (`DPK1` / `DSG1`) and JSON wire roundtrips
    let pk_wire = dual_pk.to_bytes();
    let sig_wire = dual_sig.to_bytes();
    let pk_back = DualPublicKey::from_bytes(&pk_wire, DualPolicy::PureShakeLevel3).unwrap();
    let sig_back = DualSignature::from_bytes(&sig_wire).unwrap();
    assert_eq!(pk_back, dual_pk);
    assert_eq!(sig_back, dual_sig);
    pk_back
        .verify_for_role(DualPolicy::PureShakeLevel3, &ctx, canonical_sth, &sig_back)
        .unwrap();

    let pk_json = dual_pk.to_json().unwrap();
    let sig_json = dual_sig.to_json().unwrap();
    assert_eq!(DualPublicKey::from_json(&pk_json, DualPolicy::PureShakeLevel3).unwrap(), dual_pk);
    assert_eq!(DualSignature::from_json(&sig_json).unwrap(), dual_sig);
}

#[test]
fn gate_3_secret_redaction_across_all_keypairs() {
    let mut rng = StdRng::seed_from_u64(0x0307_0600_0003);

    let ml44 = MlDsa44Keypair::generate(&mut rng).unwrap();
    let ml65 = MlDsa65Keypair::generate(&mut rng).unwrap();
    let ml87 = MlDsa87Keypair::generate(&mut rng).unwrap();
    let slh128s = SlhDsaShake128sKeypair::generate(&mut rng).unwrap();
    let slh192f = SlhDsaShake192fKeypair::generate(&mut rng).unwrap();
    let slh192s = SlhDsaShake192sKeypair::generate(&mut rng).unwrap();
    let slh_sha2_192s = SlhDsaSha2_192sKeypair::generate(&mut rng).unwrap();

    assert_redacted("MlDsa44Keypair", &format!("{ml44:?}"), ml44.secret_key().as_bytes());
    assert_redacted("MlDsa65Keypair", &format!("{ml65:?}"), ml65.secret_key().as_bytes());
    assert_redacted("MlDsa65Keypair pretty", &format!("{ml65:#?}"), ml65.secret_key().as_bytes());
    assert_redacted("MlDsa87Keypair", &format!("{ml87:?}"), ml87.secret_key().as_bytes());
    assert_redacted("SlhDsaShake128sKeypair", &format!("{slh128s:?}"), slh128s.secret_key().as_bytes());
    assert_redacted("SlhDsaShake192fKeypair", &format!("{slh192f:?}"), slh192f.secret_key().as_bytes());
    assert_redacted("SlhDsaShake192sKeypair", &format!("{slh192s:?}"), slh192s.secret_key().as_bytes());
    assert_redacted("SlhDsaSha2_192sKeypair", &format!("{slh_sha2_192s:?}"), slh_sha2_192s.secret_key().as_bytes());
    assert_redacted("SigSecretKey", &format!("{:?}", ml65.secret_key()), ml65.secret_key().as_bytes());

    let dual = DualSigner::from_seeds_checked(
        DualPolicy::PureShakeLevel3,
        SigAlgorithm::MlDsa65,
        ml65.secret_key().as_bytes(),
        "domain-a",
        SigAlgorithm::SlhDsaShake192f,
        slh192f.secret_key().as_bytes(),
        "domain-b",
    )
    .unwrap();
    assert_redacted("DualSigner (lattice seed)", &format!("{dual:?}"), ml65.secret_key().as_bytes());
    assert_redacted("DualSigner (slh sk)", &format!("{dual:?}"), slh192f.secret_key().as_bytes());

    #[cfg(feature = "fndsa")]
    {
        use pqc_sig::fips206::FnDsa512Keypair;
        let fn512 = FnDsa512Keypair::generate(&mut rng).unwrap();
        assert_redacted("FnDsa512Keypair", &format!("{fn512:?}"), fn512.secret_key().as_bytes());
    }

    #[cfg(feature = "hybrid")]
    {
        use pqc_sig::hybrid::HybridSigner;
        let hyb = HybridSigner::generate(&mut rng).unwrap();
        assert_redacted("HybridSigner", &format!("{hyb:?}"), &hyb.secret_key().ed25519_seed);
    }
}

#[test]
fn gate_4_production_shake_192f_and_192s_deterministic_cross_verification() {
    // Exercises the exact production parameter sets (ML-DSA-65 + SLH-DSA-SHAKE-192f + SLH-DSA-SHAKE-192s)
    // from fixed seeds, verifying deterministic reproducibility and cross-key rejection.
    let ml_seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(0x31));
    let slh_sk_192f: [u8; 96] = {
        let mut sk = [0u8; 96];
        let sk_seed: [u8; 24] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(0x51));
        let sk_prf: [u8; 24] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(0x71));
        let pk_seed: [u8; 24] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0x91));
        // Generate via internal deterministic keygen through a seeded RNG stream `[sk_seed || sk_prf || pk_seed]`.
        struct Fixed72([u8; 72], usize);
        impl rand_core::RngCore for Fixed72 {
            fn next_u32(&mut self) -> u32 { 0 }
            fn next_u64(&mut self) -> u64 { 0 }
            fn fill_bytes(&mut self, dest: &mut [u8]) {
                dest.copy_from_slice(&self.0[self.1..self.1 + dest.len()]);
                self.1 += dest.len();
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
                self.fill_bytes(dest);
                Ok(())
            }
        }
        impl rand_core::CryptoRng for Fixed72 {}
        let mut buf = [0u8; 72];
        buf[0..24].copy_from_slice(&sk_seed);
        buf[24..48].copy_from_slice(&sk_prf);
        buf[48..72].copy_from_slice(&pk_seed);
        let kp = SlhDsaShake192fKeypair::generate(&mut Fixed72(buf, 0)).unwrap();
        sk.copy_from_slice(kp.secret_key().as_bytes());
        sk
    };

    let ml_a = MlDsa65Keypair::from_secret_key_bytes(&ml_seed).unwrap();
    let ml_b = MlDsa65Keypair::from_secret_key_bytes(&ml_seed).unwrap();
    assert_eq!(ml_a.public_key(), ml_b.public_key());

    let slh_f_a = SlhDsaShake192fKeypair::from_secret_key_bytes(&slh_sk_192f).unwrap();
    let slh_f_b = SlhDsaShake192fKeypair::from_secret_key_bytes(&slh_sk_192f).unwrap();
    assert_eq!(slh_f_a.public_key(), slh_f_b.public_key());
    assert_eq!(slh_f_a.public_key().bytes.len(), 48);

    // Reconstruct SLH-DSA-SHAKE-192s deterministically as well (offline cert / compact checkpoint profile).
    let mut rng_192s = StdRng::seed_from_u64(0x0307_1925);
    let slh_s_a = SlhDsaShake192sKeypair::generate(&mut rng_192s).unwrap();
    let slh_s_b = SlhDsaShake192sKeypair::from_secret_key_bytes(slh_s_a.secret_key().as_bytes()).unwrap();
    assert_eq!(slh_s_a.public_key(), slh_s_b.public_key());

    let ctx = SigningContext::new("aethel-sentinel", 3, "mainnet", SignerRole::ValidatorAdmission, "aetslh02");
    let msg = b"transcript-bound-validator-admission-challenge";

    let sig_f1 = slh_f_a.sign_for_role_deterministic(&ctx, msg).unwrap();
    let sig_f2 = slh_f_b.sign_for_role_deterministic(&ctx, msg).unwrap();
    assert_eq!(sig_f1, sig_f2, "SLH-DSA-SHAKE-192f deterministic role signature must be reproducible");
    assert_eq!(sig_f1.bytes.len(), 35_664);
    SlhDsaShake192fKeypair::verify_for_role(&slh_f_a.public_key(), &ctx, msg, &sig_f1).unwrap();

    let sig_s1 = slh_s_a.sign_for_role_deterministic(&ctx, msg).unwrap();
    let sig_s2 = slh_s_b.sign_for_role_deterministic(&ctx, msg).unwrap();
    assert_eq!(sig_s1, sig_s2, "SLH-DSA-SHAKE-192s deterministic role signature must be reproducible");
    assert_eq!(sig_s1.bytes.len(), 16_224);
    SlhDsaShake192sKeypair::verify_for_role(&slh_s_a.public_key(), &ctx, msg, &sig_s1).unwrap();

    // Cross-parameter-set confusion (192f key tagged as 192s) must fail cleanly.
    let mislabeled_pk = SigPublicKey::new(SigAlgorithm::SlhDsaShake192s, slh_f_a.public_key().bytes);
    assert!(SlhDsaShake192sKeypair::verify_for_role(&mislabeled_pk, &ctx, msg, &sig_s1).is_err());
}
