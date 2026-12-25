//! Interop with npm `jose` (6.1 or newer) on Node 24.7 or newer, which is the first Node
//! with WebCrypto ML-DSA. Pure ML-DSA-65 only: no third-party verifier for the composite
//! exists yet.
//!
//! The Node side lives in `tests/interop/` (`npm install` there first). When Node 24.7+ or
//! the `jose` package is missing the tests print a SKIP line and pass, unless
//! `PQC_SIG_REQUIRE_NODE_INTEROP=1` is set, in which case they fail. CI sets it, so a CI
//! run can never go green by skipping.

use base64ct::{Base64UrlUnpadded, Encoding};
use pqc_sig::fips204::MlDsa65Keypair;
use pqc_sig::jose::jws::{sign_compact, verify_compact};
use pqc_sig::jose::AkpJwk;
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn interop_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("interop")
}

fn required() -> bool {
    std::env::var("PQC_SIG_REQUIRE_NODE_INTEROP")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// Returns `Some(reason)` when the Node side cannot run.
fn node_unavailable() -> Option<String> {
    let out = match Command::new("node").arg("--version").output() {
        Ok(o) => o,
        Err(e) => return Some(format!("node not found ({e})")),
    };
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let nums: Vec<u32> = text
        .trim_start_matches('v')
        .split('.')
        .filter_map(|p| p.parse().ok())
        .collect();
    if nums.len() < 3 || (nums[0], nums[1]) < (24, 7) {
        return Some(format!("node {text} is older than 24.7"));
    }
    if !interop_dir().join("node_modules").join("jose").exists() {
        return Some("tests/interop/node_modules/jose is missing (run npm install there)".into());
    }
    None
}

/// True when the test should stop here because the environment cannot run it.
fn skip() -> bool {
    match node_unavailable() {
        None => false,
        Some(why) => {
            assert!(
                !required(),
                "PQC_SIG_REQUIRE_NODE_INTEROP=1 but the Node side cannot run: {why}"
            );
            eprintln!("SKIP jose interop: {why}");
            true
        }
    }
}

fn run_node(script: &str, stdin: Option<&Value>) -> Value {
    let mut child = Command::new("node")
        .arg(interop_dir().join(script))
        .current_dir(interop_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node");
    {
        let mut pipe = child.stdin.take().unwrap();
        if let Some(v) = stdin {
            pipe.write_all(v.to_string().as_bytes()).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{script} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("node output is JSON")
}

/// Change one byte of the signature segment of a compact JWS.
fn tamper(token: &str) -> String {
    let (head, sig) = token.rsplit_once('.').unwrap();
    let mut bytes = Base64UrlUnpadded::decode_vec(sig).unwrap();
    bytes[100] ^= 0x01;
    format!("{head}.{}", Base64UrlUnpadded::encode_string(&bytes))
}

#[test]
fn a_pqc_sig_jws_verifies_in_jose_and_a_one_byte_change_does_not() {
    if skip() {
        return;
    }
    let keypair = MlDsa65Keypair::from_secret_key_bytes(&[0x5au8; 32]).unwrap();
    let jwk = AkpJwk::from_ml_dsa_65_keypair(&keypair).unwrap();
    let token = sign_compact(&jwk, b"signed by pqc-sig").unwrap();
    let bad = tamper(&token);
    verify_compact(&jwk.to_public(), &token).expect("control: pqc-sig accepts its own token");
    assert!(verify_compact(&jwk.to_public(), &bad).is_err());

    let public: Value = serde_json::from_str(&jwk.to_public().to_json()).unwrap();
    let result = run_node(
        "verify.mjs",
        Some(&json!({ "jwk": public, "jws": token, "tampered": bad })),
    );

    assert_eq!(
        result["verified"],
        json!(true),
        "jose must verify the pqc-sig JWS: {result}"
    );
    assert_eq!(result["payload"], json!("signed by pqc-sig"));
    assert_eq!(
        result["tampered_accepted"],
        json!(false),
        "jose must reject the one-byte change"
    );
    assert_eq!(
        result["thumbprint"].as_str().unwrap(),
        jwk.thumbprint_b64(),
        "RFC 7638 thumbprints must agree between jose and pqc-sig"
    );
}

#[test]
fn a_jose_jws_verifies_in_pqc_sig_and_a_one_byte_change_does_not() {
    if skip() {
        return;
    }
    let made = run_node("sign.mjs", None);
    let token = made["jws"].as_str().unwrap().to_string();

    // jose's own export adds members such as key_ops and ext; pqc-sig accepts and drops them.
    let public =
        AkpJwk::from_json(&made["public_jwk"].to_string()).expect("decode jose public JWK");
    let private =
        AkpJwk::from_json(&made["private_jwk"].to_string()).expect("decode jose private JWK");
    assert!(private.has_private());
    assert_eq!(private.public_bytes(), public.public_bytes());
    assert_eq!(
        public.thumbprint_b64(),
        made["thumbprint"].as_str().unwrap()
    );

    let out = verify_compact(&public, &token).expect("pqc-sig must verify the jose JWS");
    assert_eq!(out.payload, b"signed by npm jose");
    assert!(
        verify_compact(&public, &tamper(&token)).is_err(),
        "one-byte change must fail"
    );

    // And pqc-sig can sign with the key jose generated, which jose then verifies.
    let ours = sign_compact(&private, b"from the jose key").unwrap();
    let result = run_node(
        "verify.mjs",
        Some(&json!({ "jwk": made["public_jwk"], "jws": ours, "tampered": tamper(&ours) })),
    );
    assert_eq!(result["verified"], json!(true), "{result}");
    assert_eq!(result["tampered_accepted"], json!(false));
}

/// Runs without Node: the Rust half of the controls, so a CI skip still exercises the
/// helpers the Node-backed tests rely on.
#[test]
fn rust_side_controls_hold_without_node() {
    let keypair = MlDsa65Keypair::from_secret_key_bytes(&[0x5au8; 32]).unwrap();
    let jwk = AkpJwk::from_ml_dsa_65_keypair(&keypair).unwrap();
    let token = sign_compact(&jwk, b"signed by pqc-sig").unwrap();
    verify_compact(&jwk.to_public(), &token).expect("control");
    let bad = tamper(&token);
    assert_ne!(bad, token);
    let differing = token
        .bytes()
        .zip(bad.bytes())
        .filter(|(a, b)| a != b)
        .count();
    assert!(differing >= 1);
    assert!(verify_compact(&jwk.to_public(), &bad).is_err());
}
