use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, Issuer,
    KeyPair as RcgenKeyPair, SanType,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;
use tachyk_cli::upgrade::{
    StagedUpgradeConfig, SupplyChainCheck, UpgradePhase, execute_staged_upgrade,
};
use tachyk_security::{DEFAULT_OIDC_ISSUER, VerifyPolicy};
use tempfile::TempDir;

fn der_utf8(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = vec![0x0cu8, bytes.len() as u8];
    out.extend_from_slice(bytes);
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct SignedTestBundle {
    _dir: TempDir,
    artifact: PathBuf,
    bundle: PathBuf,
    provenance: PathBuf,
    trust_root: PathBuf,
    trust_root_json: String,
}

fn make_signed_fixture(san_uri: &str, oidc_issuer: &str) -> SignedTestBundle {
    let dir = TempDir::new().unwrap();

    let ca_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "tachyk-test-fulcio");
    ca_params.distinguished_name = dn;
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_issuer = Issuer::new(ca_params, ca_kp);

    let leaf_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params = CertificateParams::default();
    leaf_params.subject_alt_names = vec![SanType::URI(san_uri.try_into().unwrap())];
    let mut ext =
        CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 57264, 1, 8], der_utf8(oidc_issuer));
    ext.set_criticality(false);
    leaf_params.custom_extensions.push(ext);
    let leaf_cert = leaf_params.signed_by(&leaf_kp, &ca_issuer).unwrap();
    let leaf_der = leaf_cert.der().to_vec();
    let leaf_pem = leaf_cert.pem();
    let leaf_pkcs8 = leaf_kp.serialize_der();

    let rng = SystemRandom::new();
    let rekor_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let rekor_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rekor_pkcs8.as_ref()).unwrap();
    let mut rekor_spki = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    rekor_spki.extend_from_slice(rekor_kp.public_key().as_ref());
    let log_id: [u8; 32] = Sha256::digest(&rekor_spki).into();
    let log_id_b64 = B64.encode(log_id);
    let log_id_hex = hex_lower(&log_id);

    let trust_root_json = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "certificateAuthorities": [{
            "certChain": { "certificates": [{ "rawBytes": B64.encode(ca_cert.der()) }] }
        }],
        "tlogs": [{
            "logId": { "keyId": log_id_b64 },
            "publicKey": {
                "rawBytes": B64.encode(&rekor_spki),
                "keyDetails": "PKIX_ECDSA_P256_SHA_256"
            }
        }]
    })
    .to_string();
    let trust_root = dir.path().join("trusted_root.json");
    fs::write(&trust_root, &trust_root_json).unwrap();

    let sign_blob = |bytes: &[u8]| -> String {
        let leaf_ec =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &leaf_pkcs8).unwrap();
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let digest_hex = hex_lower(&digest);
        let sig = leaf_ec.sign(&rng, bytes).unwrap();
        let sig_b64 = B64.encode(sig.as_ref());
        let body = serde_json::json!({
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": { "hash": { "algorithm": "sha256", "value": digest_hex } },
                "signature": {
                    "content": sig_b64,
                    "publicKey": { "content": B64.encode(leaf_pem.as_bytes()) }
                }
            }
        });
        let body_bytes = serde_json::to_vec(&body).unwrap();
        let body_b64 = B64.encode(&body_bytes);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let set_payload = format!(
            r#"{{"body":{},"integratedTime":{},"logID":{},"logIndex":1}}"#,
            serde_json::to_string(&body_b64).unwrap(),
            now,
            serde_json::to_string(&log_id_hex).unwrap()
        );
        let set_sig = rekor_kp.sign(&rng, set_payload.as_bytes()).unwrap();
        serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": { "rawBytes": B64.encode(&leaf_der) },
                "tlogEntries": [{
                    "logIndex": "1",
                    "logId": { "keyId": log_id_b64 },
                    "integratedTime": now.to_string(),
                    "inclusionPromise": { "signedEntryTimestamp": B64.encode(set_sig.as_ref()) },
                    "canonicalizedBody": body_b64
                }]
            },
            "messageSignature": {
                "messageDigest": { "algorithm": "SHA2_256", "digest": B64.encode(digest) },
                "signature": sig_b64
            }
        })
        .to_string()
    };

    let artifact_bytes = b"tachyk-v0.5.0-signed-binary";
    let artifact = dir.path().join("tachyk");
    fs::write(&artifact, artifact_bytes).unwrap();
    let artifact_sha = hex_lower(&Sha256::digest(artifact_bytes));

    let bundle = dir.path().join("tachyk.sigstore.json");
    fs::write(&bundle, sign_blob(artifact_bytes)).unwrap();

    let provenance = dir.path().join("tachyk-0.5.0.intoto.jsonl");
    let prov = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{ "name": "tachyk", "digest": { "sha256": artifact_sha } }],
        "predicate": { "runDetails": { "builder": { "id": san_uri } } }
    })
    .to_string();
    fs::write(&provenance, &prov).unwrap();
    let prov_bundle = dir.path().join("tachyk-0.5.0.intoto.jsonl.sigstore.json");
    fs::write(&prov_bundle, sign_blob(prov.as_bytes())).unwrap();

    SignedTestBundle {
        _dir: dir,
        artifact,
        bundle,
        provenance,
        trust_root,
        trust_root_json,
    }
}

#[test]
fn cli_verify_accepts_valid_and_rejects_tampered_wrong_identity_and_missing() {
    let bin = env!("CARGO_BIN_EXE_tachyk");
    let fx = make_signed_fixture(
        "https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/v0.5.0",
        DEFAULT_OIDC_ISSUER,
    );

    // 1. Valid artifact + bundle + SLSA provenance
    let ok = Command::new(bin)
        .args([
            "verify",
            fx.artifact.to_str().unwrap(),
            "--bundle",
            fx.bundle.to_str().unwrap(),
            "--provenance",
            fx.provenance.to_str().unwrap(),
            "--trust-root",
            fx.trust_root.to_str().unwrap(),
            "--output",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "expected success: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // 2. Wrong identity rejected
    let wrong_id = make_signed_fixture(
        "https://github.com/evil/tachyk/.github/workflows/release.yml@refs/tags/v0.5.0",
        DEFAULT_OIDC_ISSUER,
    );
    let bad_id = Command::new(bin)
        .args([
            "verify",
            wrong_id.artifact.to_str().unwrap(),
            "--bundle",
            wrong_id.bundle.to_str().unwrap(),
            "--trust-root",
            wrong_id.trust_root.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_id.status.success(), "wrong identity must be rejected");

    // 3. Tampered binary rejected
    fs::write(&fx.artifact, b"tampered-binary-bytes").unwrap();
    let tampered = Command::new(bin)
        .args([
            "verify",
            fx.artifact.to_str().unwrap(),
            "--bundle",
            fx.bundle.to_str().unwrap(),
            "--trust-root",
            fx.trust_root.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !tampered.status.success(),
        "tampered binary must be rejected"
    );

    // 4. Missing signature rejected
    let unsigned_dir = TempDir::new().unwrap();
    let unsigned = unsigned_dir.path().join("tachyk");
    fs::write(&unsigned, b"unsigned-binary").unwrap();
    let missing = Command::new(bin)
        .args(["verify", unsigned.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !missing.status.success(),
        "missing signature must be rejected"
    );
}

#[tokio::test]
async fn upgrade_refuses_missing_signature_tampered_binary_and_wrong_identity() {
    let dir = TempDir::new().unwrap();
    let install_path = dir.path().join("tachyk-installed");
    fs::write(&install_path, b"old-binary").unwrap();

    // Missing signature
    let unsigned = dir.path().join("unsigned-bin");
    fs::write(&unsigned, b"new-unsigned").unwrap();
    let cfg_missing = StagedUpgradeConfig {
        current_version: "0.4.0".to_string(),
        target_version: "0.5.0".to_string(),
        binary: unsigned,
        expected_sha256: None,
        supply_chain: SupplyChainCheck::default(),
        endpoints: vec!["127.0.0.1:1".to_string()],
        install_path: install_path.clone(),
        state_dir: dir.path().join("state-missing"),
        data_dir: None,
        health_timeout: Duration::from_secs(1),
        drain_timeout: Duration::from_secs(1),
        auto_rollback: true,
        control_plane_only: false,
        workers_only: false,
        skip_preflight: true,
        force: false,
        exclude_cells: Vec::new(),
        suspend_cells: Vec::new(),
    };
    let err = execute_staged_upgrade(&cfg_missing, |_, _| async { Ok(()) })
        .await
        .unwrap_err();
    assert_eq!(err.0.phase, UpgradePhase::Failed);
    assert!(err.1.contains("missing Sigstore bundle"), "got: {}", err.1);

    // Wrong identity
    let wrong = make_signed_fixture(
        "https://github.com/attacker/tachyk/.github/workflows/release.yml@refs/tags/v0.5.0",
        DEFAULT_OIDC_ISSUER,
    );
    let cfg_wrong = StagedUpgradeConfig {
        current_version: "0.4.0".to_string(),
        target_version: "0.5.0".to_string(),
        binary: wrong.artifact.clone(),
        expected_sha256: None,
        supply_chain: SupplyChainCheck::Enforce {
            bundle: Some(wrong.bundle.clone()),
            checksums: None,
            provenance: None,
            policy: VerifyPolicy {
                trust_root_json: Some(wrong.trust_root_json.clone()),
                ..VerifyPolicy::default()
            },
        },
        endpoints: vec!["127.0.0.1:1".to_string()],
        install_path: install_path.clone(),
        state_dir: dir.path().join("state-wrong"),
        data_dir: None,
        health_timeout: Duration::from_secs(1),
        drain_timeout: Duration::from_secs(1),
        auto_rollback: true,
        control_plane_only: false,
        workers_only: false,
        skip_preflight: true,
        force: false,
        exclude_cells: Vec::new(),
        suspend_cells: Vec::new(),
    };
    let err = execute_staged_upgrade(&cfg_wrong, |_, _| async { Ok(()) })
        .await
        .unwrap_err();
    assert_eq!(err.0.phase, UpgradePhase::Failed);
    assert!(err.1.contains("identity mismatch"), "got: {}", err.1);

    // Tampered binary
    let tampered = make_signed_fixture(
        "https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/v0.5.0",
        DEFAULT_OIDC_ISSUER,
    );
    fs::write(&tampered.artifact, b"tampered-upgrade-binary").unwrap();
    let cfg_tampered = StagedUpgradeConfig {
        current_version: "0.4.0".to_string(),
        target_version: "0.5.0".to_string(),
        binary: tampered.artifact.clone(),
        expected_sha256: None,
        supply_chain: SupplyChainCheck::Enforce {
            bundle: Some(tampered.bundle.clone()),
            checksums: None,
            provenance: None,
            policy: VerifyPolicy {
                trust_root_json: Some(tampered.trust_root_json.clone()),
                ..VerifyPolicy::default()
            },
        },
        endpoints: vec!["127.0.0.1:1".to_string()],
        install_path,
        state_dir: dir.path().join("state-tampered"),
        data_dir: None,
        health_timeout: Duration::from_secs(1),
        drain_timeout: Duration::from_secs(1),
        auto_rollback: true,
        control_plane_only: false,
        workers_only: false,
        skip_preflight: true,
        force: false,
        exclude_cells: Vec::new(),
        suspend_cells: Vec::new(),
    };
    let err = execute_staged_upgrade(&cfg_tampered, |_, _| async { Ok(()) })
        .await
        .unwrap_err();
    assert_eq!(err.0.phase, UpgradePhase::Failed);
    assert!(
        err.1.contains("SHA-256 mismatch") || err.1.contains("signature"),
        "got: {}",
        err.1
    );
}
