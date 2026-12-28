use serde_json::Value;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn spiffe_cli_inspect_and_bundle_never_leak_secrets() {
    let tmp = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_tachyk");

    let inspect = Command::new(bin)
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "spiffe",
            "inspect",
            "--namespace",
            "payments",
            "--service-account",
            "checkout-api",
            "--trust-domain",
            "prod.example",
            "--ttl",
            "30m",
        ])
        .output()
        .unwrap();
    assert!(
        inspect.status.success(),
        "spiffe inspect failed: {}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let stdout = String::from_utf8(inspect.stdout).unwrap();
    assert!(
        !stdout.contains("BEGIN PRIVATE KEY"),
        "must never print private key"
    );
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        v["spiffe_id"],
        "spiffe://prod.example/ns/payments/sa/checkout-api"
    );
    assert_eq!(v["x509_svid"]["key_permissions"], "0600");
    assert_eq!(v["jwt_svid_claims"]["iss"], "spiffe://prod.example");

    let bundle_json = Command::new(bin)
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "spiffe",
            "bundle",
            "--trust-domain",
            "prod.example",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(bundle_json.status.success());
    let bv: Value = serde_json::from_slice(&bundle_json.stdout).unwrap();
    assert_eq!(bv["trust_domain"], "prod.example");
    assert_eq!(bv["keys"].as_array().unwrap().len(), 2);

    let bundle_pem = Command::new(bin)
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "spiffe",
            "bundle",
            "--trust-domain",
            "prod.example",
            "--format",
            "pem",
        ])
        .output()
        .unwrap();
    assert!(bundle_pem.status.success());
    let pem_out = String::from_utf8(bundle_pem.stdout).unwrap();
    assert!(pem_out.contains("BEGIN CERTIFICATE"));
    assert!(!pem_out.contains("PRIVATE KEY"));
}
