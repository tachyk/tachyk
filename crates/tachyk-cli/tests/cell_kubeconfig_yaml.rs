//! Regression tests for the YAML emitted by the cell kubeconfig command.

use std::path::Path;
use std::process::Command;

use base64::Engine as _;

fn run(bin: &str, data_dir: &str, args: &[&str]) -> std::process::Output {
    let mut full = vec!["--data-dir", data_dir];
    full.extend_from_slice(args);
    Command::new(bin).args(&full).output().expect("run tachyk")
}

fn assert_ok(out: &std::process::Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn parse_yaml(bytes: &[u8]) -> serde_json::Value {
    let text = std::str::from_utf8(bytes).expect("kubeconfig output must be UTF-8");
    serde_saphyr::from_str::<serde_json::Value>(text)
        .unwrap_or_else(|e| panic!("cell kubeconfig output is not valid YAML: {e}\n{text}"))
}

fn decode_pem(value: &serde_json::Value, marker: &str) -> String {
    let encoded = value
        .as_str()
        .unwrap_or_else(|| panic!("expected base64 string, got {value}"));
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("credential data must be valid standard base64");
    let pem = String::from_utf8(bytes).expect("decoded credential must be UTF-8 PEM");
    assert!(pem.contains(marker), "expected {marker} in decoded PEM");
    pem
}

fn check_common(cfg: &serde_json::Value, cell: &str) {
    let cluster_name = format!("tachyk-cell-{cell}");
    let user_name = format!("tachyk-cell-{cell}-admin");
    assert_eq!(cfg["apiVersion"], "v1");
    assert_eq!(cfg["kind"], "Config");
    assert_eq!(cfg["current-context"], cluster_name.as_str());

    let clusters = cfg["clusters"].as_array().expect("clusters list");
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0]["name"], cluster_name.as_str());

    let contexts = cfg["contexts"].as_array().expect("contexts list");
    assert_eq!(contexts.len(), 1);
    assert_eq!(contexts[0]["name"], cluster_name.as_str());
    assert_eq!(contexts[0]["context"]["cluster"], cluster_name.as_str());
    assert_eq!(contexts[0]["context"]["user"], user_name.as_str());

    let users = cfg["users"].as_array().expect("users list");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0]["name"], user_name.as_str());
}

#[test]
fn cell_kubeconfig_cli_output_is_valid_yaml_for_mtls_and_plain_cells() {
    let bin = env!("CARGO_BIN_EXE_tachyk");
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().to_str().unwrap();

    // mTLS Cell (default): CA, client certificate, and client key.
    assert_ok(
        &run(
            bin,
            data_dir,
            &["cell", "create", "secure", "--idle-timeout", "5m"],
        ),
        "cell create secure",
    );
    let out = run(bin, data_dir, &["cell", "kubeconfig", "secure"]);
    assert_ok(&out, "cell kubeconfig secure");
    let text = String::from_utf8(out.stdout.clone()).unwrap();
    assert!(
        text.starts_with("apiVersion: v1\nkind: Config\n"),
        "unexpected kubeconfig layout:\n{text}"
    );
    let cfg = parse_yaml(&out.stdout);
    check_common(&cfg, "secure");
    let server = cfg["clusters"][0]["cluster"]["server"]
        .as_str()
        .expect("server URL");
    assert!(server.starts_with("https://127.0.0.1:"), "{server}");
    decode_pem(
        &cfg["clusters"][0]["cluster"]["certificate-authority-data"],
        "-----BEGIN CERTIFICATE-----",
    );
    decode_pem(
        &cfg["users"][0]["user"]["client-certificate-data"],
        "-----BEGIN CERTIFICATE-----",
    );
    decode_pem(
        &cfg["users"][0]["user"]["client-key-data"],
        &format!("{}BEGIN PRIVATE KEY{}", "-----", "-----"),
    );

    // The printed kubeconfig must match the file stored on disk.
    let on_disk = std::fs::read(
        Path::new(data_dir)
            .join("cells")
            .join("secure")
            .join("kubeconfig.yaml"),
    )
    .expect("read on-disk kubeconfig");
    assert_eq!(on_disk, out.stdout, "stdout and on-disk kubeconfig differ");
    parse_yaml(&on_disk);

    // Plain HTTP Cell: token auth and insecure-skip-tls-verify.
    assert_ok(
        &run(
            bin,
            data_dir,
            &[
                "cell",
                "create",
                "plain",
                "--no-tls",
                "--idle-timeout",
                "5m",
            ],
        ),
        "cell create plain",
    );
    let out = run(bin, data_dir, &["cell", "kubeconfig", "plain"]);
    assert_ok(&out, "cell kubeconfig plain");
    let cfg = parse_yaml(&out.stdout);
    check_common(&cfg, "plain");
    let server = cfg["clusters"][0]["cluster"]["server"]
        .as_str()
        .expect("server URL");
    assert!(server.starts_with("http://127.0.0.1:"), "{server}");
    assert_eq!(
        cfg["clusters"][0]["cluster"]["insecure-skip-tls-verify"],
        true
    );
    let tok = cfg["users"][0]["user"]["token"]
        .as_str()
        .expect("plain cell kubeconfig must carry a per-cell bearer token");
    assert_eq!(tok.len(), 64, "per-cell token must be 256-bit hex");
    assert!(tok.chars().all(|c| c.is_ascii_hexdigit()));

    // A cloned Cell gets its own valid kubeconfig as well.
    assert_ok(
        &run(bin, data_dir, &["cell", "snapshot", "secure", "s1"]),
        "cell snapshot",
    );
    assert_ok(
        &run(
            bin,
            data_dir,
            &["cell", "clone", "secure@s1", "secure-clone"],
        ),
        "cell clone",
    );
    let out = run(bin, data_dir, &["cell", "kubeconfig", "secure-clone"]);
    assert_ok(&out, "cell kubeconfig secure-clone");
    let cfg = parse_yaml(&out.stdout);
    check_common(&cfg, "secure-clone");
    decode_pem(
        &cfg["users"][0]["user"]["client-certificate-data"],
        "-----BEGIN CERTIFICATE-----",
    );

    for name in ["secure", "plain", "secure-clone"] {
        assert_ok(&run(bin, data_dir, &["cell", "rm", name]), "cell rm");
    }
}
