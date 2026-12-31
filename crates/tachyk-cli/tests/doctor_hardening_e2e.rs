//! End-to-end tests for `tachyk doctor --profile hardening` against real local `tachyk serve` processes.

use serde_json::Value;
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use tempfile::TempDir;

fn tachyk_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tachyk")
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

struct Server {
    child: Child,
    k8s_port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(data_dir: &Path, cwd: &Path, extra: &[&str]) -> Server {
    let listen = free_port();
    let k8s_port = free_port();
    let mut cmd = Command::new(tachyk_bin());
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("serve")
        .arg("--listen")
        .arg(format!("127.0.0.1:{listen}"))
        .arg("--k8s-http")
        .arg(format!("127.0.0.1:{k8s_port}"))
        .arg("--insecure-cleartext-http")
        .args(extra)
        .current_dir(cwd)
        .env_remove("TACHYK_DATA_DIR")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = cmd.spawn().expect("start tachyk serve");
    let mut server = Server { child, k8s_port };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", k8s_port)).is_ok() {
            std::thread::sleep(std::time::Duration::from_millis(300));
            return server;
        }
        if let Ok(Some(status)) = server.child.try_wait() {
            panic!("tachyk serve exited early: {status}");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("tachyk serve did not open port {k8s_port}");
}

fn doctor(data_dir: &Path, cwd: &Path, extra: &[&str]) -> Output {
    Command::new(tachyk_bin())
        .arg("doctor")
        .arg("--profile")
        .arg("hardening")
        .arg("--data-dir")
        .arg(data_dir)
        .args(extra)
        .current_dir(cwd)
        .env_remove("TACHYK_DATA_DIR")
        .env("NO_COLOR", "1")
        .output()
        .expect("run tachyk doctor")
}

fn report(out: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"))
}

fn finding<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|f| f["id"] == id)
        .unwrap_or_else(|| panic!("finding {id} missing"))
}

fn status<'a>(report: &'a Value, id: &str) -> &'a str {
    finding(report, id)["status"].as_str().unwrap()
}

fn create_secret(port: u16, token: Option<&str>) {
    let body = r#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"db"},"stringData":{"password":"hardening-e2e"}}"#;
    let request = format!(
        "POST /api/v1/namespaces/default/secrets HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default(),
        body.len(),
        body
    );
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    assert!(
        resp.starts_with("HTTP/1.1 201"),
        "create secret failed: {resp}"
    );
}

const CRITICAL: &[&str] = &[
    "hardening.network.api-exposure",
    "hardening.auth.anonymous-requests",
    "hardening.auth.rbac",
    "hardening.files.data-dir-permissions",
    "hardening.files.pki-key-permissions",
    "hardening.encryption.secrets-at-rest",
];

#[test]
fn default_local_install_fails_critical_rules() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let init = Command::new(tachyk_bin())
        .args(["cert", "init", "--out"])
        .arg(data.join("pki"))
        .output()
        .unwrap();
    assert!(init.status.success());
    let server = start(&data, tmp.path(), &[]);
    create_secret(server.k8s_port, None);

    let out = doctor(&data, tmp.path(), &["--format", "json"]);
    assert_eq!(out.status.code(), Some(1), "default install must exit 1");
    let r = report(&out);
    assert_eq!(r["profile"], "hardening");
    assert!(r["inspected"]["serve_pid"].is_number(), "{r}");
    for id in [
        "hardening.auth.anonymous-requests",
        "hardening.auth.rbac",
        "hardening.files.data-dir-permissions",
        "hardening.audit.enabled",
    ] {
        assert_eq!(
            status(&r, id),
            "fail",
            "{id} should fail on a default install: {}",
            finding(&r, id)
        );
    }
    assert_eq!(status(&r, "hardening.files.pki-key-permissions"), "pass");
    assert_eq!(status(&r, "hardening.files.pki-cert-permissions"), "pass");
    assert_eq!(
        status(&r, "hardening.encryption.secrets-at-rest"),
        "pass",
        "secrets encryption at rest is enabled by default: {}",
        finding(&r, "hardening.encryption.secrets-at-rest")
    );
    assert!(r["summary"]["critical_fail"].as_u64().unwrap() >= 3);
    let anon = finding(&r, "hardening.auth.anonymous-requests");
    assert!(anon["evidence"].as_str().unwrap().contains("HTTP 200"));
    assert_eq!(anon["cis"][0]["id"], "1.2.1");
}

#[test]
fn hardened_local_install_passes_critical_rules() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let pki = data.join("pki");
    fs::create_dir_all(&pki).unwrap();
    let init = Command::new(tachyk_bin())
        .args(["cert", "init", "--out"])
        .arg(&pki)
        .output()
        .unwrap();
    assert!(init.status.success());
    chmod(&data, 0o700);
    chmod(&pki, 0o700);
    for key in ["ca.key", "server.key", "admin.key", "viewer.key"] {
        chmod(&pki.join(key), 0o600);
    }
    let kek = tmp.path().join("kek.key");
    let keygen = Command::new(tachyk_bin())
        .args(["secrets", "keygen", "--out"])
        .arg(&kek)
        .output()
        .unwrap();
    assert!(keygen.status.success());
    let audit = tmp.path().join("audit.jsonl");
    let server = start(
        &data,
        tmp.path(),
        &[
            "--rbac",
            "--k8s-token",
            "hardening-e2e-token=admin",
            "--secrets-encryption-key-file",
            kek.to_str().unwrap(),
            "--audit-log",
            audit.to_str().unwrap(),
            "--seccomp",
            "--landlock",
            "--no-dumpable",
        ],
    );
    create_secret(server.k8s_port, Some("hardening-e2e-token"));

    let out = doctor(&data, tmp.path(), &["--format", "json"]);
    let r = report(&out);
    for id in CRITICAL {
        assert_eq!(
            status(&r, id),
            "pass",
            "{id} should pass on a hardened install: {}",
            finding(&r, id)
        );
    }
    for id in [
        "hardening.auth.remote-user-header",
        "hardening.audit.enabled",
        "hardening.files.encryption-key-permissions",
        "hardening.encryption.providers",
    ] {
        assert_eq!(status(&r, id), "pass", "{id}: {}", finding(&r, id));
    }
    assert_eq!(r["summary"]["fail"], 0, "{r}");
    assert_eq!(r["summary"]["critical_fail"], 0);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(r["healthy"], true);
    let enc = finding(&r, "hardening.encryption.secrets-at-rest")["evidence"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(enc.contains("with encryption envelope: 1"), "{enc}");

    // Warnings do not fail by default, but --fail-on warn turns them into exit code 2.
    let warn = doctor(&data, tmp.path(), &["--fail-on", "warn"]);
    if r["summary"]["warn"].as_u64().unwrap() > 0 {
        assert_eq!(warn.status.code(), Some(2));
    }
    let none = doctor(&data, tmp.path(), &["--fail-on", "none"]);
    assert_eq!(none.status.code(), Some(0));

    // The static token never appears in any output format.
    for format in ["text", "json", "sarif"] {
        let o = doctor(&data, tmp.path(), &["--format", format]);
        let text = String::from_utf8_lossy(&o.stdout);
        assert!(
            !text.contains("hardening-e2e-token"),
            "token leaked in {format} output"
        );
        assert!(!text.contains("==="), "banner decoration in output");
    }
    let sarif = report(&doctor(&data, tmp.path(), &["--format", "sarif"]));
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), r["findings"].as_array().unwrap().len());

    let text = doctor(&data, tmp.path(), &[]);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("profile hardening"));
    assert!(text.contains("tachyk equivalent"));
}

#[test]
fn weakened_hardened_install_fails_again() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    let pki = data.join("pki");
    fs::create_dir_all(&pki).unwrap();
    assert!(
        Command::new(tachyk_bin())
            .args(["cert", "init", "--out"])
            .arg(&pki)
            .output()
            .unwrap()
            .status
            .success()
    );
    chmod(&data, 0o700);
    for key in ["ca.key", "server.key", "admin.key", "viewer.key"] {
        chmod(&pki.join(key), 0o600);
    }
    // RBAC enabled but no tokens or OIDC: client-supplied identity headers are trusted.
    let _server = start(&data, tmp.path(), &["--rbac"]);
    chmod(&pki.join("ca.key"), 0o644);
    let out = doctor(&data, tmp.path(), &["--format", "json"]);
    assert_eq!(out.status.code(), Some(1));
    let r = report(&out);
    assert_eq!(status(&r, "hardening.auth.rbac"), "pass");
    assert_eq!(status(&r, "hardening.auth.remote-user-header"), "fail");
    assert_eq!(status(&r, "hardening.files.pki-key-permissions"), "fail");
}

#[test]
fn profile_argument_validation() {
    let run = |args: &[&str]| {
        Command::new(tachyk_bin())
            .args(args)
            .env_remove("TACHYK_DATA_DIR")
            .output()
            .unwrap()
    };
    let unknown = run(&["doctor", "--profile", "pci"]);
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown --profile"));
    let sarif_default = run(&["doctor", "--format", "sarif"]);
    assert!(!sarif_default.status.success());
    let bad_fail_on = run(&["doctor", "--profile", "hardening", "--fail-on", "sometimes"]);
    assert!(!bad_fail_on.status.success());
    let lonely = run(&["doctor", "--fail-on", "warn"]);
    assert!(!lonely.status.success(), "--fail-on requires --profile");
    let conflict = run(&["doctor", "--profile", "hardening", "--baseline", "x.json"]);
    assert!(!conflict.status.success());
}

#[test]
fn insecure_plaintext_secrets_fails_doctor_check() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let server = start(&data, tmp.path(), &["--insecure-plaintext-secrets"]);
    create_secret(server.k8s_port, None);
    let out = doctor(&data, tmp.path(), &["--format", "json"]);
    assert_eq!(out.status.code(), Some(1));
    let r = report(&out);
    assert_eq!(
        status(&r, "hardening.encryption.secrets-at-rest"),
        "fail",
        "explicit --insecure-plaintext-secrets must fail doctor: {}",
        finding(&r, "hardening.encryption.secrets-at-rest")
    );
}
