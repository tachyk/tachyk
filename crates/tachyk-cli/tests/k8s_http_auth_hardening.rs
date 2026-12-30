//! Security hardening integration tests for `tachyk serve --k8s-http`.
//!
//! Verifies:
//! 1. `--k8s-http` refuses to start without TLS + RBAC unless `--insecure-cleartext-http` is set.
//! 2. `--k8s-trust-proxy-headers` is rejected without `--tls-cert`, `--tls-key`, and `--tls-client-ca`.
//! 3. `trust_remote_user` defaults to `false` even when `--rbac` is enabled without static tokens
//!    or OIDC (spoofed `X-Remote-User` / `X-Remote-Group` headers receive 401 Unauthorized).
//! 4. Static bearer tokens are never logged to stdout or stderr at startup.
//! 5. `--k8s-http` with TLS + mTLS client CA + `--rbac` starts cleanly without `--insecure-cleartext-http`.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn tachyk_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tachyk"))
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn k8s_http_refuses_cleartext_unauthenticated_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "serve",
            "--listen",
            &format!("127.0.0.1:{}", free_port()),
            "--k8s-http",
            &format!("127.0.0.1:{}", free_port()),
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "must refuse cleartext --k8s-http by default"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--insecure-cleartext-http"),
        "expected actionable error mentioning --insecure-cleartext-http, got: {stderr}"
    );
}

#[test]
fn k8s_http_refuses_rbac_without_tls_unless_opt_in() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "serve",
            "--listen",
            &format!("127.0.0.1:{}", free_port()),
            "--k8s-http",
            &format!("127.0.0.1:{}", free_port()),
            "--rbac",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "must refuse cleartext --k8s-http with --rbac without TLS"
    );
}

#[test]
fn k8s_trust_proxy_headers_requires_tls_client_ca() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            tmp.path().to_str().unwrap(),
            "serve",
            "--listen",
            &format!("127.0.0.1:{}", free_port()),
            "--k8s-http",
            &format!("127.0.0.1:{}", free_port()),
            "--rbac",
            "--k8s-trust-proxy-headers",
            "--insecure-cleartext-http",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "--k8s-trust-proxy-headers must fail without --tls-client-ca"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--tls-client-ca"),
        "expected error mentioning --tls-client-ca, got: {stderr}"
    );
}

#[tokio::test]
async fn rbac_without_tokens_rejects_spoofed_x_remote_user_and_redacts_tokens() {
    let tmp = tempfile::tempdir().unwrap();
    let listen_port = free_port();
    let k8s_port = free_port();
    let log_path = tmp.path().join("serve.log");
    let log_file = std::fs::File::create(&log_path).unwrap();

    // Case A: --rbac WITHOUT tokens/OIDC must NOT trust X-Remote-User headers.
    let child = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            tmp.path().join("d1").to_str().unwrap(),
            "serve",
            "--listen",
            &format!("127.0.0.1:{listen_port}"),
            "--k8s-http",
            &format!("127.0.0.1:{k8s_port}"),
            "--rbac",
            "--insecure-cleartext-http",
        ])
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file))
        .spawn()
        .unwrap();
    let _guard = ChildGuard(child);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let base = format!("http://127.0.0.1:{k8s_port}");
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if client.get(format!("{base}/healthz")).send().await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let spoofed = client
        .get(format!("{base}/api/v1/namespaces"))
        .header("X-Remote-User", "admin")
        .header("X-Remote-Group", "system:masters")
        .send()
        .await
        .unwrap();
    assert_eq!(
        spoofed.status().as_u16(),
        401,
        "spoofed X-Remote-User header must be rejected with 401 by default"
    );
    drop(_guard);

    // Case B: static bearer token must NEVER appear in stdout/stderr logs.
    let secret_tok = "tok-never-log-this-secret-987654321";
    let listen_port2 = free_port();
    let k8s_port2 = free_port();
    let log_path2 = tmp.path().join("serve2.log");
    let log_file2 = std::fs::File::create(&log_path2).unwrap();
    let child2 = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            tmp.path().join("d2").to_str().unwrap(),
            "serve",
            "--listen",
            &format!("127.0.0.1:{listen_port2}"),
            "--k8s-http",
            &format!("127.0.0.1:{k8s_port2}"),
            "--rbac",
            "--k8s-token",
            &format!("{secret_tok}=admin"),
            "--insecure-cleartext-http",
        ])
        .stdout(Stdio::from(log_file2.try_clone().unwrap()))
        .stderr(Stdio::from(log_file2))
        .spawn()
        .unwrap();
    let _guard2 = ChildGuard(child2);

    let base2 = format!("http://127.0.0.1:{k8s_port2}");
    let deadline2 = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline2 {
        if client.get(format!("{base2}/healthz")).send().await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let ok_resp = client
        .get(format!("{base2}/api/v1/namespaces"))
        .header("Authorization", format!("Bearer {secret_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status().as_u16(), 200);

    let log_contents = std::fs::read_to_string(&log_path2).unwrap();
    assert!(
        !log_contents.contains(secret_tok),
        "static bearer token must NEVER be logged to stdout/stderr: {log_contents}"
    );
}

#[tokio::test]
async fn k8s_http_with_tls_and_rbac_starts_without_insecure_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let pki_dir = tmp.path().join("pki");
    std::fs::create_dir_all(&pki_dir).unwrap();
    tachyk_security::init_cluster_certs(&pki_dir).unwrap();

    let listen_port = free_port();
    let k8s_port = free_port();
    let child = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            tmp.path().join("data").to_str().unwrap(),
            "--tls-cert",
            pki_dir.join("server.crt").to_str().unwrap(),
            "--tls-key",
            pki_dir.join("server.key").to_str().unwrap(),
            "serve",
            "--listen",
            &format!("127.0.0.1:{listen_port}"),
            "--k8s-http",
            &format!("127.0.0.1:{k8s_port}"),
            "--tls-client-ca",
            pki_dir.join("ca.crt").to_str().unwrap(),
            "--rbac",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = ChildGuard(child);

    let ca_pem = std::fs::read(pki_dir.join("ca.crt")).unwrap();
    let mut id_pem = std::fs::read(pki_dir.join("admin.crt")).unwrap();
    id_pem.extend_from_slice(&std::fs::read(pki_dir.join("admin.key")).unwrap());
    let https_client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem).unwrap())
        .identity(reqwest::Identity::from_pem(&id_pem).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let base = format!("https://127.0.0.1:{k8s_port}");
    let mut got_ok = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(resp) = https_client
            .get(format!("{base}/api/v1/namespaces"))
            .send()
            .await
            && resp.status().as_u16() == 200
        {
            got_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        got_ok,
        "TLS + RBAC --k8s-http must start cleanly and accept mTLS admin requests without --insecure-cleartext-http"
    );
}
