//! Security hardening integration tests for `tachyk serve --k8s-http`.
//!
//! Verifies:
//! 1. `--k8s-http` refuses to start without TLS + RBAC unless `--insecure-cleartext-http` is set.
//! 2. `--k8s-trust-proxy-headers` is rejected without `--tls-cert`, `--tls-key`, and `--tls-client-ca`.
//! 3. `trust_remote_user` defaults to `false` even when `--rbac` is enabled without static tokens
//!    or OIDC (spoofed `X-Remote-User` / `X-Remote-Group` headers receive 401 Unauthorized).
//! 4. Static bearer tokens are never logged to stdout or stderr at startup.
//! 5. `--k8s-http` with TLS + mTLS client CA + `--rbac` starts cleanly without `--insecure-cleartext-http`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const READINESS_TIMEOUT: Duration = Duration::from_secs(15);
const TEST_TOKEN: &str = "tok-never-log-this-secret-987654321";

fn tachyk_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tachyk"))
}

struct Server {
    child: Child,
    log_path: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    /// Starts a server on ports that the kernel assigns while the server itself
    /// binds. Unlike reserving and releasing a port beforehand, this leaves no
    /// window in which a parallel test or another process can take the port.
    fn start(data_dir: &Path, log_path: &Path, global: &[&str], extra: &[&str]) -> Self {
        let log = std::fs::File::create(log_path).unwrap();
        let child = Command::new(tachyk_bin())
            .arg("--data-dir")
            .arg(data_dir)
            .args(global)
            .args([
                "serve",
                "--listen",
                "127.0.0.1:0",
                "--k8s-http",
                "127.0.0.1:0",
            ])
            .args(extra)
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        Self {
            child,
            log_path: log_path.to_path_buf(),
        }
    }

    fn fail(&self, reason: &str) -> ! {
        let output = std::fs::read(&self.log_path).unwrap_or_default();
        let output = String::from_utf8_lossy(&output).replace(TEST_TOKEN, "[redacted]");
        panic!("{reason}\ntachyk serve output (stdout and stderr):\n{output}");
    }

    fn assert_running(&mut self) {
        match self.child.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => self.fail(&format!("tachyk serve exited early: {status}")),
            Err(e) => self.fail(&format!("cannot check tachyk serve status: {e}")),
        }
    }

    fn reported_base(&self, scheme: &str) -> Option<String> {
        let output = std::fs::read(&self.log_path).unwrap();
        // Read only complete lines: the server may still be writing the last one.
        let end = output.iter().rposition(|b| *b == b'\n')?;
        let marker = format!("tachyk k8s HTTP(S)/JSON shim listening on {scheme}://");
        String::from_utf8_lossy(&output[..end])
            .lines()
            .find_map(|line| line.strip_prefix(&marker))
            .map(|addr| {
                let addr: SocketAddr = match addr.trim().parse() {
                    Ok(addr) => addr,
                    Err(e) => self.fail(&format!("invalid Kubernetes API address {addr:?}: {e}")),
                };
                if addr.port() == 0 || !addr.ip().is_loopback() {
                    self.fail(&format!("unexpected Kubernetes API address {addr}"));
                }
                format!("{scheme}://{addr}")
            })
    }

    /// Waits until this server reports its bound address and answers on that
    /// address with the expected status. Fails immediately if the server exits.
    async fn wait_ready(
        &mut self,
        client: &reqwest::Client,
        scheme: &str,
        path: &str,
        expected: u16,
        timeout_message: &str,
    ) -> String {
        let deadline = Instant::now() + READINESS_TIMEOUT;
        let mut base = None;
        let mut last = String::from("the server has not reported its Kubernetes API listener");
        loop {
            self.assert_running();
            if base.is_none() {
                base = self.reported_base(scheme);
            }
            if let Some(base) = &base {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if !remaining.is_zero() {
                    match client
                        .get(format!("{base}{path}"))
                        .timeout(remaining.min(Duration::from_secs(5)))
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().as_u16() == expected => {
                            self.assert_running();
                            return base.clone();
                        }
                        Ok(resp) => {
                            last = format!("{base}{path} returned {}", resp.status());
                        }
                        Err(e) => {
                            last = format!("{base}{path} failed: {e}");
                        }
                    }
                }
            }
            if Instant::now() >= deadline {
                self.fail(&format!("{timeout_message}: {last}"));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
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
            "127.0.0.1:0",
            "--k8s-http",
            "127.0.0.1:0",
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
            "127.0.0.1:0",
            "--k8s-http",
            "127.0.0.1:0",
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
            "127.0.0.1:0",
            "--k8s-http",
            "127.0.0.1:0",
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
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Case A: --rbac WITHOUT tokens/OIDC must NOT trust X-Remote-User headers.
    let mut server = Server::start(
        &tmp.path().join("d1"),
        &tmp.path().join("serve.log"),
        &[],
        &["--rbac", "--insecure-cleartext-http"],
    );
    let base = server
        .wait_ready(
            &client,
            "http",
            "/healthz",
            200,
            "RBAC --k8s-http server did not become ready",
        )
        .await;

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
    drop(server);

    // Case B: static bearer token must NEVER appear in stdout/stderr logs.
    let secret_tok = TEST_TOKEN;
    let log_path2 = tmp.path().join("serve2.log");
    let token_file2 = tmp.path().join("k8s-tokens");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&token_file2, format!("{secret_tok}=admin\n")).unwrap();
        std::fs::set_permissions(&token_file2, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut server2 = Server::start(
        &tmp.path().join("d2"),
        &log_path2,
        &[],
        &[
            "--rbac",
            "--k8s-token-file",
            token_file2.to_str().unwrap(),
            "--insecure-cleartext-http",
        ],
    );
    let base2 = server2
        .wait_ready(
            &client,
            "http",
            "/healthz",
            200,
            "token-authenticated --k8s-http server did not become ready",
        )
        .await;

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
        "static bearer token must NEVER be logged to stdout/stderr"
    );
}

#[tokio::test]
async fn k8s_http_with_tls_and_rbac_starts_without_insecure_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let pki_dir = tmp.path().join("pki");
    std::fs::create_dir_all(&pki_dir).unwrap();
    tachyk_security::init_cluster_certs(&pki_dir).unwrap();

    let server_cert = pki_dir.join("server.crt");
    let server_key = pki_dir.join("server.key");
    let ca_cert = pki_dir.join("ca.crt");
    let mut server = Server::start(
        &tmp.path().join("data"),
        &tmp.path().join("serve.log"),
        &[
            "--tls-cert",
            server_cert.to_str().unwrap(),
            "--tls-key",
            server_key.to_str().unwrap(),
        ],
        &["--tls-client-ca", ca_cert.to_str().unwrap(), "--rbac"],
    );

    let ca_pem = std::fs::read(pki_dir.join("ca.crt")).unwrap();
    let mut id_pem = std::fs::read(pki_dir.join("admin.crt")).unwrap();
    id_pem.extend_from_slice(&std::fs::read(pki_dir.join("admin.key")).unwrap());
    let https_client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem).unwrap())
        .identity(reqwest::Identity::from_pem(&id_pem).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    server
        .wait_ready(
            &https_client,
            "https",
            "/api/v1/namespaces",
            200,
            "TLS + RBAC --k8s-http must start cleanly and accept mTLS admin requests without --insecure-cleartext-http",
        )
        .await;
}
