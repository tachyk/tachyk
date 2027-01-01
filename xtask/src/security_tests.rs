//! Security regression and CI isolation gate (`cargo xtask security-tests`).
//!
//! Runs deterministic workflow runner-isolation checks, in-process Rust attack
//! regression tests, and live `tachyk serve` authentication / log-redaction
//! checks. Checks targeting fixes that are still in flight can run in
//! report-only mode until the corresponding hardening PR merges; pass
//! `--strict` to make every check blocking.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct CheckOutcome {
    name: &'static str,
    blocking: bool,
    passed: bool,
    detail: String,
}

/// Writes a static token file readable only by its owner (required by --k8s-token-file).
fn write_token_file(path: &Path, content: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

fn free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?
        .port();
    Ok(port)
}

fn raw_http_get(port: u16, path: &str, headers: &[(&str, &str)]) -> Result<u16, String> {
    let mut stream = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_secs(3),
    )
    .map_err(|e| format!("connect: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();

    let mut req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;

    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).map_err(|e| format!("read: {e}"))?;
    let head = String::from_utf8_lossy(&buf[..n]);
    head.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("non-HTTP response (likely TLS or closed): {head:?}"))
}

fn check_workflow_runner_isolation(root: &Path) -> Result<String, String> {
    let wf_dir = root.join(".github/workflows");
    let entries = fs::read_dir(&wf_dir).map_err(|e| format!("read workflows: {e}"))?;
    let mut checked = 0usize;
    let mut violations = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "yml" && ext != "yaml" {
            continue;
        }
        checked += 1;
        let text =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let fname = path.file_name().unwrap_or_default().to_string_lossy();

        let has_pr_trigger = text.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with('#')
                && (trimmed.starts_with("pull_request:")
                    || trimmed == "pull_request"
                    || trimmed.starts_with("pull_request_target:")
                    || trimmed == "pull_request_target")
        });

        let lines: Vec<&str> = text.lines().collect();
        let is_job = |l: &&str| {
            l.starts_with("  ")
                && !l.starts_with("   ")
                && !l.trim_start().starts_with('#')
                && l.trim_end().ends_with(':')
        };
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            let runner_setting = trimmed.starts_with("runs-on:")
                || trimmed.starts_with("runner:")
                || trimmed.starts_with("- runner:");
            if runner_setting
                && (trimmed.contains("ubuntu")
                    || trimmed.contains("windows")
                    || trimmed.contains("macos"))
            {
                let job_start = lines[..idx].iter().rposition(is_job).unwrap_or(0);
                let mac_release = fname == "release.yml"
                    && lines
                        .get(job_start)
                        .is_some_and(|l| l.trim() == "build-macos:")
                    && trimmed == "runs-on: macos-latest";
                if !mac_release {
                    violations.push(format!(
                        "{fname}:{} -> GitHub-hosted runner is not allowed: {trimmed}",
                        idx + 1
                    ));
                }
                continue;
            }
            if !has_pr_trigger
                || !trimmed.starts_with("runs-on:")
                || !trimmed.contains("self-hosted")
            {
                continue;
            }
            let runner = trimmed.split(" #").next().unwrap_or(trimmed).trim();
            let job_start = lines[..idx].iter().rposition(is_job).unwrap_or(0);
            let job_end = lines[idx + 1..]
                .iter()
                .position(is_job)
                .map_or(lines.len(), |p| idx + 1 + p);
            // Normalize only the light ephemeral label, so the light routes must
            // still match the exact approved ephemeral routing expressions.
            let normalized_runner = runner
                .replace(r#""tachyk-ephemeral-light""#, r#""tachyk-ephemeral""#)
                .replace("tachyk-ephemeral-light]", "tachyk-ephemeral]");
            let runner = normalized_runner.as_str();
            let ephemeral_only =
                runner == "runs-on: [self-hosted, Linux, X64, hetzner, tachyk-ephemeral]";
            let routes_pr_to_ephemeral = runner
                == r#"runs-on: ${{ fromJSON((github.event_name == 'pull_request' || github.event_name == 'pull_request_target') && '["self-hosted", "Linux", "X64", "hetzner", "tachyk-ephemeral"]' || '["self-hosted", "Linux", "X64", "hetzner", "tachyk"]') }}"#;
            let trusted_only = lines[job_start..job_end].contains(
                &"    if: github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' || (github.event_name == 'push' && github.ref == 'refs/heads/main')",
            );
            // Exact trusted-main variants used by the upstream CVE workflow.
            // Restricting persistent runners to main is stricter than the standard split.
            let main_only_routing = runner
                == r#"runs-on: ${{ fromJSON(((github.event_name == 'push' || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') && github.ref == 'refs/heads/main') && '["self-hosted", "Linux", "X64", "hetzner", "tachyk"]' || '["self-hosted", "Linux", "X64", "hetzner", "tachyk-ephemeral"]') }}"#;
            let main_only_job = lines[job_start..job_end].contains(&"    if: github.ref == 'refs/heads/main' && (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' || github.event_name == 'push')");
            if !(ephemeral_only
                || routes_pr_to_ephemeral
                || trusted_only
                || main_only_routing
                || main_only_job)
            {
                violations.push(format!("{fname}:{} -> {trimmed}", idx + 1));
            }
        }
    }

    if violations.is_empty() {
        Ok(format!(
            "verified {checked} workflow file(s); no pull_request job can reach self-hosted runners"
        ))
    } else {
        Err(format!(
            "self-hosted runner reachable from pull_request: {}",
            violations.join("; ")
        ))
    }
}

fn run_compat_test(root: &Path, test_name: &str, ignored: bool) -> Result<String, String> {
    let mut cmd = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cmd.current_dir(root).args([
        "test",
        "--locked",
        "-p",
        "tachyk-compat",
        "--test",
        "security_regression",
        test_name,
        "--",
        "--exact",
        "--nocapture",
    ]);
    if ignored {
        cmd.arg("--ignored");
    }
    let out = cmd.output().map_err(|e| format!("spawn cargo test: {e}"))?;
    if out.status.success() {
        Ok(format!("{test_name} passed"))
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let snippet = stdout
            .lines()
            .chain(stderr.lines())
            .filter(|l| l.contains("panicked") || l.contains("assertion") || l.contains("must"))
            .take(4)
            .collect::<Vec<_>>()
            .join(" | ");
        Err(if snippet.is_empty() {
            format!("{test_name} failed (exit {:?})", out.status.code())
        } else {
            snippet
        })
    }
}

fn run_cli_test(root: &Path, test_target: &str, test_name: &str) -> Result<String, String> {
    let mut cmd = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cmd.current_dir(root).args([
        "test",
        "--locked",
        "-p",
        "tachyk-cli",
        "--test",
        test_target,
        test_name,
        "--",
        "--exact",
        "--nocapture",
    ]);
    let out = cmd.output().map_err(|e| format!("spawn cargo test: {e}"))?;
    if out.status.success() {
        return Ok(format!("{test_name} passed"));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let snippet = stdout
        .lines()
        .chain(stderr.lines())
        .filter(|l| l.contains("panicked") || l.contains("assertion") || l.contains("case "))
        .take(4)
        .collect::<Vec<_>>()
        .join(" | ");
    Err(if snippet.is_empty() {
        format!("{test_name} failed (exit {:?})", out.status.code())
    } else {
        snippet
    })
}

struct LiveServer {
    child: Child,
    log_path: PathBuf,
    data_dir: PathBuf,
}

impl LiveServer {
    fn spawn(
        bin: &Path,
        extra_args: &[&str],
        k8s_port: u16,
        listen_port: u16,
    ) -> Result<Self, String> {
        let unique = format!("tachyk-sectest-{}-{}", std::process::id(), k8s_port);
        let base = env::temp_dir().join(unique);
        let _ = fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        fs::create_dir_all(&data_dir).map_err(|e| format!("mkdir: {e}"))?;
        let log_path = base.join("serve.log");
        let log_out = fs::File::create(&log_path).map_err(|e| format!("create log: {e}"))?;
        let log_err = log_out.try_clone().map_err(|e| format!("clone log: {e}"))?;

        let listen_arg = format!("127.0.0.1:{listen_port}");
        let k8s_arg = format!("127.0.0.1:{k8s_port}");

        let child = Command::new(bin)
            .args([
                "serve",
                "--data-dir",
                data_dir.to_str().unwrap_or("/tmp"),
                "--listen",
                &listen_arg,
                "--k8s-http",
                &k8s_arg,
            ])
            .args(extra_args)
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("spawn tachyk serve: {e}"))?;

        Ok(Self {
            child,
            log_path,
            data_dir: base,
        })
    }

    fn wait_ready(&mut self, k8s_port: u16, timeout: Duration) -> Result<bool, String> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return Ok(false);
            }
            if TcpStream::connect_timeout(
                &format!("127.0.0.1:{k8s_port}").parse().unwrap(),
                Duration::from_millis(200),
            )
            .is_ok()
            {
                std::thread::sleep(Duration::from_millis(150));
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(false)
    }

    fn read_logs(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.data_dir);
    }
}

fn ensure_tachyk_binary(root: &Path) -> Result<PathBuf, String> {
    let bin = root.join("target/debug/tachyk");
    if bin.is_file() {
        return Ok(bin);
    }
    let status = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .current_dir(root)
        .args(["build", "--locked", "-p", "tachyk-cli", "--bin", "tachyk"])
        .status()
        .map_err(|e| format!("cargo build tachyk-cli: {e}"))?;
    if !status.success() {
        return Err("failed to build tachyk binary".into());
    }
    Ok(bin)
}

pub fn run(root: &Path, args: &[String]) -> bool {
    let _strict = args.iter().any(|a| a == "--strict");
    let mut outcomes: Vec<CheckOutcome> = Vec::new();

    // 1. Workflow runner isolation (BLOCKING)
    let iso = check_workflow_runner_isolation(root);
    outcomes.push(CheckOutcome {
        name: "workflow-runner-isolation",
        blocking: true,
        passed: iso.is_ok(),
        detail: iso.unwrap_or_else(|e| e),
    });

    // 2. In-process spoofed X-Remote-User rejection (BLOCKING)
    let r_spoof = run_compat_test(root, "spoofed_remote_user_headers_rejected", false);
    outcomes.push(CheckOutcome {
        name: "spoofed-remote-user-headers",
        blocking: true,
        passed: r_spoof.is_ok(),
        detail: r_spoof.unwrap_or_else(|e| e),
    });

    // 3 & 4. Live tachyk serve --rbac --k8s-token:
    //    - rejects spoofed X-Remote-User without bearer token (BLOCKING)
    //    - does not print bearer token canary to stdout/stderr (pending k8s-auth PR)
    match ensure_tachyk_binary(root) {
        Err(e) => {
            outcomes.push(CheckOutcome {
                name: "live-tachyk-binary",
                blocking: true,
                passed: false,
                detail: e,
            });
        }
        Ok(bin) => {
            let canary = "tachyk-sec-canary-9f8e7d6c5b4a";
            let token_file = env::temp_dir().join(format!(
                "tachyk-sectest-tokens-{}-{}",
                std::process::id(),
                canary.len()
            ));
            write_token_file(&token_file, &format!("{canary}=admin\n")).expect("write token file");
            let token_file_arg = token_file.to_string_lossy().into_owned();
            if let (Ok(p_listen), Ok(p_k8s)) = (free_port(), free_port()) {
                match LiveServer::spawn(
                    &bin,
                    &[
                        "--insecure-cleartext-http",
                        "--rbac",
                        "--k8s-token-file",
                        &token_file_arg,
                    ],
                    p_k8s,
                    p_listen,
                ) {
                    Ok(mut srv) => {
                        let ready = srv
                            .wait_ready(p_k8s, Duration::from_secs(10))
                            .unwrap_or(false);
                        let spoof_res = if !ready {
                            Err("tachyk serve --rbac --k8s-token did not start".into())
                        } else {
                            match raw_http_get(
                                p_k8s,
                                "/api/v1/namespaces",
                                &[
                                    ("X-Remote-User", "admin"),
                                    ("X-Remote-Group", "system:masters"),
                                ],
                            ) {
                                Ok(401 | 403) => Ok("rejected spoofed headers with 401/403".into()),
                                Ok(code) => Err(format!("expected 401/403, got HTTP {code}")),
                                Err(_) => {
                                    Ok("rejected plaintext/unauthenticated connection".into())
                                }
                            }
                        };
                        outcomes.push(CheckOutcome {
                            name: "live-rbac-token-rejects-spoofed-headers",
                            blocking: true,
                            passed: spoof_res.is_ok(),
                            detail: spoof_res.unwrap_or_else(|e| e),
                        });

                        let logs = srv.read_logs();
                        let leaked = logs.contains(canary);
                        outcomes.push(CheckOutcome {
                            name: "live-no-bearer-token-in-logs",
                            blocking: true,
                            passed: !leaked,
                            detail: if leaked {
                                "bearer token canary appeared in startup logs".into()
                            } else {
                                "no bearer token appeared in startup logs".into()
                            },
                        });
                    }
                    Err(e) => {
                        outcomes.push(CheckOutcome {
                            name: "live-rbac-token-rejects-spoofed-headers",
                            blocking: true,
                            passed: false,
                            detail: e,
                        });
                    }
                }
            }

            // 5. Live tachyk serve --k8s-http default must NOT serve unauthenticated cleartext HTTP 200
            if let (Ok(p_listen), Ok(p_k8s)) = (free_port(), free_port()) {
                match LiveServer::spawn(&bin, &[], p_k8s, p_listen) {
                    Ok(mut srv) => {
                        let ready = srv
                            .wait_ready(p_k8s, Duration::from_secs(6))
                            .unwrap_or(false);
                        let res = if !ready {
                            Ok(
                                "refused insecure unauthenticated cleartext startup by default"
                                    .into(),
                            )
                        } else {
                            match raw_http_get(p_k8s, "/api/v1/namespaces", &[]) {
                                Ok(401 | 403) => {
                                    Ok("rejected unauthenticated request with 401/403".into())
                                }
                                Ok(code) => Err(format!(
                                    "served unauthenticated cleartext HTTP {code} on /api/v1/namespaces by default"
                                )),
                                Err(_) => {
                                    Ok("refused plaintext HTTP (TLS required by default)".into())
                                }
                            }
                        };
                        outcomes.push(CheckOutcome {
                            name: "live-k8s-http-no-unauth-cleartext-default",
                            blocking: true,
                            passed: res.is_ok(),
                            detail: res.unwrap_or_else(|e| e),
                        });
                    }
                    Err(e) => {
                        outcomes.push(CheckOutcome {
                            name: "live-k8s-http-no-unauth-cleartext-default",
                            blocking: true,
                            passed: false,
                            detail: e,
                        });
                    }
                }
            }

            // 6. Live tachyk serve --rbac without --k8s-token / OIDC must reject spoofed X-Remote-User
            if let (Ok(p_listen), Ok(p_k8s)) = (free_port(), free_port()) {
                match LiveServer::spawn(
                    &bin,
                    &["--insecure-cleartext-http", "--rbac"],
                    p_k8s,
                    p_listen,
                ) {
                    Ok(mut srv) => {
                        let ready = srv
                            .wait_ready(p_k8s, Duration::from_secs(6))
                            .unwrap_or(false);
                        let res = if !ready {
                            Ok("refused startup without configured authenticator".into())
                        } else {
                            match raw_http_get(
                                p_k8s,
                                "/api/v1/namespaces",
                                &[
                                    ("X-Remote-User", "admin"),
                                    ("X-Remote-Group", "system:masters"),
                                ],
                            ) {
                                Ok(401 | 403) => {
                                    Ok("rejected spoofed X-Remote-User with 401/403".into())
                                }
                                Ok(code) => Err(format!(
                                    "accepted spoofed X-Remote-User/X-Remote-Group with HTTP {code}"
                                )),
                                Err(_) => Ok("refused plaintext HTTP (TLS required)".into()),
                            }
                        };
                        outcomes.push(CheckOutcome {
                            name: "live-rbac-without-token-rejects-spoofed-headers",
                            blocking: true,
                            passed: res.is_ok(),
                            detail: res.unwrap_or_else(|e| e),
                        });
                    }
                    Err(e) => {
                        outcomes.push(CheckOutcome {
                            name: "live-rbac-without-token-rejects-spoofed-headers",
                            blocking: true,
                            passed: false,
                            detail: e,
                        });
                    }
                }
            }
        }
    }

    // 7. Cell privileged pod mirroring (pending Cell PR #176)
    let r_pod = run_compat_test(root, "cell_privileged_pod_rejected_or_sanitized", false);
    outcomes.push(CheckOutcome {
        name: "cell-privileged-pod-sanitized",
        blocking: true,
        passed: r_pod.is_ok(),
        detail: r_pod.unwrap_or_else(|e| e),
    });

    // 8. Cell API without client cert (pending Cell PR #176)
    let r_mtls = run_compat_test(root, "cell_api_without_client_cert_rejected", false);
    outcomes.push(CheckOutcome {
        name: "cell-api-requires-mtls",
        blocking: true,
        passed: r_mtls.is_ok(),
        detail: r_mtls.unwrap_or_else(|e| e),
    });

    // 9. Kubernetes HTTPS listener with optional client certificates (BLOCKING):
    //    no anonymous access, untrusted or expired client certificates rejected at
    //    the handshake, RBAC enforced for certificates and bearer tokens, TLS 1.2
    //    and plaintext refused, spoofed identity headers rejected, native API
    //    listener still requires a client certificate.
    let r_k8s_tls = run_cli_test(
        root,
        "k8s_http_optional_mtls_attack",
        "k8s_https_optional_client_cert_attack_regressions",
    );
    outcomes.push(CheckOutcome {
        name: "k8s-https-optional-client-cert-attack-regressions",
        blocking: true,
        passed: r_k8s_tls.is_ok(),
        detail: r_k8s_tls.unwrap_or_else(|e| e),
    });

    let mut blocking_failures = 0usize;
    let mut report_only_failures = 0usize;

    for o in &outcomes {
        let status = if o.passed {
            "PASS"
        } else if o.blocking {
            blocking_failures += 1;
            "FAIL (blocking)"
        } else {
            report_only_failures += 1;
            "WARN (report-only, pending P0 fix)"
        };
        println!("security-tests: [{status}] {}: {}", o.name, o.detail);
    }

    println!(
        "security-tests: {} passed, {} blocking failure(s), {} report-only finding(s)",
        outcomes.iter().filter(|o| o.passed).count(),
        blocking_failures,
        report_only_failures
    );

    blocking_failures == 0
}

#[cfg(test)]
mod runner_isolation_tests {
    use super::*;

    #[test]
    fn upstream_cve_workflow_runner_isolation_fails_closed() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let workflow =
            fs::read_to_string(root.join(".github/workflows/upstream-cve-check.yml")).unwrap();
        let dir = env::temp_dir().join(format!("tachyk-runner-isolation-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        let file = dir.join(".github/workflows/upstream-cve-check.yml");
        let check = |text: &str| {
            fs::write(&file, text).unwrap();
            check_workflow_runner_isolation(&dir)
        };

        assert!(check(&workflow).is_ok());

        let offline = workflow
            .lines()
            .find(|l| l.contains("(github.event_name == 'push' ||"))
            .unwrap();
        let unsafe_offline = offline.replace(
            "github.event_name == 'push' ||",
            "github.event_name == 'pull_request' ||",
        );
        assert_ne!(offline, unsafe_offline);
        assert!(check(&workflow.replace(offline, &unsafe_offline)).is_err());

        let daily = workflow
            .lines()
            .find(|l| l.starts_with("    if: github.ref == 'refs/heads/main'"))
            .unwrap();
        assert!(
            check(&workflow.replace(
                daily,
                &format!("{daily} || github.event_name == 'pull_request'")
            ))
            .is_err()
        );
        assert!(check(&workflow.replace(daily, "")).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }
}
