//! Secrets must never be passed as command-line arguments.
//!
//! Process arguments are readable by every local user through
//! `/proc/<pid>/cmdline`. These tests check that `tachyk serve`,
//! `tachyk join`, `tachyk tenant create`, and `tachyk autoscaler run` reject
//! secret values on the command line by default, load them from a file or an
//! environment variable instead, and that a spawned `tachyk serve` does not
//! expose its static token in `/proc/<pid>/cmdline`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "argv-canary-token-4f1c2b9e7d";

fn tachyk_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tachyk"))
}

fn write_secret(path: &Path, content: &str, mode: u32) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn run(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(tachyk_bin());
    for var in [
        "TACHYK_K8S_TOKENS",
        "TACHYK_K8S_TOKEN",
        "TACHYK_API_TOKEN",
        "TACHYK_JOIN_TOKEN",
    ] {
        cmd.env_remove(var);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run tachyk")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn listening_addr(log: &Path) -> Option<SocketAddr> {
    let text = std::fs::read_to_string(log).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("tachyk k8s HTTP(S)/JSON shim listening on http://"))
        .and_then(|a| a.trim().parse().ok())
}

fn http_status(addr: SocketAddr, bearer: Option<&str>) -> Option<u16> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let auth = bearer
        .map(|b| format!("Authorization: Bearer {b}\r\n"))
        .unwrap_or_default();
    write!(
        stream,
        "GET /api/v1/namespaces HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n"
    )
    .ok()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).ok()?;
    resp.split_whitespace().nth(1)?.parse().ok()
}

/// Starts `tachyk serve` and waits until the Kubernetes shim reports its address.
fn start_serve(
    tmp: &Path,
    data: &str,
    extra: &[&str],
    envs: &[(&str, &str)],
) -> (Server, SocketAddr) {
    let log_path = tmp.join(format!("{data}.log"));
    let log = std::fs::File::create(&log_path).unwrap();
    let mut cmd = Command::new(tachyk_bin());
    cmd.env_remove("TACHYK_K8S_TOKENS");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let child = cmd
        .arg("--data-dir")
        .arg(tmp.join(data))
        .args(["serve", "--listen"])
        .arg(format!(
            "unix://{}",
            tmp.join(format!("{data}.sock")).display()
        ))
        .args([
            "--k8s-http",
            "127.0.0.1:0",
            "--insecure-cleartext-http",
            "--rbac",
        ])
        .args(extra)
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    let server = Server(child);
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(addr) = listening_addr(&log_path) {
            return (server, addr);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "tachyk serve did not start: {}",
        std::fs::read_to_string(&log_path).unwrap_or_default()
    );
}

#[test]
fn serve_rejects_k8s_token_argument_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(
        &[
            "--data-dir",
            tmp.path().join("d").to_str().unwrap(),
            "serve",
            "--k8s-token",
            &format!("{TOKEN}=admin"),
        ],
        &[],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("--k8s-token-file"), "{err}");
    assert!(
        !err.contains(TOKEN),
        "error message must not echo the token"
    );
}

#[test]
fn serve_accepts_k8s_token_argument_only_with_override_and_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("serve.log");
    let log_file = std::fs::File::create(&log).unwrap();
    let mut child = Command::new(tachyk_bin())
        .env_remove("TACHYK_K8S_TOKENS")
        .arg("--data-dir")
        .arg(tmp.path().join("d"))
        .args(["serve", "--listen"])
        .arg(format!("unix://{}", tmp.path().join("s.sock").display()))
        .args([
            "--k8s-http",
            "127.0.0.1:0",
            "--insecure-cleartext-http",
            "--rbac",
            "--k8s-token",
            &format!("{TOKEN}=admin"),
            "--allow-insecure-token-arg",
        ])
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut text = String::new();
    while Instant::now() < deadline {
        text = std::fs::read_to_string(&log).unwrap_or_default();
        if text.contains("shim listening") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(text.contains("shim listening"), "{text}");
    assert!(
        text.contains("WARNING: --k8s-token passes a secret on the command line"),
        "{text}"
    );
    assert!(!text.contains(TOKEN), "warning must not echo the token");
}

#[test]
fn serve_loads_tokens_from_file_and_keeps_them_out_of_proc_cmdline() {
    let tmp = tempfile::tempdir().unwrap();
    let token_file = tmp.path().join("k8s-tokens");
    write_secret(&token_file, &format!("{TOKEN}=admin\r\n"), 0o600);
    let (server, addr) = start_serve(
        tmp.path(),
        "file",
        &["--k8s-token-file", token_file.to_str().unwrap()],
        &[],
    );
    let cmdline = std::fs::read(format!("/proc/{}/cmdline", server.0.id())).unwrap();
    let cmdline = String::from_utf8_lossy(&cmdline).replace('\0', " ");
    assert!(cmdline.contains("--k8s-token-file"), "{cmdline}");
    assert!(
        !cmdline.contains(TOKEN),
        "static token must not appear in /proc/<pid>/cmdline"
    );
    assert_eq!(http_status(addr, Some(TOKEN)), Some(200));
    assert_eq!(http_status(addr, None), Some(401));
}

#[test]
fn serve_loads_tokens_from_environment() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, addr) = start_serve(
        tmp.path(),
        "env",
        &[],
        &[("TACHYK_K8S_TOKENS", &format!("{TOKEN}=admin"))],
    );
    let cmdline = std::fs::read(format!("/proc/{}/cmdline", server.0.id())).unwrap();
    assert!(!String::from_utf8_lossy(&cmdline).contains(TOKEN));
    assert_eq!(http_status(addr, Some(TOKEN)), Some(200));
    assert_eq!(http_status(addr, Some("wrong-token")), Some(401));
}

#[test]
fn serve_refuses_token_file_readable_by_group_or_others() {
    let tmp = tempfile::tempdir().unwrap();
    let token_file = tmp.path().join("k8s-tokens");
    write_secret(&token_file, &format!("{TOKEN}=admin\n"), 0o644);
    let out = run(
        &[
            "--data-dir",
            tmp.path().join("d").to_str().unwrap(),
            "serve",
            "--k8s-token-file",
            token_file.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("group or others"), "{err}");
    assert!(!err.contains(TOKEN));
}

#[test]
fn join_tenant_and_autoscaler_reject_token_arguments_by_default() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing.json");
    let cases: [&[&str]; 3] = [
        &["join", "--url", "127.0.0.1:1", "--token", TOKEN],
        &[
            "tenant",
            "create",
            "argv-test",
            "--cpu",
            "1",
            "--memory",
            "1Gi",
            "--pods",
            "5",
            "--dry-run",
            "--token",
            TOKEN,
        ],
        &[
            "autoscaler",
            "run",
            "--config",
            missing.to_str().unwrap(),
            "--once",
            "--token",
            TOKEN,
        ],
    ];
    for case in cases {
        let out = run(case, &[]);
        assert!(!out.status.success(), "{case:?} must fail");
        let err = stderr(&out);
        assert!(err.contains("--token-file"), "{case:?}: {err}");
        assert!(
            !err.contains(TOKEN),
            "{case:?} error must not echo the token"
        );
    }
}

#[test]
fn tenant_reads_token_from_file_and_rejects_exposed_file() {
    let tmp = tempfile::tempdir().unwrap();
    let token_file = tmp.path().join("tenant-token");
    write_secret(&token_file, &format!("{TOKEN}\n"), 0o600);
    let out = run(
        &[
            "tenant",
            "create",
            "argv-test",
            "--cpu",
            "1",
            "--memory",
            "1Gi",
            "--pods",
            "5",
            "--dry-run",
            "--token-file",
            token_file.to_str().unwrap(),
        ],
        &[],
    );
    assert!(out.status.success(), "{}", stderr(&out));

    write_secret(&token_file, &format!("{TOKEN}\n"), 0o640);
    let out = run(
        &[
            "tenant",
            "create",
            "argv-test",
            "--cpu",
            "1",
            "--memory",
            "1Gi",
            "--pods",
            "5",
            "--dry-run",
            "--token-file",
            token_file.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains("group or others"));
}
