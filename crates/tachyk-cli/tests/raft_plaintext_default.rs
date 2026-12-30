//! Raft peer RPCs refuse plaintext by default on multi-member clusters.

use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn run_serve(args: &[String], wait: Duration) -> (Option<i32>, String) {
    let bin = env!("CARGO_BIN_EXE_tachyk");
    let mut child = Command::new(bin)
        .args(args)
        .env_remove("TACHYK_INSECURE_RAFT_PLAINTEXT")
        .env_remove("TACHYK_RAFT_MTLS")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let mut status = None;
    while start.elapsed() < wait {
        if let Some(st) = child.try_wait().unwrap() {
            status = Some(st.code().unwrap_or(-1));
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let out = child.wait_with_output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (status, text)
}

#[test]
fn multi_member_raft_refuses_plaintext_without_explicit_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let args: Vec<String> = vec![
        "--data-dir".into(),
        dir.path().display().to_string(),
        "serve".into(),
        "--listen".into(),
        format!("127.0.0.1:{}", free_port()),
        "--node-id".into(),
        "1".into(),
        "--raft-addr".into(),
        format!("127.0.0.1:{}", free_port()),
        "--peers".into(),
        format!("2=127.0.0.1:{}", free_port()),
    ];
    let (status, text) = run_serve(&args, Duration::from_secs(20));
    assert!(
        status.is_some_and(|c| c != 0),
        "expected refusal, got {status:?}: {text}"
    );
    assert!(
        text.contains("Raft peer RPCs require mutual TLS"),
        "unexpected output: {text}"
    );
}

#[test]
fn single_node_raft_without_peers_starts_without_tls() {
    let dir = tempfile::tempdir().unwrap();
    let args: Vec<String> = vec![
        "--data-dir".into(),
        dir.path().display().to_string(),
        "serve".into(),
        "--listen".into(),
        format!("127.0.0.1:{}", free_port()),
        "--node-id".into(),
        "1".into(),
        "--raft-addr".into(),
        format!("127.0.0.1:{}", free_port()),
    ];
    let (status, text) = run_serve(&args, Duration::from_secs(6));
    assert!(
        status.is_none(),
        "single node should keep running, exited {status:?}: {text}"
    );
    assert!(
        !text.contains("Raft peer RPCs require mutual TLS"),
        "{text}"
    );
}

#[test]
fn explicit_plaintext_opt_in_starts_with_warning() {
    let dir = tempfile::tempdir().unwrap();
    let args: Vec<String> = vec![
        "--data-dir".into(),
        dir.path().display().to_string(),
        "serve".into(),
        "--listen".into(),
        format!("127.0.0.1:{}", free_port()),
        "--node-id".into(),
        "1".into(),
        "--raft-addr".into(),
        format!("127.0.0.1:{}", free_port()),
        "--peers".into(),
        format!("2=127.0.0.1:{}", free_port()),
        "--insecure-raft-plaintext".into(),
    ];
    let (status, text) = run_serve(&args, Duration::from_secs(6));
    assert!(
        status.is_none(),
        "opt-in should keep running, exited {status:?}: {text}"
    );
    assert!(text.contains("--insecure-raft-plaintext is set"), "{text}");
}
