//! Real `tachyk serve` processes forming a 3-node Raft cluster with `--raft-mtls`.

use std::fs;
use std::future::Future;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tachyk_api::{Client, Endpoint};
use tachyk_security::build_client_tls_config;
use tempfile::TempDir;

// Slow CI runners can take much longer than a local machine to start servers
// and complete TLS handshakes. Polling returns as soon as the condition holds.
const WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

fn free_ports() -> [u16; 6] {
    // Keep every listener open until all ports are allocated so they are distinct.
    let listeners: Vec<TcpListener> = (0..6)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    std::array::from_fn(|i| listeners[i].local_addr().unwrap().port())
}

fn cluster_logs(nodes: &[Node]) -> String {
    nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            format!(
                "node {}: {}",
                i + 1,
                fs::read_to_string(&n.log).unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

async fn wait_for<T, F, Fut>(nodes: &mut [Node], description: &str, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = Instant::now() + WAIT_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if !remaining.is_zero()
            && let Ok(Some(value)) =
                tokio::time::timeout(remaining.min(ATTEMPT_TIMEOUT), probe()).await
        {
            return value;
        }
        for (i, node) in nodes.iter_mut().enumerate() {
            if let Some(status) = node.child.try_wait().unwrap() {
                panic!(
                    "node {} exited with {status} while waiting until {description}; logs:\n{}",
                    i + 1,
                    cluster_logs(nodes)
                );
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!(
                "timed out after {:?} waiting until {description}; logs:\n{}",
                WAIT_TIMEOUT,
                cluster_logs(nodes)
            );
        }
        tokio::time::sleep(POLL_INTERVAL.min(remaining)).await;
    }
}

struct Node {
    child: Child,
    log: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_node(
    bin: &str,
    data: &Path,
    log: PathBuf,
    api_port: u16,
    raft_port: u16,
    node_id: u64,
    peers: &str,
    certs: &Path,
    raft_mtls: bool,
) -> Node {
    let out = fs::File::create(&log).unwrap();
    let err = out.try_clone().unwrap();
    let mut cmd = Command::new(bin);
    cmd.args([
        "--data-dir",
        data.to_str().unwrap(),
        "--tls-cert",
        certs.join("server.crt").to_str().unwrap(),
        "--tls-key",
        certs.join("server.key").to_str().unwrap(),
        "--tls-ca",
        certs.join("ca.crt").to_str().unwrap(),
        "serve",
        "--listen",
        &format!("127.0.0.1:{api_port}"),
        "--tls-client-ca",
        certs.join("ca.crt").to_str().unwrap(),
        "--node-id",
        &node_id.to_string(),
        "--raft-addr",
        &format!("127.0.0.1:{raft_port}"),
        "--peers",
        peers,
        "--ktls",
        "auto",
    ]);
    if raft_mtls {
        cmd.arg("--raft-mtls");
    }
    let child = cmd
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .unwrap();
    Node { child, log }
}

#[test]
fn three_node_serve_raft_mtls_elects_leader_and_replicates() {
    let bin = env!("CARGO_BIN_EXE_tachyk");
    let cert_dir = TempDir::new().unwrap();
    let init = Command::new(bin)
        .args(["cert", "init", "--out", cert_dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "cert init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let dirs = [
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
    ];
    let [a1, a2, a3, r1, r2, r3] = free_ports();
    let api_ports = [a1, a2, a3];
    let raft_ports = [r1, r2, r3];
    let peers = format!(
        "1=127.0.0.1:{},2=127.0.0.1:{},3=127.0.0.1:{}",
        raft_ports[0], raft_ports[1], raft_ports[2]
    );

    let mut nodes = Vec::new();
    for i in 0..3 {
        nodes.push(spawn_node(
            bin,
            dirs[i].path(),
            dirs[i].path().join("serve.log"),
            api_ports[i],
            raft_ports[i],
            (i + 1) as u64,
            &peers,
            cert_dir.path(),
            true,
        ));
    }

    let client_tls = build_client_tls_config(
        &cert_dir.path().join("ca.crt"),
        &cert_dir.path().join("admin.crt"),
        &cert_dir.path().join("admin.key"),
    )
    .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let eps: Vec<Endpoint> = api_ports
        .iter()
        .map(|p| Endpoint::Tcp(format!("127.0.0.1:{p}").parse().unwrap()))
        .collect();

    rt.block_on(async {
        // Do not write until every node accepts authenticated TLS API requests.
        for (i, ep) in eps.iter().enumerate() {
            wait_for(
                &mut nodes,
                &format!("node {} API is ready", i + 1),
                || async {
                    let mut cli = Client::connect_tls(ep, Arc::clone(&client_tls), "localhost")
                        .await
                        .ok()?;
                    cli.cluster_status().await.ok()?;
                    Some(())
                },
            )
            .await;
        }

        wait_for(
            &mut nodes,
            "the raft mTLS cluster elects a leader",
            || async {
                for (i, ep) in eps.iter().enumerate() {
                    if let Ok(mut cli) =
                        Client::connect_tls(ep, Arc::clone(&client_tls), "localhost").await
                        && let Ok(st) = cli.cluster_status().await
                        && st.contains("role=leader")
                    {
                        return Some(i);
                    }
                }
                None
            },
        )
        .await;

        // Rediscover the leader on every attempt in case leadership changes.
        wait_for(
            &mut nodes,
            "the leader accepts the durable write",
            || async {
                for ep in &eps {
                    if let Ok(mut cli) =
                        Client::connect_tls(ep, Arc::clone(&client_tls), "localhost").await
                        && let Ok(st) = cli.cluster_status().await
                        && st.contains("role=leader")
                        && cli.put(b"raft/mtls", b"ok", true).await.is_ok()
                    {
                        return Some(());
                    }
                }
                None
            },
        )
        .await;

        for (i, ep) in eps.iter().enumerate() {
            wait_for(
                &mut nodes,
                &format!("node {} replicated the raft mTLS write", i + 1),
                || async {
                    if let Ok(mut cli) =
                        Client::connect_tls(ep, Arc::clone(&client_tls), "localhost").await
                        && let Ok(Some(v)) = cli.get(b"raft/mtls").await
                        && v.value.as_ref() == b"ok"
                    {
                        Some(())
                    } else {
                        None
                    }
                },
            )
            .await;
        }
    });

    // A plaintext membership RPC must not be accepted by an mTLS Raft listener.
    let plain = Command::new(bin)
        .args([
            "join",
            "--peer",
            &format!("127.0.0.1:{}", raft_ports[0]),
            "--node-id",
            "4",
        ])
        .output()
        .unwrap();
    assert!(
        !plain.status.success(),
        "plaintext join unexpectedly succeeded against raft mTLS: {}",
        String::from_utf8_lossy(&plain.stdout)
    );

    let mtls_join = Command::new(bin)
        .args([
            "--tls-ca",
            cert_dir.path().join("ca.crt").to_str().unwrap(),
            "--tls-cert",
            cert_dir.path().join("admin.crt").to_str().unwrap(),
            "--tls-key",
            cert_dir.path().join("admin.key").to_str().unwrap(),
            "join",
            "--peer",
            &format!("127.0.0.1:{}", raft_ports[0]),
            "--node-id",
            "4",
            "--raft-mtls",
        ])
        .output()
        .unwrap();
    assert!(
        mtls_join.status.success(),
        "mTLS join failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mtls_join.stdout),
        String::from_utf8_lossy(&mtls_join.stderr)
    );

    let logs: String = nodes
        .iter()
        .map(|n| fs::read_to_string(&n.log).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        logs.contains("ktls="),
        "serve startup log should report the effective kTLS mode: {logs}"
    );
}
