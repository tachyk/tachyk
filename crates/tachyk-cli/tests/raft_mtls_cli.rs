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

// Raft members must know each other's addresses before they start. Select
// those addresses outside the default ephemeral range, so outgoing connections
// do not take them. API listeners use port 0 and report their actual addresses.
fn allocate_raft_ports() -> [u16; 3] {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/test-server-ports.sh");
    // Keep every listener open until all ports are allocated so they are distinct.
    let mut listeners: Vec<TcpListener> = Vec::new();
    for _ in 0..10 {
        let out = Command::new("bash")
            .arg(&script)
            .arg((3 - listeners.len()).to_string())
            .output()
            .expect("run shared test server port allocator");
        assert!(
            out.status.success(),
            "test server port allocation failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        for line in text.lines() {
            let port: u16 = line.parse().expect("test server port");
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
                listeners.push(listener);
            }
        }
        if listeners.len() == 3 {
            return std::array::from_fn(|i| listeners[i].local_addr().unwrap().port());
        }
    }
    panic!("could not reserve three available Raft test ports");
}

fn reported_api_port(log: &str) -> Option<u16> {
    log.lines().find_map(|line| {
        let addr: std::net::SocketAddr = line
            .strip_prefix("tachyk serve listening on ")?
            .split_whitespace()
            .next()?
            .parse()
            .ok()?;
        (addr.port() != 0).then_some(addr.port())
    })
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
        "127.0.0.1:0",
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

    let mut dirs: Vec<TempDir>;
    let mut nodes: Vec<Node> = Vec::new();
    let mut raft_ports = [0u16; 3];
    let mut api_ports = [0u16; 3];
    // Another process can still take a Raft port before its server binds it.
    // Restart the whole cluster with fresh directories only for that startup
    // error. All other failures are left for the assertions below.
    for attempt in 1..=10 {
        dirs = (0..3).map(|_| TempDir::new().unwrap()).collect();
        raft_ports = allocate_raft_ports();
        let peers = format!(
            "1=127.0.0.1:{},2=127.0.0.1:{},3=127.0.0.1:{}",
            raft_ports[0], raft_ports[1], raft_ports[2]
        );

        nodes = Vec::new();
        for i in 0..3 {
            nodes.push(spawn_node(
                bin,
                dirs[i].path(),
                dirs[i].path().join("serve.log"),
                raft_ports[i],
                (i + 1) as u64,
                &peers,
                cert_dir.path(),
                true,
            ));
        }

        let deadline = Instant::now() + WAIT_TIMEOUT;
        let mut collision = false;
        loop {
            let mut listening = true;
            let mut exited = false;
            for (i, node) in nodes.iter_mut().enumerate() {
                let exit = node.child.try_wait().unwrap();
                let log = fs::read_to_string(&node.log).unwrap_or_default();
                let api = reported_api_port(&log);
                if let Some(port) = api {
                    api_ports[i] = port;
                } else {
                    listening = false;
                }
                if exit.is_some() {
                    exited = true;
                    if api.is_none()
                        && (log.contains("Address already in use")
                            || (cfg!(target_os = "macos") && log.contains("os error 48"))
                            || (cfg!(windows) && log.contains("os error 10048")))
                    {
                        collision = true;
                    }
                }
            }
            if collision || exited || listening || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        if !collision {
            break;
        }
        assert!(
            attempt < 10,
            "Raft test cluster could not bind its ports after 10 attempts; logs:\n{}",
            cluster_logs(&nodes)
        );
        eprintln!("Raft test cluster port was taken during startup (attempt {attempt}/10)");
        // Stop and reap every server before starting the next attempt.
        nodes.clear();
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
