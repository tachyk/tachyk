use std::fs;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::time::Duration;
use tachyk_api::{Client, Endpoint, Server};
use tachyk_cli::upgrade::{
    StagedUpgradeConfig, StepRole, UPGRADE_TAINT_KEY, UpgradePhase, UpgradePlan, UpgradeState,
    compute_file_sha256, execute_staged_upgrade,
};
use tachyk_raft::{PeerConfig, RaftConfig, RaftNode, Role};
use tachyk_scheduler::{Node, Pod, PodPhase, node_key, now_ns, pod_key};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::sync::{Mutex, oneshot};

fn free_addr() -> SocketAddr {
    static NEXT_PORT: AtomicU16 = AtomicU16::new(22_000);
    let pid_offset = ((std::process::id() % 70) as u16) * 100;
    for _ in 0..500 {
        let port = NEXT_PORT
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(pid_offset);
        if !(10_000..32_000).contains(&port) {
            continue;
        }
        if let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", port)) {
            return l.local_addr().unwrap();
        }
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

struct ManagedClusterNode {
    id: u64,
    raft_addr: SocketAddr,
    api_addr: SocketAddr,
    peers: Vec<PeerConfig>,
    dir: TempDir,
    raft: Option<Arc<RaftNode>>,
    raft_stop: Option<oneshot::Sender<()>>,
    raft_handle: Option<tokio::task::JoinHandle<()>>,
    api_stop: Option<oneshot::Sender<()>>,
    api_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ManagedClusterNode {
    async fn new_and_start(
        id: u64,
        raft_addr: SocketAddr,
        api_addr: SocketAddr,
        peers: Vec<PeerConfig>,
    ) -> Self {
        let dir = TempDir::new().unwrap();
        let mut node = Self {
            id,
            raft_addr,
            api_addr,
            peers,
            dir,
            raft: None,
            raft_stop: None,
            raft_handle: None,
            api_stop: None,
            api_handle: None,
        };
        node.start().await;
        node
    }

    async fn start(&mut self) {
        assert!(self.raft.is_none(), "node {} already running", self.id);
        let store = Arc::new(Store::open(self.dir.path(), StoreConfig::default()).unwrap());
        let rcfg = RaftConfig {
            node_id: self.id,
            data_dir: self.dir.path().to_path_buf(),
            raft_addr: self.raft_addr,
            peers: self.peers.clone(),
            heartbeat_interval_ms: 30,
            election_timeout_min_ms: 120,
            election_timeout_max_ms: 240,
            max_batch_size: 128,
            lease_duration_ms: 60,
            max_in_flight_appends: 4,
        };
        let raft = RaftNode::open(rcfg, Arc::clone(&store)).unwrap();
        raft.attach_store_replicator(false);
        let (rtx, rrx) = oneshot::channel::<()>();
        let rbg = Arc::clone(&raft);
        let rhandle = tokio::spawn(async move {
            let _ = rbg
                .run(async {
                    let _ = rrx.await;
                })
                .await;
        });

        let api_ep = Endpoint::Tcp(self.api_addr);
        let srv = Server::bind_with_backend(
            &api_ep,
            Arc::clone(&store),
            raft.clone() as Arc<dyn tachyk_api::WriteBackend>,
        )
        .await
        .unwrap();
        let (atx, arx) = oneshot::channel::<()>();
        let ahandle = tokio::spawn(async move {
            let _ = srv
                .serve(async {
                    let _ = arx.await;
                })
                .await;
        });

        self.raft = Some(raft);
        self.raft_stop = Some(rtx);
        self.raft_handle = Some(rhandle);
        self.api_stop = Some(atx);
        self.api_handle = Some(ahandle);
    }

    async fn stop(&mut self) {
        if let Some(tx) = self.api_stop.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.api_handle.take() {
            let _ = h.await;
        }
        if let Some(tx) = self.raft_stop.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.raft_handle.take() {
            let _ = h.await;
        }
        self.raft = None;
    }

    fn endpoint_str(&self) -> String {
        self.api_addr.to_string()
    }
}

async fn start_3node_cluster() -> (Vec<ManagedClusterNode>, Vec<String>) {
    let addrs: Vec<(u64, SocketAddr, SocketAddr)> =
        (1..=3).map(|id| (id, free_addr(), free_addr())).collect();
    let mut nodes = Vec::new();
    for &(id, raddr, aaddr) in &addrs {
        let peers: Vec<PeerConfig> = addrs
            .iter()
            .filter(|(pid, _, _)| *pid != id)
            .map(|&(pid, pr, _)| PeerConfig {
                id: pid,
                raft_addr: pr,
            })
            .collect();
        nodes.push(ManagedClusterNode::new_and_start(id, raddr, aaddr, peers).await);
    }

    // Wait for a leader to be elected across the 3 nodes
    let mut elected = false;
    for _ in 0..80 {
        if nodes.iter().any(|n| {
            n.raft
                .as_ref()
                .is_some_and(|r| r.status().role == Role::Leader)
        }) {
            elected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(elected, "3-node Raft cluster failed to elect a leader");

    // Allow initial heartbeats so all followers know the leader
    tokio::time::sleep(Duration::from_millis(150)).await;
    let endpoints: Vec<String> = nodes.iter().map(ManagedClusterNode::endpoint_str).collect();
    (nodes, endpoints)
}

async fn wait_for_leader_not(
    nodes: &Arc<Mutex<Vec<ManagedClusterNode>>>,
    excluded_id: u64,
    timeout: Duration,
) -> Option<u64> {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        {
            let guard = nodes.lock().await;
            for n in guard.iter() {
                if n.id != excluded_id
                    && let Some(ref r) = n.raft
                    && r.status().role == Role::Leader
                {
                    return Some(n.id);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    None
}

/// Sends a write+read pair across the HA cluster endpoints (retrying across healthy
/// control-plane endpoints if a single node is restarting during rolling upgrade).
async fn ha_put_and_get(endpoints: &[String], key: &str, val: &str) -> bool {
    for _attempt in 0..25 {
        for ep_str in endpoints {
            let Ok(ep) = Endpoint::parse(ep_str) else {
                continue;
            };
            let Ok(mut cli) = Client::connect(&ep).await else {
                continue;
            };
            if cli.put(key.as_bytes(), val.as_bytes(), false).await.is_ok()
                && let Ok(Some(entry)) = cli.get(key.as_bytes()).await
                && entry.value.as_ref() == val.as_bytes()
            {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

#[tokio::test]
async fn three_node_ha_rolling_upgrade_zero_downtime() {
    let (nodes_vec, endpoints) = start_3node_cluster().await;

    // Register a worker node and a scheduled pod on it to verify cordon + drain + uncordon
    {
        let leader_ep = endpoints[0].clone();
        let mut cli = Client::connect(&Endpoint::parse(&leader_ep).unwrap())
            .await
            .unwrap();
        let worker = Node {
            name: "worker-01".to_string(),
            cpu_capacity_millis: 8_000,
            mem_capacity_mib: 16_384,
            cpu_allocatable_millis: 8_000,
            mem_allocatable_mib: 16_384,
            ready: true,
            ..Node::default()
        };
        cli.put(node_key(&worker.name).as_bytes(), &worker.encode(), true)
            .await
            .unwrap();
        let pod = Pod {
            name: "web-0".to_string(),
            namespace: "default".to_string(),
            cpu_millis: 250,
            mem_mib: 256,
            phase: PodPhase::Running,
            node_name: Some("worker-01".to_string()),
            owner_deployment: Some("web".to_string()),
            created_at_ns: now_ns(),
            ..Pod::default()
        };
        cli.put(
            pod_key(&pod.namespace, &pod.name).as_bytes(),
            &pod.encode(),
            true,
        )
        .await
        .unwrap();
    }

    let nodes = Arc::new(Mutex::new(nodes_vec));
    let tmp = TempDir::new().unwrap();
    let install_path = tmp.path().join("bin/tachyk");
    let target_bin = tmp.path().join("release/tachyk-0.4.0");
    let state_dir = tmp.path().join("upgrade-state");
    fs::create_dir_all(install_path.parent().unwrap()).unwrap();
    fs::create_dir_all(target_bin.parent().unwrap()).unwrap();
    fs::write(&install_path, b"tachyk-binary-v0.3.0-known-good").unwrap();
    fs::write(&target_bin, b"tachyk-binary-v0.4.0-upgraded").unwrap();
    let (_, target_sha) = compute_file_sha256(&target_bin).unwrap();

    // Start continuous background HA API traffic throughout the entire rolling upgrade
    let stop_load = Arc::new(AtomicBool::new(false));
    let ok_reqs = Arc::new(AtomicU64::new(0));
    let fail_reqs = Arc::new(AtomicU64::new(0));
    let load_stop = Arc::clone(&stop_load);
    let load_ok = Arc::clone(&ok_reqs);
    let load_fail = Arc::clone(&fail_reqs);
    let load_eps = endpoints.clone();
    let load_task = tokio::spawn(async move {
        let mut seq = 0u64;
        while !load_stop.load(Ordering::Relaxed) {
            seq += 1;
            let k = format!("rolling/req-{seq}");
            let v = format!("val-{seq}");
            if ha_put_and_get(&load_eps, &k, &v).await {
                load_ok.fetch_add(1, Ordering::Relaxed);
            } else {
                load_fail.fetch_add(1, Ordering::Relaxed);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    let cfg = StagedUpgradeConfig {
        current_version: "0.3.0".to_string(),
        target_version: "0.4.0".to_string(),
        binary: target_bin.clone(),
        expected_sha256: Some(target_sha.clone()),
        endpoints: endpoints.clone(),
        install_path: install_path.clone(),
        state_dir: state_dir.clone(),
        health_timeout: Duration::from_secs(10),
        drain_timeout: Duration::from_secs(5),
        auto_rollback: true,
        control_plane_only: false,
        workers_only: false,
    };

    let nodes_for_cb = Arc::clone(&nodes);
    let state = execute_staged_upgrade(&cfg, |step, _is_rollback| {
        let nodes_arc = Arc::clone(&nodes_for_cb);
        let role = step.role;
        let target = step.target.clone();
        async move {
            match role {
                StepRole::ControlPlaneFollower => {
                    let mut guard = nodes_arc.lock().await;
                    let node = guard
                        .iter_mut()
                        .find(|n| n.endpoint_str() == target)
                        .ok_or_else(|| format!("follower {target} not found"))?;
                    node.stop().await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    node.start().await;
                    Ok(())
                }
                StepRole::ControlPlaneLeader => {
                    let leader_id = {
                        let guard = nodes_arc.lock().await;
                        let node = guard
                            .iter()
                            .find(|n| n.endpoint_str() == target)
                            .ok_or_else(|| format!("leader {target} not found"))?;
                        if let Some(ref r) = node.raft {
                            r.step_down();
                        }
                        node.id
                    };
                    // Wait for an already-upgraded follower to assume leadership before restarting old leader
                    let new_leader =
                        wait_for_leader_not(&nodes_arc, leader_id, Duration::from_secs(5)).await;
                    if new_leader.is_none() {
                        return Err("no new leader elected after step_down".to_string());
                    }
                    let mut guard = nodes_arc.lock().await;
                    let node = guard
                        .iter_mut()
                        .find(|n| n.id == leader_id)
                        .ok_or_else(|| format!("leader id {leader_id} not found"))?;
                    node.stop().await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    node.start().await;
                    Ok(())
                }
                StepRole::Worker | StepRole::Preflight => Ok(()),
            }
        }
    })
    .await
    .expect("3-node HA rolling upgrade must succeed");

    stop_load.store(true, Ordering::Relaxed);
    let _ = load_task.await;

    assert_eq!(state.phase, UpgradePhase::Completed);
    // Verify order: Preflight -> 2 Followers -> 1 Leader -> 1 Worker
    assert_eq!(state.steps.len(), 5);
    assert_eq!(state.steps[0].role, StepRole::Preflight);
    assert_eq!(state.steps[1].role, StepRole::ControlPlaneFollower);
    assert_eq!(state.steps[2].role, StepRole::ControlPlaneFollower);
    assert_eq!(state.steps[3].role, StepRole::ControlPlaneLeader);
    assert_eq!(state.steps[4].role, StepRole::Worker);

    // Zero-downtime assertion: continuous API traffic experienced 0 failed requests
    let total_ok = ok_reqs.load(Ordering::Relaxed);
    let total_fail = fail_reqs.load(Ordering::Relaxed);
    assert!(
        total_ok >= 10,
        "expected continuous API traffic during upgrade, got only {total_ok} requests"
    );
    assert_eq!(
        total_fail, 0,
        "rolling upgrade must have 0 failed API requests (ok={total_ok}, fail={total_fail})"
    );

    // Installed binary matches upgraded artifact SHA-256
    let (_, installed_sha) = compute_file_sha256(&install_path).unwrap();
    assert_eq!(installed_sha, target_sha);

    // Allow Raft replication of the final uncordon write across all followers
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Worker node was uncordoned cleanly after upgrade
    let mut cli = Client::connect(&Endpoint::parse(&endpoints[0]).unwrap())
        .await
        .unwrap();
    let entry = cli
        .get(node_key("worker-01").as_bytes())
        .await
        .unwrap()
        .unwrap();
    let worker = Node::decode(&entry.value).unwrap();
    assert!(
        !worker.taints.iter().any(|t| t.key == UPGRADE_TAINT_KEY),
        "worker-01 must be uncordoned after upgrade"
    );

    // Shut down cluster cleanly
    let mut guard = nodes.lock().await;
    for n in guard.iter_mut() {
        n.stop().await;
    }
}

#[tokio::test]
async fn rolling_upgrade_automatic_rollback_on_unhealthy_target() {
    let (nodes_vec, endpoints) = start_3node_cluster().await;
    let nodes = Arc::new(Mutex::new(nodes_vec));

    let tmp = TempDir::new().unwrap();
    let install_path = tmp.path().join("bin/tachyk");
    let bad_bin = tmp.path().join("release/tachyk-0.4.0-bad");
    let state_dir = tmp.path().join("upgrade-state");
    fs::create_dir_all(install_path.parent().unwrap()).unwrap();
    fs::create_dir_all(bad_bin.parent().unwrap()).unwrap();
    fs::write(&install_path, b"tachyk-binary-v0.3.0-known-good").unwrap();
    fs::write(&bad_bin, b"tachyk-binary-v0.4.0-broken-crashloop").unwrap();
    let (_, orig_sha) = compute_file_sha256(&install_path).unwrap();

    let cfg = StagedUpgradeConfig {
        current_version: "0.3.0".to_string(),
        target_version: "0.4.0-bad".to_string(),
        binary: bad_bin.clone(),
        expected_sha256: None,
        endpoints: endpoints.clone(),
        install_path: install_path.clone(),
        state_dir: state_dir.clone(),
        health_timeout: Duration::from_millis(600),
        drain_timeout: Duration::from_secs(2),
        auto_rollback: true,
        control_plane_only: true,
        workers_only: false,
    };

    let nodes_for_cb = Arc::clone(&nodes);
    let err = execute_staged_upgrade(&cfg, |step, is_rollback| {
        let nodes_arc = Arc::clone(&nodes_for_cb);
        let target = step.target.clone();
        async move {
            let mut guard = nodes_arc.lock().await;
            let node = guard
                .iter_mut()
                .find(|n| n.endpoint_str() == target)
                .ok_or_else(|| format!("node {target} not found"))?;
            if !is_rollback {
                // Simulate bad target binary failing to come up after restart
                node.stop().await;
                Ok(())
            } else {
                // Rollback restores previous binary and starts node cleanly
                node.start().await;
                Ok(())
            }
        }
    })
    .await
    .expect_err("unhealthy target binary must fail and trigger automatic rollback");

    let (state, reason) = *err;
    assert_eq!(state.phase, UpgradePhase::RolledBack, "reason: {reason}");
    assert!(
        state.rollback_verified,
        "automatic rollback must verify node health recovery"
    );
    assert!(
        state.failure_reason.is_some(),
        "failure reason must be recorded"
    );

    // Binary on disk must be restored byte-for-byte to v0.3.0
    let (_, restored_sha) = compute_file_sha256(&install_path).unwrap();
    assert_eq!(restored_sha, orig_sha);

    // Cluster must continue serving writes & reads cleanly after rollback
    assert!(
        ha_put_and_get(&endpoints, "post-rollback/key", "healthy").await,
        "cluster must serve reads/writes cleanly after automatic rollback"
    );

    let mut guard = nodes.lock().await;
    for n in guard.iter_mut() {
        n.stop().await;
    }
}

#[tokio::test]
async fn cli_upgrade_plan_apply_status_rollback_e2e() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let state_dir = dir.path().join("upgrade-state");
    let sock_path = dir.path().join("tachyk.sock");
    let listen_arg = format!("unix://{}", sock_path.display());
    let endpoint = Endpoint::Unix(sock_path.clone());
    let bin = env!("CARGO_BIN_EXE_tachyk");

    let mut srv = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["serve", "--listen", &listen_arg])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn tachyk serve");

    let mut ready = false;
    for _ in 0..50 {
        if let Ok(mut c) = Client::connect(&endpoint).await
            && c.ping().await.is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ready, "tachyk serve did not become ready");

    let install_path = dir.path().join("bin/tachyk");
    let new_bin = dir.path().join("tachyk-0.4.0");
    fs::create_dir_all(install_path.parent().unwrap()).unwrap();
    fs::write(&install_path, b"old-binary-v0.3.0").unwrap();
    fs::write(&new_bin, b"new-binary-v0.4.0").unwrap();
    let (_, old_sha) = compute_file_sha256(&install_path).unwrap();
    let (_, new_sha) = compute_file_sha256(&new_bin).unwrap();

    // 1. tachyk upgrade plan --output json
    let plan_out = Command::new(bin)
        .args([
            "--addr",
            &listen_arg,
            "upgrade",
            "plan",
            "--target-version",
            "0.4.0",
            "--output",
            "json",
        ])
        .output()
        .expect("run upgrade plan");
    assert!(
        plan_out.status.success(),
        "upgrade plan failed: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan: UpgradePlan = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert!(plan.quorum_healthy);
    assert_eq!(plan.target_version, "0.4.0");
    assert!(plan.steps.len() >= 2);

    // 2. tachyk upgrade apply --output json
    let apply_out = Command::new(bin)
        .args([
            "--addr",
            &listen_arg,
            "upgrade",
            "apply",
            "--target-version",
            "0.4.0",
            "--binary",
            new_bin.to_str().unwrap(),
            "--sha256",
            &new_sha,
            "--install-path",
            install_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--output",
            "json",
        ])
        .output()
        .expect("run upgrade apply");
    assert!(
        apply_out.status.success(),
        "upgrade apply failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let applied: UpgradeState = serde_json::from_slice(&apply_out.stdout).unwrap();
    assert_eq!(applied.phase, UpgradePhase::Completed);
    assert_eq!(compute_file_sha256(&install_path).unwrap().1, new_sha);

    // 3. tachyk upgrade status --output json
    let status_out = Command::new(bin)
        .args([
            "upgrade",
            "status",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--output",
            "json",
        ])
        .output()
        .expect("run upgrade status");
    assert!(status_out.status.success());
    let st: UpgradeState = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(st.phase, UpgradePhase::Completed);

    // 4. tachyk upgrade rollback --output json
    let rb_out = Command::new(bin)
        .args([
            "--addr",
            &listen_arg,
            "upgrade",
            "rollback",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--output",
            "json",
        ])
        .output()
        .expect("run upgrade rollback");
    assert!(
        rb_out.status.success(),
        "upgrade rollback failed: {}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    let rb: UpgradeState = serde_json::from_slice(&rb_out.stdout).unwrap();
    assert_eq!(rb.phase, UpgradePhase::RolledBack);
    assert!(rb.rollback_verified);
    assert_eq!(compute_file_sha256(&install_path).unwrap().1, old_sha);

    let _ = srv.kill();
    let _ = srv.wait();
}
