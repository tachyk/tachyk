use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, Issuer,
    KeyPair as RcgenKeyPair, SanType,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::time::Duration;
use tachyk_api::{Client, Endpoint, Server};
use tachyk_cli::upgrade::{
    ClusterTopology, FindingSeverity, NodeProbe, ParsedClusterStatus, PreflightReport,
    PreflightSnapshot, PreflightThresholds, StagedUpgradeConfig, StepRole, SupplyChainCheck,
    UPGRADE_TAINT_KEY, UpgradePhase, UpgradePlan, UpgradeState, build_upgrade_plan_with_cells,
    compute_file_sha256, evaluate_disk_space, evaluate_preflight, execute_staged_upgrade,
};
use tachyk_raft::{PeerConfig, RaftConfig, RaftNode, Role};
use tachyk_scheduler::{Node, Pod, PodPhase, node_key, now_ns, pod_key};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::sync::{Mutex, oneshot};

/// Signs an existing upgrade fixture with a synthetic Fulcio/Rekor chain whose
/// SAN matches the pinned tachyk release workflow identity. Returns the trust
/// root path the CLI must be given with --trust-root.
fn sign_upgrade_fixture(binary: &Path, tag: &str) -> PathBuf {
    let san_uri =
        format!("https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/{tag}");
    let oidc_issuer = "https://token.actions.githubusercontent.com";
    let bytes = fs::read(binary).unwrap();

    let ca_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "tachyk-upgrade-test-fulcio");
    ca_params.distinguished_name = dn;
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_issuer = Issuer::new(ca_params, ca_kp);

    let leaf_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params = CertificateParams::default();
    leaf_params.subject_alt_names = vec![SanType::URI(san_uri.try_into().unwrap())];
    let mut ext_val = vec![0x0cu8, oidc_issuer.len() as u8];
    ext_val.extend_from_slice(oidc_issuer.as_bytes());
    let mut ext = CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 57264, 1, 8], ext_val);
    ext.set_criticality(false);
    leaf_params.custom_extensions.push(ext);
    let leaf_cert = leaf_params.signed_by(&leaf_kp, &ca_issuer).unwrap();
    let leaf_der = leaf_cert.der().to_vec();
    let leaf_pem = leaf_cert.pem();
    let leaf_pkcs8 = leaf_kp.serialize_der();

    let rng = SystemRandom::new();
    let rekor_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let rekor_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rekor_pkcs8.as_ref()).unwrap();
    let mut rekor_spki = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    rekor_spki.extend_from_slice(rekor_kp.public_key().as_ref());
    let log_id: [u8; 32] = Sha256::digest(&rekor_spki).into();
    let log_id_b64 = B64.encode(log_id);
    let log_id_hex: String = log_id.iter().map(|b| format!("{b:02x}")).collect();

    let trust_root_json = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "certificateAuthorities": [{
            "certChain": { "certificates": [{ "rawBytes": B64.encode(ca_cert.der()) }] }
        }],
        "tlogs": [{
            "logId": { "keyId": log_id_b64 },
            "publicKey": {
                "rawBytes": B64.encode(&rekor_spki),
                "keyDetails": "PKIX_ECDSA_P256_SHA_256"
            }
        }]
    })
    .to_string();
    let trust_root = binary.parent().unwrap().join("trusted_root.json");
    fs::write(&trust_root, trust_root_json).unwrap();

    let leaf_ec = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &leaf_pkcs8).unwrap();
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let sig = leaf_ec.sign(&rng, &bytes).unwrap();
    let sig_b64 = B64.encode(sig.as_ref());
    let body = serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": { "hash": { "algorithm": "sha256", "value": digest_hex } },
            "signature": {
                "content": sig_b64,
                "publicKey": { "content": B64.encode(leaf_pem.as_bytes()) }
            }
        }
    });
    let body_b64 = B64.encode(serde_json::to_vec(&body).unwrap());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let set_payload = format!(
        r#"{{"body":{},"integratedTime":{},"logID":{},"logIndex":1}}"#,
        serde_json::to_string(&body_b64).unwrap(),
        now,
        serde_json::to_string(&log_id_hex).unwrap()
    );
    let set_sig = rekor_kp.sign(&rng, set_payload.as_bytes()).unwrap();
    let bundle = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": { "rawBytes": B64.encode(&leaf_der) },
            "tlogEntries": [{
                "logIndex": "1",
                "logId": { "keyId": log_id_b64 },
                "integratedTime": now.to_string(),
                "inclusionPromise": { "signedEntryTimestamp": B64.encode(set_sig.as_ref()) },
                "canonicalizedBody": body_b64
            }]
        },
        "messageSignature": {
            "messageDigest": { "algorithm": "SHA2_256", "digest": B64.encode(digest) },
            "signature": sig_b64
        }
    })
    .to_string();
    let bundle_path = PathBuf::from(format!("{}.sigstore.json", binary.display()));
    fs::write(bundle_path, bundle).unwrap();
    trust_root
}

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
            ktls_mode: tachyk_security::KtlsMode::Off,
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
        supply_chain: SupplyChainCheck::InsecureSkipVerify,
        expected_sha256: Some(target_sha.clone()),
        endpoints: endpoints.clone(),
        install_path: install_path.clone(),
        state_dir: state_dir.clone(),
        data_dir: None,
        health_timeout: Duration::from_secs(10),
        drain_timeout: Duration::from_secs(5),
        auto_rollback: true,
        control_plane_only: false,
        workers_only: false,
        skip_preflight: false,
        force: false,
        exclude_cells: Vec::new(),
        suspend_cells: Vec::new(),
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
                StepRole::Worker
                | StepRole::Preflight
                | StepRole::CellSuspend
                | StepRole::CellResume => Ok(()),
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
        supply_chain: SupplyChainCheck::InsecureSkipVerify,
        expected_sha256: None,
        endpoints: endpoints.clone(),
        install_path: install_path.clone(),
        state_dir: state_dir.clone(),
        data_dir: None,
        health_timeout: Duration::from_millis(600),
        drain_timeout: Duration::from_secs(2),
        auto_rollback: true,
        control_plane_only: true,
        workers_only: false,
        skip_preflight: false,
        force: false,
        exclude_cells: Vec::new(),
        suspend_cells: Vec::new(),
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
    let trust_root = sign_upgrade_fixture(&new_bin, "v0.4.0");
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
    assert_eq!(plan.cluster_topology, ClusterTopology::SingleNode);
    assert!(plan.single_node_notice.is_some());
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
            "--trust-root",
            trust_root.to_str().unwrap(),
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

fn sample_ha_probes() -> Vec<NodeProbe> {
    (1..=3u64)
        .map(|id| NodeProbe {
            endpoint: format!("10.0.0.{id}:7443"),
            reachable: true,
            status: Some(ParsedClusterStatus {
                mode: "raft".to_string(),
                node_id: Some(id),
                role: if id == 1 { "leader" } else { "follower" }.to_string(),
                term: Some(3),
                leader_id: Some(1),
                commit_index: Some(42),
                applied_index: Some(42),
                peers: BTreeMap::from([(1, true), (2, true), (3, true)]),
            }),
            error: None,
        })
        .collect()
}

fn sample_single_node_probe() -> Vec<NodeProbe> {
    vec![NodeProbe {
        endpoint: "127.0.0.1:7443".to_string(),
        reachable: true,
        status: Some(ParsedClusterStatus {
            mode: "standalone".to_string(),
            node_id: None,
            role: "standalone".to_string(),
            term: None,
            leader_id: None,
            commit_index: None,
            applied_index: None,
            peers: BTreeMap::new(),
        }),
        error: None,
    }]
}

#[test]
fn preflight_detects_all_operational_risks() {
    let probes = sample_ha_probes();
    let workers = vec!["worker-a".to_string(), "worker-b".to_string()];

    let node_a = Node {
        name: "worker-a".to_string(),
        cpu_capacity_millis: 4000,
        mem_capacity_mib: 4096,
        cpu_allocatable_millis: 4000,
        mem_allocatable_mib: 4096,
        ready: true,
        ..Node::default()
    };
    let node_b = Node {
        name: "worker-b".to_string(),
        cpu_capacity_millis: 4000,
        mem_capacity_mib: 4096,
        cpu_allocatable_millis: 4000,
        mem_allocatable_mib: 4096,
        ready: true,
        ..Node::default()
    };

    // High usage on both nodes so draining worker-a exceeds worker-b free CPU/RAM
    let heavy_a = Pod {
        namespace: "prod".to_string(),
        name: "db-0".to_string(),
        cpu_millis: 3000,
        mem_mib: 3072,
        phase: PodPhase::Running,
        node_name: Some("worker-a".to_string()),
        labels: BTreeMap::from([("app".to_string(), "db".to_string())]),
        ..Pod::default()
    };
    let heavy_b = Pod {
        namespace: "prod".to_string(),
        name: "api-0".to_string(),
        cpu_millis: 2500,
        mem_mib: 2560,
        phase: PodPhase::Running,
        node_name: Some("worker-b".to_string()),
        ..Pod::default()
    };

    let k8s_pod_risky = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "namespace": "prod",
            "name": "sqlite-pinned",
            "labels": { "app": "db" }
        },
        "spec": {
            "nodeName": "worker-a",
            "schedulerName": "custom-batch-scheduler",
            "nodeSelector": { "kubernetes.io/hostname": "worker-a" },
            "volumes": [
                { "name": "data", "hostPath": { "path": "/var/lib/sqlite" } },
                { "name": "scratch", "emptyDir": {} }
            ]
        },
        "status": { "phase": "Running" }
    });

    let blocking_pdb = json!({
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": { "namespace": "prod", "name": "db-pdb" },
        "spec": {
            "minAvailable": 1,
            "selector": { "matchLabels": { "app": "db" } }
        },
        "status": {
            "currentHealthy": 1,
            "disruptionsAllowed": 0
        }
    });

    let foreign_lease = json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": { "namespace": "kube-system", "name": "kube-scheduler" },
        "spec": { "holderIdentity": "external-sched-node-9" }
    });

    let drifted_system_cm = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "namespace": "kube-system",
            "name": "coredns",
            "annotations": {
                "kubectl.kubernetes.io/last-applied-configuration": "{}"
            }
        }
    });

    let snapshot = PreflightSnapshot {
        nodes: vec![node_a, node_b],
        scheduler_pods: vec![heavy_a, heavy_b],
        k8s_pods: vec![k8s_pod_risky],
        pdbs: vec![blocking_pdb],
        leases: vec![foreign_lease],
        kube_system_objects: vec![drifted_system_cm],
        // 100 MiB free out of 10 GiB -> critical disk space
        disk_space: Some((100 * 1024 * 1024, 10 * 1024 * 1024 * 1024)),
        known_cells: Some(vec!["alpha".to_string()]),
    };

    let report = evaluate_preflight(
        &probes,
        &workers,
        &snapshot,
        PreflightThresholds::default(),
        Some("disk/.tachyk-data"),
        &["missing-excl".to_string()],
        &["missing-susp".to_string()],
    );

    assert!(!report.passed, "critical findings must fail preflight");
    assert_eq!(report.cluster_topology, ClusterTopology::MultiNodeHa);

    let has = |id: &str, sev: FindingSeverity| {
        report
            .findings
            .iter()
            .any(|f| f.id == id && f.severity == sev)
    };
    assert!(has("pod_hostpath_volume", FindingSeverity::Critical));
    assert!(has("pod_emptydir_volume", FindingSeverity::Warning));
    assert!(has("pod_hostname_pinned", FindingSeverity::Critical));
    assert!(has("low_disk_space", FindingSeverity::Critical));
    assert!(has(
        "insufficient_drain_headroom",
        FindingSeverity::Critical
    ));
    assert!(has("blocking_pdb", FindingSeverity::Critical));
    assert!(has("third_party_scheduler_lease", FindingSeverity::Warning));
    assert!(has("custom_pod_scheduler", FindingSeverity::Warning));
    assert!(has("system_object_manual_drift", FindingSeverity::Warning));
    assert!(has("cell_not_found", FindingSeverity::Critical));
    assert!(has("excluded_cell_not_found", FindingSeverity::Warning));

    // Also verify disk warning band
    let warn_disk = evaluate_disk_space(
        512 * 1024 * 1024,
        10 * 1024 * 1024 * 1024,
        PreflightThresholds::default(),
        "disk/test",
    )
    .expect("512 MiB free should emit warning");
    assert_eq!(warn_disk.severity, FindingSeverity::Warning);
}

#[test]
fn single_node_plan_and_cell_flags() {
    let probes = sample_single_node_probe();
    let workers = vec!["combined-node-1".to_string()];
    let plan = build_upgrade_plan_with_cells(
        "0.5.0",
        "0.6.0",
        &probes,
        &workers,
        false,
        false,
        &["tenant-skip".to_string()],
        &["tenant-freeze".to_string()],
    );

    assert_eq!(plan.cluster_topology, ClusterTopology::SingleNode);
    assert!(plan.single_node_notice.is_some());
    assert_eq!(plan.excluded_cells, vec!["tenant-skip"]);
    assert_eq!(plan.suspended_cells, vec!["tenant-freeze"]);

    // Order: Preflight -> CellSuspend -> ControlPlaneLeader -> Worker (in-place) -> CellResume
    assert_eq!(plan.steps.len(), 5);
    assert_eq!(plan.steps[0].role, StepRole::Preflight);
    assert_eq!(plan.steps[1].role, StepRole::CellSuspend);
    assert_eq!(plan.steps[1].target, "tenant-freeze");
    assert_eq!(plan.steps[2].role, StepRole::ControlPlaneLeader);
    assert!(
        plan.steps[2]
            .actions
            .iter()
            .any(|a| a.contains("brief API restart window"))
    );
    assert_eq!(plan.steps[3].role, StepRole::Worker);
    assert!(
        plan.steps[3]
            .actions
            .iter()
            .any(|a| a.contains("topologySpreadConstraints"))
    );
    assert_eq!(plan.steps[4].role, StepRole::CellResume);
    assert_eq!(plan.steps[4].target, "tenant-freeze");
}

#[tokio::test]
async fn cli_preflight_blocks_apply_and_force_overrides_with_cells() {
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

    // Seed a risky hostPath + hostname-pinned pod and a blocking PDB into live store
    {
        let mut cli = Client::connect(&endpoint).await.unwrap();
        let combined_worker = Node {
            name: "single-node-1".to_string(),
            cpu_capacity_millis: 4000,
            mem_capacity_mib: 4096,
            cpu_allocatable_millis: 4000,
            mem_allocatable_mib: 4096,
            ready: true,
            ..Node::default()
        };
        cli.put(
            node_key(&combined_worker.name).as_bytes(),
            &combined_worker.encode(),
            true,
        )
        .await
        .unwrap();

        let risky_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "namespace": "default",
                "name": "local-sqlite",
                "labels": { "app": "sqlite" }
            },
            "spec": {
                "nodeName": "single-node-1",
                "nodeSelector": { "kubernetes.io/hostname": "single-node-1" },
                "volumes": [{ "name": "db", "hostPath": { "path": "/data/sqlite" } }],
                "topologySpreadConstraints": [{
                    "maxSkew": 1,
                    "topologyKey": "kubernetes.io/hostname",
                    "whenUnsatisfiable": "DoNotSchedule"
                }]
            },
            "status": { "phase": "Running" }
        });
        cli.put(
            b"k8s/v1/pods/default/local-sqlite",
            serde_json::to_vec(&risky_pod).unwrap().as_slice(),
            true,
        )
        .await
        .unwrap();

        let pdb = json!({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": { "namespace": "default", "name": "sqlite-pdb" },
            "spec": {
                "minAvailable": 1,
                "selector": { "matchLabels": { "app": "sqlite" } }
            },
            "status": { "currentHealthy": 1, "disruptionsAllowed": 0 }
        });
        cli.put(
            b"k8s/policy/v1/poddisruptionbudgets/default/sqlite-pdb",
            serde_json::to_vec(&pdb).unwrap().as_slice(),
            true,
        )
        .await
        .unwrap();
    }

    // Create two Cells: one to suspend during upgrade, one to exclude
    let create_a = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["cell", "create", "freeze-cell", "--no-tls"])
        .output()
        .expect("create freeze-cell");
    assert!(
        create_a.status.success(),
        "create freeze-cell failed: {}",
        String::from_utf8_lossy(&create_a.stderr)
    );
    let create_b = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["cell", "create", "skip-cell", "--no-tls"])
        .output()
        .expect("create skip-cell");
    assert!(
        create_b.status.success(),
        "create skip-cell failed: {}",
        String::from_utf8_lossy(&create_b.stderr)
    );

    // 1. tachyk upgrade preflight --output json must exit non-zero with critical findings
    let pf_out = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "--addr",
            &listen_arg,
            "upgrade",
            "preflight",
            "--exclude-cell",
            "skip-cell",
            "--suspend-cell",
            "freeze-cell",
            "--output",
            "json",
        ])
        .output()
        .expect("run upgrade preflight");
    assert!(
        !pf_out.status.success(),
        "preflight must exit non-zero on critical findings"
    );
    let report: PreflightReport = serde_json::from_slice(&pf_out.stdout).unwrap();
    assert!(!report.passed);
    assert_eq!(report.cluster_topology, ClusterTopology::SingleNode);
    assert!(report.critical_count >= 3);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "pod_hostpath_volume")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "pod_hostname_pinned")
    );
    assert!(report.findings.iter().any(|f| f.id == "blocking_pdb"));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "single_node_topology_spread")
    );
    assert_eq!(report.excluded_cells, vec!["skip-cell"]);
    assert_eq!(report.suspended_cells, vec!["freeze-cell"]);

    // 2. tachyk upgrade apply without --force must fail closed without mutating install_path
    let install_path = dir.path().join("bin/tachyk");
    let new_bin = dir.path().join("tachyk-0.6.0");
    fs::create_dir_all(install_path.parent().unwrap()).unwrap();
    fs::write(&install_path, b"old-binary-v0.5.0").unwrap();
    fs::write(&new_bin, b"new-binary-v0.6.0").unwrap();
    let trust_root = sign_upgrade_fixture(&new_bin, "v0.6.0");
    let (_, old_sha) = compute_file_sha256(&install_path).unwrap();
    let (_, new_sha) = compute_file_sha256(&new_bin).unwrap();

    let blocked_out = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "--addr",
            &listen_arg,
            "upgrade",
            "apply",
            "--target-version",
            "0.6.0",
            "--binary",
            new_bin.to_str().unwrap(),
            "--sha256",
            &new_sha,
            "--trust-root",
            trust_root.to_str().unwrap(),
            "--install-path",
            install_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--exclude-cell",
            "skip-cell",
            "--suspend-cell",
            "freeze-cell",
            "--output",
            "json",
        ])
        .output()
        .expect("run blocked upgrade apply");
    assert!(
        !blocked_out.status.success(),
        "apply must fail closed on critical preflight"
    );
    assert_eq!(
        compute_file_sha256(&install_path).unwrap().1,
        old_sha,
        "install_path must remain untouched when preflight blocks apply"
    );

    // 3. Re-run with --force: single-node worker swap succeeds without drain deadlock,
    //    freeze-cell is suspended and resumed, and excluded/suspended cells are persisted in state.
    let forced_out = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "--addr",
            &listen_arg,
            "upgrade",
            "apply",
            "--target-version",
            "0.6.0",
            "--binary",
            new_bin.to_str().unwrap(),
            "--sha256",
            &new_sha,
            "--trust-root",
            trust_root.to_str().unwrap(),
            "--install-path",
            install_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--exclude-cell",
            "skip-cell",
            "--suspend-cell",
            "freeze-cell",
            "--force",
            "--output",
            "json",
        ])
        .output()
        .expect("run forced upgrade apply");
    assert!(
        forced_out.status.success(),
        "forced apply failed: {}",
        String::from_utf8_lossy(&forced_out.stderr)
    );
    let applied: UpgradeState = serde_json::from_slice(&forced_out.stdout).unwrap();
    assert_eq!(applied.phase, UpgradePhase::Completed);
    assert_eq!(applied.cluster_topology, Some(ClusterTopology::SingleNode));
    assert!(applied.preflight_skipped);
    assert_eq!(applied.excluded_cells, vec!["skip-cell"]);
    assert_eq!(applied.suspended_cells, vec!["freeze-cell"]);
    assert!(
        applied
            .steps
            .iter()
            .any(|s| s.role == StepRole::CellSuspend && s.succeeded)
    );
    assert!(
        applied
            .steps
            .iter()
            .any(|s| s.role == StepRole::CellResume && s.succeeded)
    );
    assert!(
        applied
            .steps
            .iter()
            .any(|s| s.role == StepRole::Worker && s.detail.contains("single-node mode"))
    );
    assert_eq!(compute_file_sha256(&install_path).unwrap().1, new_sha);

    // Verify freeze-cell was actually put to sleep and woken back up (sleep_count >= 1, wake_count >= 1)
    let cell_st = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["cell", "status", "freeze-cell", "--json"])
        .output()
        .expect("cell status freeze-cell");
    assert!(cell_st.status.success());
    let cell_json: serde_json::Value = serde_json::from_slice(&cell_st.stdout).unwrap();
    assert_eq!(cell_json["state"].as_str(), Some("Running"));
    assert!(
        cell_json["sleep_count"].as_u64().unwrap_or(0) >= 1,
        "freeze-cell must have been suspended during upgrade: {cell_json}"
    );
    assert!(
        cell_json["wake_count"].as_u64().unwrap_or(0) >= 1,
        "freeze-cell must have been resumed after upgrade: {cell_json}"
    );

    // Cleanup cells & server
    let _ = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["cell", "rm", "freeze-cell"])
        .output();
    let _ = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["cell", "rm", "skip-cell"])
        .output();
    let _ = srv.kill();
    let _ = srv.wait();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_node_evicts_k8s_and_native_pods_and_skips_daemonset() {
    use tachyk_cli::upgrade::{cordon_node, drain_node, uncordon_node};

    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let addr = free_addr();
    let ep = Endpoint::Tcp(addr);
    let srv = Server::bind(&ep, store).await.unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        let _ = srv
            .serve(async {
                let _ = stop_rx.await;
            })
            .await;
    });
    let mut cli = Client::connect(&ep).await.unwrap();

    // Seed both native node and K8s node records
    let node = Node {
        name: "worker-1".to_string(),
        cpu_capacity_millis: 4000,
        mem_capacity_mib: 4096,
        cpu_allocatable_millis: 4000,
        mem_allocatable_mib: 4096,
        ready: true,
        ..Node::default()
    };
    cli.put(node_key("worker-1").as_bytes(), &node.encode(), true)
        .await
        .unwrap();
    let k8s_node = json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": { "name": "worker-1" },
        "spec": {}
    });
    cli.put(
        b"k8s/v1/nodes/_cluster/worker-1",
        serde_json::to_vec(&k8s_node).unwrap().as_slice(),
        true,
    )
    .await
    .unwrap();

    // Seed a Deployment-owned K8s pod + native pod on worker-1
    let web_native = Pod {
        namespace: "default".to_string(),
        name: "web-0".to_string(),
        phase: PodPhase::Running,
        node_name: Some("worker-1".to_string()),
        ..Pod::default()
    };
    cli.put(
        pod_key("default", "web-0").as_bytes(),
        &web_native.encode(),
        true,
    )
    .await
    .unwrap();
    let web_k8s = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "namespace": "default", "name": "web-0", "uid": "uid-web-0" },
        "spec": { "nodeName": "worker-1" },
        "status": { "phase": "Running" }
    });
    cli.put(
        b"k8s/v1/pods/default/web-0",
        serde_json::to_vec(&web_k8s).unwrap().as_slice(),
        true,
    )
    .await
    .unwrap();

    // Seed a DaemonSet pod on worker-1 (must be skipped by drain)
    let ds_native = Pod {
        namespace: "kube-system".to_string(),
        name: "agent-ds-0".to_string(),
        phase: PodPhase::Running,
        node_name: Some("worker-1".to_string()),
        ..Pod::default()
    };
    cli.put(
        pod_key("kube-system", "agent-ds-0").as_bytes(),
        &ds_native.encode(),
        true,
    )
    .await
    .unwrap();
    let ds_k8s = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "namespace": "kube-system",
            "name": "agent-ds-0",
            "ownerReferences": [{ "kind": "DaemonSet", "name": "agent-ds" }]
        },
        "spec": { "nodeName": "worker-1" },
        "status": { "phase": "Running" }
    });
    cli.put(
        b"k8s/v1/pods/kube-system/agent-ds-0",
        serde_json::to_vec(&ds_k8s).unwrap().as_slice(),
        true,
    )
    .await
    .unwrap();

    // Cordon must update both native and K8s node records
    assert!(cordon_node(&mut cli, "worker-1").await.unwrap());
    let k8s_after_cordon: serde_json::Value = serde_json::from_slice(
        &cli.get(b"k8s/v1/nodes/_cluster/worker-1")
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    assert_eq!(k8s_after_cordon["spec"]["unschedulable"], json!(true));

    // Drain must delete both k8s/v1/pods/default/web-0 and pods/default/web-0,
    // while leaving the DaemonSet pod intact.
    let evicted = drain_node(&mut cli, "worker-1", Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(evicted, 1);
    assert!(
        cli.get(b"k8s/v1/pods/default/web-0")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        cli.get(pod_key("default", "web-0").as_bytes())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        cli.get(b"k8s/v1/pods/kube-system/agent-ds-0")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        cli.get(pod_key("kube-system", "agent-ds-0").as_bytes())
            .await
            .unwrap()
            .is_some()
    );

    // Uncordon must clear spec.unschedulable on K8s node
    assert!(uncordon_node(&mut cli, "worker-1").await.unwrap());
    let k8s_after_uncordon: serde_json::Value = serde_json::from_slice(
        &cli.get(b"k8s/v1/nodes/_cluster/worker-1")
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    assert!(k8s_after_uncordon["spec"].get("unschedulable").is_none());

    let _ = stop_tx.send(());
    let _ = srv_handle.await;
}
