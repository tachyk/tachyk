// The cluster tests use a multi-threaded runtime, as the server does. Raft nodes perform
// synchronous disk writes, so on a single-threaded runtime a slow write by one node blocks
// heartbeats and network traffic for every other node in the same test cluster.
use bytes::Bytes;
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tachyk_raft::{PeerConfig, RaftCommand, RaftConfig, RaftNode, Role};
use tachyk_store::{KmsProvider, LocalKekProvider, Store, StoreConfig, WalConfig};
use tachyk_wal::{SNAPSHOT_FILENAME, WAL_FILENAME};
use tempfile::TempDir;
use tokio::sync::oneshot;

fn free_addr() -> SocketAddr {
    use std::sync::atomic::{AtomicU16, Ordering};
    // Allocate outside Linux's default ephemeral client range (32768..60999) so
    // parallel tests and outbound TcpStream::connect() cannot steal a node's port
    // between free_addr() and RaftNode::run() (or across kill/restart).
    static NEXT_PORT: AtomicU16 = AtomicU16::new(19_000);
    let pid_offset = ((std::process::id() % 90) as u16) * 100;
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

struct HaNode {
    id: u64,
    addr: SocketAddr,
    peers: Vec<PeerConfig>,
    dir: TempDir,
    kms: Option<Arc<dyn KmsProvider>>,
    store: Option<Arc<Store>>,
    raft: Option<Arc<RaftNode>>,
    stop_tx: Option<oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl HaNode {
    fn new_and_start(
        id: u64,
        addr: SocketAddr,
        peers: Vec<PeerConfig>,
        kms: Option<Arc<dyn KmsProvider>>,
    ) -> Self {
        let dir = TempDir::new().unwrap();
        let mut node = Self {
            id,
            addr,
            peers,
            dir,
            kms,
            store: None,
            raft: None,
            stop_tx: None,
            handle: None,
        };
        node.start();
        node
    }

    fn start(&mut self) {
        assert!(self.raft.is_none(), "node {} already running", self.id);
        let store = Arc::new(
            Store::open(
                self.dir.path(),
                StoreConfig {
                    wal: WalConfig {
                        kms: self.kms.clone(),
                        ..WalConfig::default()
                    },
                    keep_history: false,
                    ..StoreConfig::default()
                },
            )
            .unwrap(),
        );
        let cfg = RaftConfig {
            node_id: self.id,
            data_dir: self.dir.path().to_path_buf(),
            raft_addr: self.addr,
            peers: self.peers.clone(),
            heartbeat_interval_ms: 30,
            election_timeout_min_ms: 120,
            election_timeout_max_ms: 240,
            max_batch_size: 128,
            lease_duration_ms: 60,
            max_in_flight_appends: 4,
            ktls_mode: tachyk_security::KtlsMode::Off,
        };
        let raft = RaftNode::open(cfg, Arc::clone(&store)).unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let bg = Arc::clone(&raft);
        let h = tokio::spawn(async move {
            let _ = bg
                .run(async {
                    let _ = rx.await;
                })
                .await;
        });
        self.store = Some(store);
        self.raft = Some(raft);
        self.stop_tx = Some(tx);
        self.handle = Some(h);
    }

    fn is_running(&self) -> bool {
        self.raft.is_some()
    }

    fn raft(&self) -> &Arc<RaftNode> {
        self.raft.as_ref().expect("node is not running")
    }

    fn store(&self) -> &Arc<Store> {
        self.store.as_ref().expect("node is not running")
    }

    /// Simulates an abrupt node kill (stops runtime, releases TCP socket & WAL handles, keeps disk dir).
    async fn kill(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.await;
        }
        self.raft = None;
        self.store = None;
    }
}

async fn shutdown_all(mut nodes: Vec<HaNode>) {
    for n in &mut nodes {
        n.kill().await;
    }
}

fn spawn_cluster(count: usize, kms: Option<Arc<dyn KmsProvider>>) -> Vec<HaNode> {
    let addrs: Vec<SocketAddr> = (0..count).map(|_| free_addr()).collect();
    let all_peers: Vec<PeerConfig> = (0..count)
        .map(|i| PeerConfig {
            id: (i + 1) as u64,
            raft_addr: addrs[i],
        })
        .collect();
    (0..count)
        .map(|i| {
            let id = (i + 1) as u64;
            let peers = all_peers.iter().filter(|p| p.id != id).cloned().collect();
            HaNode::new_and_start(id, addrs[i], peers, kms.clone())
        })
        .collect()
}

/// Waits until exactly one running, non-isolated node in `indices` is Leader in a term >= `min_term`.
async fn wait_for_leader_in(
    nodes: &[HaNode],
    indices: &[usize],
    min_term: u64,
    timeout: Duration,
) -> (usize, u64) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let leaders: Vec<(usize, u64)> = indices
            .iter()
            .copied()
            .filter(|&i| nodes[i].is_running())
            .filter_map(|i| {
                let st = nodes[i].raft().status();
                if st.role == Role::Leader && st.term >= min_term {
                    Some((i, st.term))
                } else {
                    None
                }
            })
            .collect();
        if leaders.len() == 1 {
            return leaders[0];
        }
        if tokio::time::Instant::now() >= deadline {
            let states: Vec<_> = indices
                .iter()
                .map(|&i| {
                    if nodes[i].is_running() {
                        let st = nodes[i].raft().status();
                        format!(
                            "n{i}(role={:?},term={},commit={},last={},leader={:?})",
                            st.role, st.term, st.commit_index, st.last_log_index, st.leader_id
                        )
                    } else {
                        format!("n{i}(stopped)")
                    }
                })
                .collect();
            panic!(
                "timed out waiting for single leader in {:?} (min_term={min_term}, saw {:?}, states={:?})",
                indices, leaders, states
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_for_kv_convergence(
    nodes: &[HaNode],
    indices: &[usize],
    expected: &BTreeMap<String, String>,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let mut all_match = true;
        for &i in indices {
            if !nodes[i].is_running() {
                all_match = false;
                break;
            }
            let store = nodes[i].store();
            let live = store.list_prefix(b"");
            if live.len() != expected.len() {
                all_match = false;
                break;
            }
            for (k, v) in expected {
                match store.get(k.as_bytes()) {
                    Some(entry) if entry.value.as_ref() == v.as_bytes() => {}
                    _ => {
                        all_match = false;
                        break;
                    }
                }
            }
            if !all_match {
                break;
            }
        }
        if all_match {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            let states: Vec<_> = indices
                .iter()
                .map(|&i| {
                    if nodes[i].is_running() {
                        let st = nodes[i].raft().status();
                        let kv_len = nodes[i].store().list_prefix(b"").len();
                        format!(
                            "n{i}(role={:?},term={},commit={},last={},kv={}/{})",
                            st.role,
                            st.term,
                            st.commit_index,
                            st.last_log_index,
                            kv_len,
                            expected.len()
                        )
                    } else {
                        format!("n{i}(stopped)")
                    }
                })
                .collect();
            panic!(
                "timed out waiting for KV convergence across nodes {:?}: {:?}",
                indices, states
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn propose_durable_put(node: &Arc<RaftNode>, key: &str, value: &str) {
    node.propose(
        RaftCommand::Put {
            key: Bytes::from(key.to_owned()),
            value: Bytes::from(value.to_owned()),
        },
        true,
    )
    .await
    .unwrap_or_else(|e| panic!("durable propose for {key} failed: {e}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ha_3node_leader_kill_reelection_rpo_zero_and_rejoin() {
    let mut nodes = spawn_cluster(3, None);
    let all_idx = [0usize, 1, 2];

    let (leader1, term1) = wait_for_leader_in(&nodes, &all_idx, 1, Duration::from_secs(5)).await;

    // Commit 100 durable writes before killing the leader.
    let mut expected = BTreeMap::new();
    for i in 0..100usize {
        let k = format!("bank/tx/{i:04}");
        let v = format!("committed-before-failover-{i:04}");
        propose_durable_put(nodes[leader1].raft(), &k, &v).await;
        expected.insert(k, v);
    }

    // Abruptly kill the leader.
    nodes[leader1].kill().await;
    let survivors: Vec<usize> = all_idx.into_iter().filter(|&i| i != leader1).collect();

    // Survivors must automatically elect a new leader in a strictly higher term.
    let (leader2, term2) =
        wait_for_leader_in(&nodes, &survivors, term1 + 1, Duration::from_secs(5)).await;
    assert_ne!(leader2, leader1);
    assert!(term2 > term1);

    // RPO=0 proof: 100% of committed writes survive on BOTH surviving nodes,
    // and linearizable reads succeed on the new leader.
    let read_idx = nodes[leader2].raft().linearizable_read().await.unwrap();
    assert!(read_idx >= 100);
    wait_for_kv_convergence(&nodes, &survivors, &expected, Duration::from_secs(5)).await;

    // New writes succeed on the new leader while former leader is still down.
    for i in 100..150usize {
        let k = format!("bank/tx/{i:04}");
        let v = format!("committed-after-failover-{i:04}");
        propose_durable_put(nodes[leader2].raft(), &k, &v).await;
        expected.insert(k, v);
    }
    wait_for_kv_convergence(&nodes, &survivors, &expected, Duration::from_secs(5)).await;

    // Restart former leader from its persisted disk directory: must rejoin as Follower and catch up.
    nodes[leader1].start();
    wait_for_kv_convergence(&nodes, &all_idx, &expected, Duration::from_secs(5)).await;

    let (final_leader, _) =
        wait_for_leader_in(&nodes, &all_idx, term2, Duration::from_secs(5)).await;
    for i in all_idx {
        let st = nodes[i].raft().status();
        if i == final_leader {
            assert_eq!(st.role, Role::Leader);
        } else {
            assert_eq!(st.role, Role::Follower);
        }
    }

    shutdown_all(nodes).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ha_5node_dual_node_failure_rpo_zero_and_catchup() {
    let mut nodes = spawn_cluster(5, None);
    let all_idx = [0usize, 1, 2, 3, 4];

    let (leader1, term1) = wait_for_leader_in(&nodes, &all_idx, 1, Duration::from_secs(5)).await;

    // Commit 80 durable writes across the 5-node cluster.
    let mut expected = BTreeMap::new();
    for i in 0..80usize {
        let k = format!("ledger/acct/{i:04}");
        let v = format!("pre-dual-kill-{i:04}");
        propose_durable_put(nodes[leader1].raft(), &k, &v).await;
        expected.insert(k, v);
    }

    // Simultaneously kill 2 of 5 nodes: the current leader + 1 follower.
    let follower_to_kill = (leader1 + 1) % 5;
    nodes[leader1].kill().await;
    nodes[follower_to_kill].kill().await;

    let survivors: Vec<usize> = all_idx
        .into_iter()
        .filter(|&i| i != leader1 && i != follower_to_kill)
        .collect();
    assert_eq!(survivors.len(), 3);

    // Remaining 3/5 nodes maintain quorum and elect a new leader in a higher term.
    let (leader2, term2) =
        wait_for_leader_in(&nodes, &survivors, term1 + 1, Duration::from_secs(5)).await;
    assert!(term2 > term1);

    // RPO=0 proof: all 80 committed keys survive intact on all 3 surviving nodes.
    let _ = nodes[leader2].raft().linearizable_read().await.unwrap();
    wait_for_kv_convergence(&nodes, &survivors, &expected, Duration::from_secs(5)).await;

    // Continue serving 60 new durable writes while 2 nodes remain down.
    for i in 80..140usize {
        let k = format!("ledger/acct/{i:04}");
        let v = format!("during-dual-outage-{i:04}");
        propose_durable_put(nodes[leader2].raft(), &k, &v).await;
        expected.insert(k, v);
    }
    wait_for_kv_convergence(&nodes, &survivors, &expected, Duration::from_secs(5)).await;

    // Rejoin both killed nodes from persisted state; both must catch up to all 140 keys.
    nodes[leader1].start();
    nodes[follower_to_kill].start();
    wait_for_kv_convergence(&nodes, &all_idx, &expected, Duration::from_secs(6)).await;

    // Confirm single leader agreement across all 5 nodes.
    let (final_leader, _) =
        wait_for_leader_in(&nodes, &all_idx, term2, Duration::from_secs(5)).await;
    for i in all_idx {
        let st = nodes[i].raft().status();
        if i == final_leader {
            assert_eq!(st.role, Role::Leader);
        } else {
            assert_eq!(st.role, Role::Follower);
        }
    }

    shutdown_all(nodes).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ha_5node_network_partition_split_brain_safety_and_convergence() {
    let nodes = spawn_cluster(5, None);
    let all_idx = [0usize, 1, 2, 3, 4];

    let (old_leader, term1) = wait_for_leader_in(&nodes, &all_idx, 1, Duration::from_secs(5)).await;

    let mut expected = BTreeMap::new();
    for i in 0..40usize {
        let k = format!("state/key/{i:03}");
        let v = format!("baseline-{i:03}");
        propose_durable_put(nodes[old_leader].raft(), &k, &v).await;
        expected.insert(k, v);
    }
    wait_for_kv_convergence(&nodes, &all_idx, &expected, Duration::from_secs(5)).await;

    // Partition into minority (2 nodes: old_leader + 1 follower) vs majority (3 nodes).
    let minority_follower = (old_leader + 1) % 5;
    let minority = [old_leader, minority_follower];
    let majority: Vec<usize> = all_idx
        .into_iter()
        .filter(|i| !minority.contains(i))
        .collect();
    assert_eq!(majority.len(), 3);

    for &i in &minority {
        nodes[i].raft().set_isolated(true);
    }

    // Minority partition MUST reject conflicting writes (cannot commit without quorum).
    let minority_res = nodes[old_leader]
        .raft()
        .propose(
            RaftCommand::Put {
                key: Bytes::from_static(b"state/key/000"),
                value: Bytes::from_static(b"STALE-MINORITY-SPLIT-BRAIN-WRITE"),
            },
            true,
        )
        .await;
    assert!(
        minority_res.is_err(),
        "isolated minority leader must not commit writes"
    );
    assert!(
        nodes[old_leader].raft().linearizable_read().await.is_err(),
        "isolated minority leader must not serve linearizable reads"
    );

    // Majority (3 nodes) elects a new leader in a higher term and commits conflicting + new keys.
    let (maj_leader, term2) =
        wait_for_leader_in(&nodes, &majority, term1 + 1, Duration::from_secs(5)).await;
    assert!(term2 > term1);

    for i in 0..20usize {
        let k = format!("state/key/{i:03}");
        let v = format!("majority-overwrite-{i:03}");
        propose_durable_put(nodes[maj_leader].raft(), &k, &v).await;
        expected.insert(k, v);
    }
    for i in 40..60usize {
        let k = format!("state/key/{i:03}");
        let v = format!("majority-new-{i:03}");
        propose_durable_put(nodes[maj_leader].raft(), &k, &v).await;
        expected.insert(k, v);
    }
    wait_for_kv_convergence(&nodes, &majority, &expected, Duration::from_secs(5)).await;

    // Heal the partition: minority nodes must converge to majority leader's log with zero divergence.
    for &i in &minority {
        nodes[i].raft().set_isolated(false);
    }
    wait_for_kv_convergence(&nodes, &all_idx, &expected, Duration::from_secs(5)).await;

    // Ensure the stale minority value never appeared on any node.
    for &i in &all_idx {
        let val = nodes[i].store().get(b"state/key/000").unwrap().value;
        assert_eq!(val, Bytes::from_static(b"majority-overwrite-000"));
    }

    shutdown_all(nodes).await;
}

fn copy_dr_artifacts(src_dir: &Path, dst_dir: &Path) {
    fs::create_dir_all(dst_dir).unwrap();
    fs::copy(
        src_dir.join(SNAPSHOT_FILENAME),
        dst_dir.join(SNAPSHOT_FILENAME),
    )
    .unwrap();
    fs::copy(src_dir.join(WAL_FILENAME), dst_dir.join(WAL_FILENAME)).unwrap();
}

#[tokio::test]
async fn dr_encrypted_snapshot_and_wal_cold_restore_key_rotation_and_tamper_detection() {
    let kms_concrete = Arc::new(LocalKekProvider::new("kek-dr-v1", [0x5A; 32]).unwrap());
    let kms: Arc<dyn KmsProvider> = kms_concrete.clone();

    let nodes = spawn_cluster(3, Some(kms.clone()));
    let all_idx = [0usize, 1, 2];

    let (leader_idx, _) = wait_for_leader_in(&nodes, &all_idx, 1, Duration::from_secs(5)).await;
    assert!(nodes[leader_idx].store().wal_runtime().encrypted);

    // 1. Commit 60 durable writes under kek-dr-v1.
    let mut expected = BTreeMap::new();
    for i in 0..60usize {
        let k = format!("vault/customer/{i:04}");
        let v = format!("TOP-SECRET-IBAN-DE893704004405320130{i:02}");
        propose_durable_put(nodes[leader_idx].raft(), &k, &v).await;
        expected.insert(k, v);
    }
    wait_for_kv_convergence(&nodes, &all_idx, &expected, Duration::from_secs(5)).await;

    // 2. Take an encrypted snapshot on the leader under kek-dr-v1.
    let snap_stats = nodes[leader_idx].store().snapshot().unwrap();
    assert_eq!(snap_stats.entry_count, 60);

    // 3. Rotate KEK to kek-dr-v2 and commit 25 more durable writes (encrypted WAL frames).
    kms_concrete.rotate_key("kek-dr-v2", [0xA5; 32]).unwrap();
    for i in 60..85usize {
        let k = format!("vault/customer/{i:04}");
        let v = format!("POST-ROTATION-SECRET-SWIFT-{i:04}");
        propose_durable_put(nodes[leader_idx].raft(), &k, &v).await;
        expected.insert(k, v);
    }
    wait_for_kv_convergence(&nodes, &all_idx, &expected, Duration::from_secs(5)).await;
    nodes[leader_idx].store().flush().unwrap();

    // 4. Verify raw on-disk snapshot.bin and wal.log contain ZERO plaintext secrets.
    let leader_dir = nodes[leader_idx].dir.path().to_path_buf();
    let raw_snap = fs::read(leader_dir.join(SNAPSHOT_FILENAME)).unwrap();
    let raw_wal = fs::read(leader_dir.join(WAL_FILENAME)).unwrap();
    assert!(
        !raw_snap
            .windows(b"TOP-SECRET-IBAN".len())
            .any(|w| w == b"TOP-SECRET-IBAN"),
        "encrypted snapshot leaked plaintext"
    );
    assert!(
        !raw_wal
            .windows(b"POST-ROTATION-SECRET".len())
            .any(|w| w == b"POST-ROTATION-SECRET"),
        "encrypted WAL leaked plaintext"
    );

    // 5. Cold DR Restore onto a completely fresh directory + fresh RaftNode.
    let dr_dir = TempDir::new().unwrap();
    copy_dr_artifacts(&leader_dir, dr_dir.path());

    // Shut down original cluster to prove total independence of the cold-restored node.
    shutdown_all(nodes).await;

    let restored_store = Arc::new(
        Store::open(
            dr_dir.path(),
            StoreConfig {
                wal: WalConfig {
                    kms: Some(kms.clone()),
                    ..WalConfig::default()
                },
                keep_history: false,
                ..StoreConfig::default()
            },
        )
        .unwrap(),
    );
    assert!(restored_store.wal_runtime().encrypted);
    assert_eq!(restored_store.live_keys(), expected.len());
    for (k, v) in &expected {
        let entry = restored_store
            .get(k.as_bytes())
            .unwrap_or_else(|| panic!("missing restored key {k}"));
        assert_eq!(entry.value.as_ref(), v.as_bytes());
    }

    // Bootstrap a fresh Raft node on top of the restored store and commit a new write.
    let dr_addr = free_addr();
    let dr_raft = RaftNode::open(
        RaftConfig {
            node_id: 100,
            data_dir: dr_dir.path().to_path_buf(),
            raft_addr: dr_addr,
            peers: vec![],
            heartbeat_interval_ms: 30,
            election_timeout_min_ms: 120,
            election_timeout_max_ms: 240,
            max_batch_size: 128,
            lease_duration_ms: 60,
            max_in_flight_appends: 4,
            ktls_mode: tachyk_security::KtlsMode::Off,
        },
        Arc::clone(&restored_store),
    )
    .unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let bg = Arc::clone(&dr_raft);
    let h = tokio::spawn(async move {
        let _ = bg
            .run(async {
                let _ = rx.await;
            })
            .await;
    });
    for _ in 0..100 {
        if dr_raft.status().role == Role::Leader {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(dr_raft.status().role, Role::Leader);
    propose_durable_put(&dr_raft, "vault/customer/post-dr", "restored-and-writable").await;
    assert_eq!(
        restored_store.get(b"vault/customer/post-dr").unwrap().value,
        Bytes::from_static(b"restored-and-writable")
    );
    let _ = tx.send(());
    let _ = h.await;
    drop(dr_raft);
    drop(restored_store);

    // 6. Tamper detection: flipping a single bit in encrypted snapshot.bin MUST fail restore.
    let tamper_snap_dir = TempDir::new().unwrap();
    copy_dr_artifacts(dr_dir.path(), tamper_snap_dir.path());
    let snap_path = tamper_snap_dir.path().join(SNAPSHOT_FILENAME);
    let mut bad_snap = fs::read(&snap_path).unwrap();
    let last_s = bad_snap.len() - 1;
    bad_snap[last_s] ^= 0x01;
    fs::write(&snap_path, &bad_snap).unwrap();
    assert!(
        Store::open(
            tamper_snap_dir.path(),
            StoreConfig {
                wal: WalConfig {
                    kms: Some(kms.clone()),
                    ..WalConfig::default()
                },
                ..StoreConfig::default()
            }
        )
        .is_err(),
        "tampered encrypted snapshot must be rejected"
    );

    // 7. Tamper detection: flipping a single bit in encrypted wal.log MUST fail restore.
    let tamper_wal_dir = TempDir::new().unwrap();
    copy_dr_artifacts(dr_dir.path(), tamper_wal_dir.path());
    let wal_path = tamper_wal_dir.path().join(WAL_FILENAME);
    let mut bad_wal = fs::read(&wal_path).unwrap();
    let last_w = bad_wal.len() - 1;
    bad_wal[last_w] ^= 0x80;
    fs::write(&wal_path, &bad_wal).unwrap();
    assert!(
        Store::open(
            tamper_wal_dir.path(),
            StoreConfig {
                wal: WalConfig {
                    kms: Some(kms.clone()),
                    ..WalConfig::default()
                },
                ..StoreConfig::default()
            }
        )
        .is_err(),
        "tampered encrypted WAL must be rejected"
    );

    // 8. Missing or wrong KEK MUST fail restore cleanly.
    let nokey_dir = TempDir::new().unwrap();
    copy_dr_artifacts(dr_dir.path(), nokey_dir.path());
    assert!(Store::open(nokey_dir.path(), StoreConfig::default()).is_err());

    let wrong_kms: Arc<dyn KmsProvider> =
        Arc::new(LocalKekProvider::new("kek-dr-v1", [0xFF; 32]).unwrap());
    assert!(
        Store::open(
            nokey_dir.path(),
            StoreConfig {
                wal: WalConfig {
                    kms: Some(wrong_kms),
                    ..WalConfig::default()
                },
                ..StoreConfig::default()
            }
        )
        .is_err(),
        "wrong KEK must fail authentication"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_3node_concurrent_follower_writes_survive_leader_kill() {
    let mut nodes = spawn_cluster(3, None);
    let all_idx = [0usize, 1, 2];
    let (leader_idx, _term1) =
        wait_for_leader_in(&nodes, &all_idx, 1, Duration::from_secs(5)).await;
    let followers: Vec<usize> = all_idx.into_iter().filter(|&i| i != leader_idx).collect();

    let ok_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let err_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::new();
    for worker in 0..6usize {
        let target = Arc::clone(nodes[followers[worker % followers.len()]].raft());
        let ok = Arc::clone(&ok_count);
        let err = Arc::clone(&err_count);
        handles.push(tokio::spawn(async move {
            for seq in 0..10usize {
                let cmd = RaftCommand::Put {
                    key: Bytes::from(format!("ha/concurrent/{worker}/{seq}")),
                    value: Bytes::from(format!("v-{worker}-{seq}")),
                };
                match target.propose(cmd, false).await {
                    Ok(_) => {
                        ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(_) => {
                        err.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }));
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    nodes[leader_idx].kill().await;

    for h in handles {
        h.await.unwrap();
    }
    let ok = ok_count.load(std::sync::atomic::Ordering::Relaxed);
    let err = err_count.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        ok >= 55 && err <= 5,
        "concurrent follower writes must ride through leader kill with near-zero errors: ok={ok}, err={err}"
    );

    for n in &mut nodes {
        n.kill().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ha_3node_store_replicator_rejects_minority_split_brain_writes_and_reconciles_on_heal() {
    let mut nodes = spawn_cluster(3, None);
    let all_idx = [0usize, 1, 2];

    for node in &nodes {
        node.raft().attach_store_replicator(false);
    }

    let (leader_idx, term1) = wait_for_leader_in(&nodes, &all_idx, 1, Duration::from_secs(5)).await;
    let majority_idx: Vec<usize> = all_idx.into_iter().filter(|&i| i != leader_idx).collect();

    // Seed baseline writes through both leader and follower Stores.
    let mut expected = BTreeMap::new();
    for i in 0..4usize {
        let key = format!("k8s/v1/configmaps/enterprise/baseline-{i:02}");
        let val = format!("baseline-payload-{i:02}");
        let writer = if i % 2 == 0 {
            leader_idx
        } else {
            majority_idx[0]
        };
        nodes[writer]
            .store()
            .put(key.clone().into_bytes(), val.clone().into_bytes())
            .expect("baseline replicated put must succeed");
        expected.insert(key, val);
    }

    // Isolate the current leader (1-node minority vs 2-node majority).
    nodes[leader_idx].raft().set_isolated(true);

    // Wait for the 2-node majority to elect a new leader in a higher term.
    let (new_leader_idx, _term2) =
        wait_for_leader_in(&nodes, &majority_idx, term1 + 1, Duration::from_secs(5)).await;
    assert_ne!(new_leader_idx, leader_idx);

    // Attempt mutating writes directly on the isolated minority node's Store.
    // Both put and delete MUST be rejected with StoreError::Replication and never applied locally.
    let illegal_key = b"k8s/v1/configmaps/enterprise/zdl-split-brain-illegal";
    let put_err = nodes[leader_idx]
        .store()
        .put(illegal_key.to_vec(), b"illegal-minority-write".to_vec());
    assert!(
        matches!(put_err, Err(tachyk_store::StoreError::Replication(_))),
        "isolated minority put must fail with replication error"
    );
    assert!(
        nodes[leader_idx].store().get(illegal_key).is_none(),
        "rejected minority write must never be applied to local store"
    );

    let baseline0 = b"k8s/v1/configmaps/enterprise/baseline-00";
    let del_err = nodes[leader_idx].store().delete(baseline0);
    assert!(
        matches!(del_err, Err(tachyk_store::StoreError::Replication(_))),
        "isolated minority delete must fail with replication error"
    );
    assert!(
        nodes[leader_idx].store().get(baseline0).is_some(),
        "rejected minority delete must not remove local key"
    );

    // Majority partition must continue accepting & committing writes cleanly.
    for i in 0..5usize {
        let key = format!("k8s/v1/configmaps/enterprise/majority-{i:02}");
        let val = format!("majority-payload-{i:02}");
        let target = majority_idx[i % majority_idx.len()];
        nodes[target]
            .store()
            .put(key.clone().into_bytes(), val.clone().into_bytes())
            .expect("majority partition write must commit cleanly");
        expected.insert(key, val);
    }

    // Heal the partition and wait for the formerly isolated node to reconcile.
    nodes[leader_idx].raft().set_isolated(false);
    let heal_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let all_synced = nodes.iter().all(|n| {
            expected.iter().all(|(k, v)| {
                n.store()
                    .get(k.as_bytes())
                    .is_some_and(|e| e.value.as_ref() == v.as_bytes())
            })
        });
        if all_synced {
            break;
        }
        assert!(
            tokio::time::Instant::now() < heal_deadline,
            "rejoined minority node did not converge with majority state"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Illegal minority write must not exist on any node after heal.
    for (idx, n) in nodes.iter().enumerate() {
        assert!(
            n.store().get(illegal_key).is_none(),
            "illegal minority key must not exist on node {idx}"
        );
        for (k, v) in &expected {
            let got = n.store().get(k.as_bytes());
            assert!(
                got.is_some_and(|e| e.value.as_ref() == v.as_bytes()),
                "missing or diverged key on node {idx}"
            );
        }
    }

    for n in &mut nodes {
        n.kill().await;
    }
}
