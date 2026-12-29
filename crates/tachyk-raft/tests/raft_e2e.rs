use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tachyk_raft::{PeerConfig, RaftCommand, RaftConfig, RaftError, RaftNode, Role};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::sync::oneshot;

// Ports are taken from below the ephemeral range and stay reserved while a
// listener is held, so parallel tests cannot be handed the same port between
// allocation and the node actually binding it.
struct PortPool {
    next: u16,
    held: Vec<std::net::TcpListener>,
}

fn port_pool() -> &'static std::sync::Mutex<PortPool> {
    static POOL: std::sync::OnceLock<std::sync::Mutex<PortPool>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        std::sync::Mutex::new(PortPool {
            next: 21000,
            held: Vec::new(),
        })
    })
}

fn free_addr() -> SocketAddr {
    let mut pool = port_pool().lock().unwrap();
    loop {
        let port = pool.next;
        pool.next = port.checked_add(1).expect("test port range exhausted");
        assert!(port < 32768, "test port range exhausted");
        if let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", port)) {
            let addr = listener.local_addr().unwrap();
            pool.held.push(listener);
            return addr;
        }
    }
}

fn release_addr(addr: SocketAddr) {
    let mut pool = port_pool().lock().unwrap();
    if let Some(i) = pool
        .held
        .iter()
        .position(|l| l.local_addr().map(|a| a.port()).ok() == Some(addr.port()))
    {
        pool.held.swap_remove(i);
    }
}

struct TestNode {
    _dir: TempDir,
    store: Arc<Store>,
    raft: Arc<RaftNode>,
    stop_tx: Option<oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl TestNode {
    fn start(id: u64, addr: SocketAddr, peers: Vec<PeerConfig>) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(
            Store::open(
                dir.path(),
                StoreConfig {
                    keep_history: false,
                    ..StoreConfig::default()
                },
            )
            .unwrap(),
        );
        let cfg = RaftConfig {
            node_id: id,
            data_dir: dir.path().to_path_buf(),
            raft_addr: addr,
            peers,
            heartbeat_interval_ms: 30,
            election_timeout_min_ms: 120,
            election_timeout_max_ms: 240,
            max_batch_size: 128,
            lease_duration_ms: 60,
            max_in_flight_appends: 4,
            tls_server_config: None,
            tls_client_config: None,
            ktls_mode: tachyk_security::KtlsMode::Off,
        };
        let raft = RaftNode::open(cfg, Arc::clone(&store)).unwrap();
        release_addr(addr);
        let (tx, rx) = oneshot::channel::<()>();
        let bg = Arc::clone(&raft);
        let h = tokio::spawn(async move {
            let _ = bg
                .run(async {
                    let _ = rx.await;
                })
                .await;
        });
        Self {
            _dir: dir,
            store,
            raft,
            stop_tx: Some(tx),
            handle: Some(h),
        }
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.await;
        }
    }
}

/// Generous wall-clock budget: under CPU starvation elections and heartbeats
/// are delayed well beyond the nominal election timeout, but they still converge.
const LEADER_WAIT: Duration = Duration::from_secs(30);

async fn wait_for_leader(nodes: &[TestNode], timeout: Duration) -> usize {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let leaders: Vec<usize> = nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.raft.status().role == Role::Leader)
            .map(|(i, _)| i)
            .collect();
        if leaders.len() == 1 {
            // A node can report Leader before followers have applied the first
            // heartbeat. Until then a follower has no leader_id and forwarding
            // a write returns NoLeader, so wait until every member agrees.
            let leader_id = nodes[leaders[0]].raft.node_id();
            let leader_term = nodes[leaders[0]].raft.status().term;
            let followers_know_leader = nodes.iter().enumerate().all(|(i, n)| {
                if i == leaders[0] {
                    return true;
                }
                let st = n.raft.status();
                st.role != Role::Leader && st.leader_id == Some(leader_id) && st.term == leader_term
            });
            if followers_know_leader {
                return leaders[0];
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for single leader (saw {:?})",
            leaders
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn propose_with_retry(
    node: &RaftNode,
    cmd: RaftCommand,
    durable: bool,
) -> Result<(u64, u64), RaftError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        match node.propose(cmd.clone(), durable).await {
            // Leadership changes and transient quorum loss are retryable: the
            // cluster elects a leader and the write can be forwarded to it.
            Err(RaftError::NoLeader | RaftError::NotLeader(_) | RaftError::NoQuorum)
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            other => return other,
        }
    }
}

#[tokio::test]
async fn raft_e2e_3node_election_replication_and_follower_forwarding() {
    let addrs = [free_addr(), free_addr(), free_addr()];
    let all_peers: Vec<PeerConfig> = (0..3)
        .map(|i| PeerConfig {
            id: (i + 1) as u64,
            raft_addr: addrs[i],
        })
        .collect();

    let nodes: Vec<TestNode> = (0..3)
        .map(|i| {
            let id = (i + 1) as u64;
            let peers = all_peers.iter().filter(|p| p.id != id).cloned().collect();
            TestNode::start(id, addrs[i], peers)
        })
        .collect();

    let leader_idx = wait_for_leader(&nodes, LEADER_WAIT).await;
    let follower_idx = (leader_idx + 1) % 3;

    // Concurrent writes to BOTH leader and follower (follower transparently forwards to leader!)
    let mut tasks = Vec::new();
    for i in 0..40usize {
        let target = if i % 2 == 0 {
            Arc::clone(&nodes[leader_idx].raft)
        } else {
            Arc::clone(&nodes[follower_idx].raft)
        };
        tasks.push(tokio::spawn(async move {
            let k = Bytes::from(format!("k/{i:03}"));
            let v = Bytes::from(format!("v/{i:03}"));
            propose_with_retry(&target, RaftCommand::Put { key: k, value: v }, true)
                .await
                .unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    // Delete a few keys
    for i in 0..5usize {
        propose_with_retry(
            &nodes[leader_idx].raft,
            RaftCommand::Delete {
                key: Bytes::from(format!("k/{i:03}")),
            },
            true,
        )
        .await
        .unwrap();
    }

    // Wait until every node has applied the committed writes and deletes.
    let deadline = tokio::time::Instant::now() + LEADER_WAIT;
    loop {
        let caught_up = nodes.iter().all(|n| {
            (0..5usize).all(|i| n.store.get(format!("k/{i:03}").as_bytes()).is_none())
                && (5..40usize).all(|i| n.store.get(format!("k/{i:03}").as_bytes()).is_some())
        });
        if caught_up || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for n in &nodes {
        for i in 0..5usize {
            assert!(
                n.store.get(format!("k/{i:03}").as_bytes()).is_none(),
                "node {} still has deleted key k/{i:03}",
                n.raft.node_id()
            );
        }
        for i in 5..40usize {
            let got = n
                .store
                .get(format!("k/{i:03}").as_bytes())
                .unwrap_or_else(|| panic!("node {} missing k/{i:03}", n.raft.node_id()));
            assert_eq!(got.value, Bytes::from(format!("v/{i:03}")));
        }
    }

    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn raft_e2e_split_brain_minority_refuses_writes_and_heals_cleanly() {
    let addrs = [free_addr(), free_addr(), free_addr()];
    let all_peers: Vec<PeerConfig> = (0..3)
        .map(|i| PeerConfig {
            id: (i + 1) as u64,
            raft_addr: addrs[i],
        })
        .collect();

    let nodes: Vec<TestNode> = (0..3)
        .map(|i| {
            let id = (i + 1) as u64;
            let peers = all_peers.iter().filter(|p| p.id != id).cloned().collect();
            TestNode::start(id, addrs[i], peers)
        })
        .collect();

    let leader_idx = wait_for_leader(&nodes, LEADER_WAIT).await;
    // Isolate the current leader (1-of-3 minority!) -> remaining 2 must elect a new leader!
    nodes[leader_idx].raft.set_isolated(true);

    // Minority node MUST refuse writes (never falsely ACK!)
    let minority_res = nodes[leader_idx]
        .raft
        .propose(
            RaftCommand::Put {
                key: Bytes::from_static(b"split/bad"),
                value: Bytes::from_static(b"should-fail"),
            },
            true,
        )
        .await;
    assert!(
        minority_res.is_err(),
        "isolated minority node must NOT commit writes!"
    );

    // Remaining 2-of-3 majority elects a new leader and commits writes cleanly
    let majority: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let deadline = tokio::time::Instant::now() + LEADER_WAIT;
    let new_leader = loop {
        if let Some(&idx) = majority
            .iter()
            .find(|&&i| nodes[i].raft.status().role == Role::Leader)
        {
            break idx;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "majority failed to elect new leader"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    for i in 0..20usize {
        propose_with_retry(
            &nodes[new_leader].raft,
            RaftCommand::Put {
                key: Bytes::from(format!("maj/{i:02}")),
                value: Bytes::from("ok"),
            },
            true,
        )
        .await
        .unwrap();
    }

    // Heal partition -> isolated node rejoins, steps down, catches up, and has 0 divergence!
    nodes[leader_idx].raft.set_isolated(false);
    // Wait until the rejoined node has caught up with the majority writes.
    let deadline = tokio::time::Instant::now() + LEADER_WAIT;
    loop {
        let caught_up = nodes
            .iter()
            .all(|n| (0..20usize).all(|i| n.store.get(format!("maj/{i:02}").as_bytes()).is_some()));
        if caught_up || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    for n in &nodes {
        assert!(
            n.store.get(b"split/bad").is_none(),
            "uncommitted minority write leaked!"
        );
        for i in 0..20usize {
            assert_eq!(
                n.store
                    .get(format!("maj/{i:02}").as_bytes())
                    .unwrap_or_else(|| panic!("node {} missing maj/{i:02}", n.raft.node_id()))
                    .value,
                Bytes::from_static(b"ok")
            );
        }
    }

    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn raft_e2e_install_snapshot_lagging_follower_catchup() {
    let addrs = [free_addr(), free_addr(), free_addr()];
    let all_peers: Vec<PeerConfig> = (0..3)
        .map(|i| PeerConfig {
            id: (i + 1) as u64,
            raft_addr: addrs[i],
        })
        .collect();

    // Start only nodes 1 and 2 initially (2-of-3 quorum)
    let mut nodes: Vec<TestNode> = (0..2)
        .map(|i| {
            let id = (i + 1) as u64;
            let peers = all_peers.iter().filter(|p| p.id != id).cloned().collect();
            TestNode::start(id, addrs[i], peers)
        })
        .collect();

    let leader_idx = wait_for_leader(&nodes, LEADER_WAIT).await;
    for i in 0..100usize {
        propose_with_retry(
            &nodes[leader_idx].raft,
            RaftCommand::Put {
                key: Bytes::from(format!("snap/{i:03}")),
                value: Bytes::from(format!("val-{i:03}")),
            },
            false,
        )
        .await
        .unwrap();
    }

    // Compact leader's Raft log -> forces InstallSnapshot when node 3 joins!
    let compacted = nodes[leader_idx].raft.compact_log().unwrap();
    assert!(compacted >= 100);

    // Now start node 3 from a brand-new empty directory
    let peers3 = all_peers.iter().filter(|p| p.id != 3).cloned().collect();
    nodes.push(TestNode::start(3, addrs[2], peers3));

    // Commit 10 more keys after snapshot
    for i in 100..110usize {
        propose_with_retry(
            &nodes[leader_idx].raft,
            RaftCommand::Put {
                key: Bytes::from(format!("snap/{i:03}")),
                value: Bytes::from(format!("val-{i:03}")),
            },
            true,
        )
        .await
        .unwrap();
    }

    // Verify node 3 caught up completely via InstallSnapshot + AppendEntries!
    let deadline = tokio::time::Instant::now() + LEADER_WAIT;
    loop {
        if nodes[2].store.get(b"snap/109").is_some() && nodes[2].store.get(b"snap/000").is_some() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "node 3 failed to catch up via InstallSnapshot"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    for i in 0..110usize {
        let got = nodes[2]
            .store
            .get(format!("snap/{i:03}").as_bytes())
            .unwrap();
        assert_eq!(got.value, Bytes::from(format!("val-{i:03}")));
    }

    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn leader_lease_read_fast_path_and_pipelined_parallel_appends() {
    // Verify lease duration is strictly clamped below election_timeout_min_ms.
    let mut probe_cfg = RaftConfig {
        node_id: 99,
        data_dir: std::env::temp_dir(),
        raft_addr: "127.0.0.1:0".parse().unwrap(),
        peers: Vec::new(),
        heartbeat_interval_ms: 30,
        election_timeout_min_ms: 120,
        election_timeout_max_ms: 240,
        max_batch_size: 64,
        lease_duration_ms: 500, // intentionally exceeds election_timeout_min_ms
        max_in_flight_appends: 4,
        tls_server_config: None,
        tls_client_config: None,
        ktls_mode: tachyk_security::KtlsMode::Off,
    };
    assert!(probe_cfg.effective_lease_duration() < Duration::from_millis(120));
    probe_cfg.lease_duration_ms = 0;
    assert_eq!(
        probe_cfg.effective_lease_duration(),
        Duration::from_millis(60)
    );

    let addrs = [free_addr(), free_addr(), free_addr()];
    let all_peers: Vec<PeerConfig> = (0..3)
        .map(|i| PeerConfig {
            id: (i + 1) as u64,
            raft_addr: addrs[i],
        })
        .collect();

    let nodes: Vec<TestNode> = (0..3)
        .map(|i| {
            let id = (i + 1) as u64;
            let peers = all_peers.iter().filter(|p| p.id != id).cloned().collect();
            TestNode::start(id, addrs[i], peers)
        })
        .collect();

    let leader_idx = wait_for_leader(&nodes, LEADER_WAIT).await;
    let leader = Arc::clone(&nodes[leader_idx].raft);

    // Fire 32 concurrent proposals to exercise pipelined parallel AppendEntries fan-out.
    let mut handles = Vec::new();
    for i in 0..32u64 {
        let l = Arc::clone(&leader);
        handles.push(tokio::spawn(async move {
            propose_with_retry(
                &l,
                RaftCommand::Put {
                    key: Bytes::from(format!("pipe/k{i:03}")),
                    value: Bytes::from(format!("v{i:03}")),
                },
                false,
            )
            .await
        }));
    }
    for h in handles {
        h.await.unwrap().expect("pipelined proposal failed");
    }

    // Leader must hold a valid monotonic lease after quorum commits and serve 0-RTT linearizable reads.
    assert!(leader.has_valid_lease());
    let read_idx = leader.linearizable_read().await.expect("lease read failed");
    assert!(read_idx >= 32);

    // Isolating the leader immediately invalidates its lease.
    leader.set_isolated(true);
    assert!(!leader.has_valid_lease());
    assert!(leader.linearizable_read().await.is_err());

    leader.set_isolated(false);
    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn graceful_step_down_hands_leadership_to_a_peer() {
    let addrs = [free_addr(), free_addr(), free_addr()];
    let all_peers: Vec<PeerConfig> = (0..3)
        .map(|i| PeerConfig {
            id: (i + 1) as u64,
            raft_addr: addrs[i],
        })
        .collect();

    let nodes: Vec<TestNode> = (0..3)
        .map(|i| {
            let id = (i + 1) as u64;
            let peers = all_peers.iter().filter(|p| p.id != id).cloned().collect();
            TestNode::start(id, addrs[i], peers)
        })
        .collect();

    // Repeat the hand-off so a timing-dependent re-election by the former
    // leader cannot slip through unnoticed.
    for round in 0..12 {
        let leader_idx = wait_for_leader(&nodes, LEADER_WAIT).await;
        let leader_id = nodes[leader_idx].raft.node_id();
        assert!(
            nodes[leader_idx].raft.step_down(),
            "round {round}: leader {leader_id} refused to step down"
        );

        let deadline = tokio::time::Instant::now() + LEADER_WAIT;
        let mut new_leader = None;
        while tokio::time::Instant::now() < deadline {
            new_leader = nodes
                .iter()
                .find(|n| n.raft.node_id() != leader_id && n.raft.status().role == Role::Leader)
                .map(|n| n.raft.node_id());
            if new_leader.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            new_leader.is_some(),
            "round {round}: no peer took over leadership from {leader_id} after step_down"
        );
    }

    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test]
async fn cluster_status_reports_all_peers_up_from_every_node() {
    let addrs = [free_addr(), free_addr(), free_addr()];
    let all_peers: Vec<PeerConfig> = (0..3)
        .map(|i| PeerConfig {
            id: (i + 1) as u64,
            raft_addr: addrs[i],
        })
        .collect();
    let nodes: Vec<TestNode> = (0..3)
        .map(|i| {
            let id = (i + 1) as u64;
            let peers = all_peers.iter().filter(|p| p.id != id).cloned().collect();
            TestNode::start(id, addrs[i], peers)
        })
        .collect();

    let leader_idx = wait_for_leader(&nodes, LEADER_WAIT).await;

    // Followers only exchange Raft RPCs with the leader. Vote responses recorded
    // during the election expire after 2 * election_timeout_max_ms (480 ms here),
    // so wait well past that window: before the fix, each follower then reported
    // the other follower as down.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    for n in &nodes {
        let st = n.raft.status();
        assert_eq!(st.peer_health.len(), 2, "node {} peers", st.node_id);
        for (peer, up) in &st.peer_health {
            assert!(
                *up,
                "node {} ({}) reports peer {peer} down: {}",
                st.node_id,
                st.role,
                st.format_summary()
            );
        }
    }
    assert!(
        nodes.iter().any(|n| n.raft.status().role == Role::Follower),
        "expected followers in a 3-node cluster"
    );

    // A follower that really stops must still be reported down by the leader
    // and by the other follower.
    let stopped_idx = (0..3)
        .find(|&i| i != leader_idx)
        .expect("a follower exists");
    let stopped_id = nodes[stopped_idx].raft.node_id();
    let mut stopped = None;
    let mut remaining = Vec::new();
    for (i, n) in nodes.into_iter().enumerate() {
        if i == stopped_idx {
            stopped = Some(n);
        } else {
            remaining.push(n);
        }
    }
    stopped.expect("stopped follower").shutdown().await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let reports: Vec<(u64, bool)> = remaining
            .iter()
            .map(|n| {
                let st = n.raft.status();
                let down = st
                    .peer_health
                    .iter()
                    .any(|(id, up)| *id == stopped_id && !*up);
                (st.node_id, down)
            })
            .collect();
        if reports.iter().all(|(_, down)| *down) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "stopped peer {stopped_id} not reported down by every remaining node: {reports:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    for n in remaining {
        n.shutdown().await;
    }
}
