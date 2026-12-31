use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tachyk_raft::rpc::{RaftRpc, send_one_shot_rpc};
use tachyk_raft::{PeerConfig, RaftCommand, RaftConfig, RaftNode, Role};
use tachyk_store::{Store, StoreConfig};
use tokio::net::TcpListener;

async fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

#[tokio::test]
async fn dynamic_membership_add_remove_voter_and_persist() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let addr1 = free_addr().await;
    let addr2 = free_addr().await;

    let store1 = Arc::new(Store::open(dir1.path(), StoreConfig::default()).unwrap());
    let cfg1 = RaftConfig {
        node_id: 1,
        data_dir: dir1.path().to_path_buf(),
        raft_addr: addr1,
        peers: vec![],
        heartbeat_interval_ms: 40,
        election_timeout_min_ms: 120,
        election_timeout_max_ms: 200,
        max_batch_size: 64,
        lease_duration_ms: 0,
        max_in_flight_appends: 4,
        ktls_mode: tachyk_security::KtlsMode::Off,
    };
    let node1 = RaftNode::open(cfg1.clone(), Arc::clone(&store1)).unwrap();
    let (tx1, rx1) = tokio::sync::oneshot::channel::<()>();
    let n1_run = Arc::clone(&node1);
    let t1 = tokio::spawn(async move {
        let _ = n1_run
            .run(async {
                let _ = rx1.await;
            })
            .await;
    });

    // Wait for node1 to elect itself leader
    for _ in 0..150 {
        if node1.status().role == Role::Leader {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(node1.status().role, Role::Leader);

    // Start node2 knowing node1
    let store2 = Arc::new(Store::open(dir2.path(), StoreConfig::default()).unwrap());
    let cfg2 = RaftConfig {
        node_id: 2,
        data_dir: dir2.path().to_path_buf(),
        raft_addr: addr2,
        peers: vec![PeerConfig {
            id: 1,
            raft_addr: addr1,
        }],
        heartbeat_interval_ms: 40,
        election_timeout_min_ms: 200,
        election_timeout_max_ms: 350,
        max_batch_size: 64,
        lease_duration_ms: 0,
        max_in_flight_appends: 4,
        ktls_mode: tachyk_security::KtlsMode::Off,
    };
    let node2 = RaftNode::open(cfg2, Arc::clone(&store2)).unwrap();
    let (tx2, rx2) = tokio::sync::oneshot::channel::<()>();
    let n2_run = Arc::clone(&node2);
    let t2 = tokio::spawn(async move {
        let _ = n2_run
            .run(async {
                let _ = rx2.await;
            })
            .await;
    });
    // Wait until node2's RPC listener is actually bound before joining.
    for _ in 0..150 {
        if tokio::net::TcpStream::connect(addr2).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Add node2 via MembershipChangeReq RPC (same path as `tachyk join`)
    let join_resp = send_one_shot_rpc(
        addr1,
        &RaftRpc::MembershipChangeReq {
            add: true,
            node_id: 2,
            raft_addr: Some(addr2),
        },
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    match join_resp {
        RaftRpc::MembershipChangeResp { ok, error, .. } => {
            assert!(ok, "join failed: {error}");
        }
        other => panic!("unexpected resp: {other:?}"),
    }
    assert_eq!(node1.peers().len(), 1);
    assert_eq!(node1.peers()[0].id, 2);

    // Write replicates to node2
    node1
        .propose(
            RaftCommand::Put {
                key: Bytes::from_static(b"k/dyn"),
                value: Bytes::from_static(b"v1"),
            },
            true,
        )
        .await
        .unwrap_or_else(|e| {
            panic!(
                "write after adding voter failed: {e}; leader: {}; new voter: {}",
                node1.status().format_summary(),
                node2.status().format_summary()
            )
        });

    for _ in 0..150 {
        if store2.get(b"k/dyn").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        store2.get(b"k/dyn").unwrap().value,
        Bytes::from_static(b"v1")
    );

    // Verify peer list persisted on disk for node1
    let reopened = RaftNode::open(cfg1, Arc::clone(&store1)).unwrap();
    assert_eq!(reopened.peers().len(), 1);
    assert_eq!(reopened.peers()[0].id, 2);

    // Remove node2 via MembershipChangeReq RPC (same path as `tachyk leave`)
    let leave_resp = send_one_shot_rpc(
        addr1,
        &RaftRpc::MembershipChangeReq {
            add: false,
            node_id: 2,
            raft_addr: None,
        },
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    match leave_resp {
        RaftRpc::MembershipChangeResp { ok, error, .. } => {
            assert!(ok, "leave failed: {error}");
        }
        other => panic!("unexpected resp: {other:?}"),
    }
    assert!(node1.peers().is_empty());

    let _ = tx1.send(());
    let _ = tx2.send(());
    let _ = t1.await;
    let _ = t2.await;
}
