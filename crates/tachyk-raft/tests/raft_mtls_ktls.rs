use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tachyk_raft::{PeerConfig, RaftCommand, RaftConfig, RaftNode, Role};
use tachyk_security::{
    KtlsCapabilities, KtlsComponent, KtlsMode, build_client_tls_config, build_server_tls_config,
    init_cluster_certs, ktls_metrics_snapshot,
};
use tachyk_store::{Store, StoreConfig};

fn free_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

#[tokio::test]
async fn three_node_raft_mtls_with_ktls_auto_replicates() {
    let dir = tempfile::tempdir().unwrap();
    let cert_dir = dir.path().join("certs");
    init_cluster_certs(&cert_dir).unwrap();

    let server_tls = build_server_tls_config(
        &cert_dir.join("server.crt"),
        &cert_dir.join("server.key"),
        &cert_dir.join("ca.crt"),
    )
    .unwrap();
    let client_tls = build_client_tls_config(
        &cert_dir.join("ca.crt"),
        &cert_dir.join("admin.crt"),
        &cert_dir.join("admin.key"),
    )
    .unwrap();

    let addrs = [free_addr(), free_addr(), free_addr()];
    let mut nodes = Vec::new();
    let mut stores = Vec::new();
    let mut stops = Vec::new();
    let mut handles = Vec::new();

    let before_srv = ktls_metrics_snapshot(KtlsComponent::RaftServer);
    let before_cli = ktls_metrics_snapshot(KtlsComponent::RaftClient);

    for i in 0..3 {
        let id = (i + 1) as u64;
        let peers: Vec<PeerConfig> = (0..3)
            .filter(|&j| j != i)
            .map(|j| PeerConfig {
                id: (j + 1) as u64,
                raft_addr: addrs[j],
            })
            .collect();
        let data_dir = dir.path().join(format!("node-{id}"));
        let store = Arc::new(Store::open(&data_dir, StoreConfig::default()).unwrap());
        let cfg = RaftConfig {
            node_id: id,
            data_dir,
            raft_addr: addrs[i],
            peers,
            heartbeat_interval_ms: 40,
            election_timeout_min_ms: 150,
            election_timeout_max_ms: 300,
            max_batch_size: 64,
            lease_duration_ms: 75,
            max_in_flight_appends: 4,
            ktls_mode: KtlsMode::Auto,
        };
        let node = RaftNode::open_with_tls(
            cfg,
            Arc::clone(&store),
            Some(tachyk_raft::RaftTlsConfig {
                server_config: Arc::clone(&server_tls),
                client_config: Arc::clone(&client_tls),
                server_name: "localhost".to_string(),
            }),
        )
        .unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let bg = Arc::clone(&node);
        let handle = tokio::spawn(async move {
            let _ = bg
                .run(async {
                    let _ = rx.await;
                })
                .await;
        });
        nodes.push(node);
        stores.push(store);
        stops.push(tx);
        handles.push(handle);
    }

    // Wait for leader election over mTLS / kTLS
    let mut leader_idx = None;
    for _ in 0..100 {
        if let Some(idx) = nodes.iter().position(|n| n.status().role == Role::Leader) {
            leader_idx = Some(idx);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let leader_idx = leader_idx.expect("3-node mTLS Raft cluster must elect a leader");

    // Replicate a write through the leader and verify all 3 stores apply it
    nodes[leader_idx]
        .propose(
            RaftCommand::Put {
                key: bytes::Bytes::from_static(b"raft/ktls"),
                value: bytes::Bytes::from_static(b"replicated-ok"),
            },
            false,
        )
        .await
        .unwrap();

    for store in &stores {
        let mut ok = false;
        for _ in 0..60 {
            if let Some(v) = store.get(b"raft/ktls")
                && v.value.as_ref() == b"replicated-ok"
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ok, "all Raft nodes must replicate the mTLS/kTLS write");
    }

    let after_srv = ktls_metrics_snapshot(KtlsComponent::RaftServer);
    let after_cli = ktls_metrics_snapshot(KtlsComponent::RaftClient);
    let caps = KtlsCapabilities::probe();
    if caps.any_supported() && !caps.fips_blocked {
        assert!(after_srv.offloaded_total > before_srv.offloaded_total);
        assert!(after_cli.offloaded_total > before_cli.offloaded_total);
    } else {
        assert!(after_srv.fallback_total > before_srv.fallback_total);
        assert!(after_cli.fallback_total > before_cli.fallback_total);
    }

    for tx in stops {
        let _ = tx.send(());
    }
    for h in handles {
        let _ = h.await;
    }
}
