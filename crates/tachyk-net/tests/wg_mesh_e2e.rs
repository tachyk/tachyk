use std::net::SocketAddr;
use std::sync::Arc;
use tachyk_net::overlay::{OverlayConfig, diff_plans};
use tachyk_net::wg_mesh::{
    WgEndpointUpdate, WgKeyPair, WgMeshError, WgMeshRegistry, WgPeerRegistration, WgRelayClient,
    WgUdpRelay, ensure_local_keypair, render_wg_mesh_plan,
};
use tachyk_store::{Store, StoreConfig};

fn open_store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    (dir, store)
}

#[test]
fn three_node_mesh_convergence_and_endpoint_rotation() {
    let (_dir, store) = open_store();
    let key_dir = tempfile::tempdir().unwrap();
    let reg = WgMeshRegistry::new(None);

    let kp1 = ensure_local_keypair(&key_dir.path().join("node-1.key")).unwrap();
    let kp2 = ensure_local_keypair(&key_dir.path().join("node-2.key")).unwrap();
    let kp3 = ensure_local_keypair(&key_dir.path().join("node-3.key")).unwrap();

    // Private keys must never appear in the control-plane store.
    for (name, kp, ip, cidr) in [
        ("node-1", &kp1, "10.0.0.1:51820", "10.244.1.0/24"),
        ("node-2", &kp2, "10.0.0.2:51820", "10.244.2.0/24"),
        ("node-3", &kp3, "10.0.0.3:51820", "10.244.3.0/24"),
    ] {
        reg.register_peer(
            &store,
            WgPeerRegistration {
                node_name: name.into(),
                public_key: kp.public_key_base64(),
                endpoint: ip.parse().unwrap(),
                pod_cidr: cidr.into(),
                nat_behind: false,
            },
        )
        .unwrap();
    }

    for entry in store.list_prefix(tachyk_net::wg_mesh::WG_MESH_PEERS_PREFIX) {
        let text = String::from_utf8_lossy(&entry.value);
        assert!(!text.contains(&kp1.private_key_base64()));
        assert!(!text.contains(&kp2.private_key_base64()));
        assert!(!text.contains(&kp3.private_key_base64()));
    }

    let set = reg.list_peers(&store, None);
    assert_eq!(set.peers.len(), 3);

    let mut cfg1 = OverlayConfig::wireguard("node-1", "10.0.0.1".parse().unwrap(), 1500);
    cfg1.wg_private_key_file = Some(key_dir.path().join("node-1.key").display().to_string());
    let plan1 = render_wg_mesh_plan(&cfg1, &set.peers, false, None).unwrap();
    assert_eq!(plan1.peers.len(), 2);
    assert!(plan1.peers.contains_key("node-2"));
    assert!(plan1.peers.contains_key("node-3"));
    assert!(!plan1.peers.contains_key("node-1"));

    // Rotate node-2's endpoint IP.
    let updated = reg
        .update_endpoint(
            &store,
            WgEndpointUpdate {
                node_name: "node-2".into(),
                public_key: kp2.public_key_base64(),
                endpoint: "198.51.100.22:51820".parse().unwrap(),
                nat_behind: None,
            },
        )
        .unwrap();
    let plan2 = render_wg_mesh_plan(&cfg1, &updated.peers, false, None).unwrap();
    let diff = diff_plans(Some(&plan1), &plan2);
    assert_eq!(diff.updated, vec!["node-2".to_string()]);
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert!(
        plan2.peers["node-2"][0]
            .args
            .contains(&"198.51.100.22:51820".to_string())
    );

    // Unregister node-3 and verify removal diff.
    assert!(reg.unregister_peer(&store, "node-3").unwrap());
    let after_del = reg.list_peers(&store, None);
    let plan3 = render_wg_mesh_plan(&cfg1, &after_del.peers, false, None).unwrap();
    let del_diff = diff_plans(Some(&plan2), &plan3);
    assert_eq!(del_diff.removed, vec!["node-3".to_string()]);
}

#[tokio::test]
async fn nat_relay_roundtrip_and_revocation_on_unregister() {
    let (_dir, store) = open_store();
    let reg = WgMeshRegistry::new(None);

    let kp_a = WgKeyPair::generate().unwrap();
    let kp_b = WgKeyPair::generate().unwrap();

    reg.register_peer(
        &store,
        WgPeerRegistration {
            node_name: "edge-a".into(),
            public_key: kp_a.public_key_base64(),
            endpoint: "127.0.0.1:51820".parse().unwrap(),
            pod_cidr: "10.244.40.0/24".into(),
            nat_behind: true,
        },
    )
    .unwrap();
    reg.register_peer(
        &store,
        WgPeerRegistration {
            node_name: "edge-b".into(),
            public_key: kp_b.public_key_base64(),
            endpoint: "127.0.0.1:51821".parse().unwrap(),
            pod_cidr: "10.244.41.0/24".into(),
            nat_behind: true,
        },
    )
    .unwrap();

    let relay = WgUdpRelay::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&reg))
        .await
        .unwrap();
    let relay_addr: SocketAddr = relay.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let relay_task = tokio::spawn(async move {
        let _ = relay
            .run(async {
                let _ = stop_rx.await;
            })
            .await;
    });

    let client_a = WgRelayClient::bind("127.0.0.1:0".parse().unwrap(), relay_addr, kp_a.peer_id())
        .await
        .unwrap();
    let client_b = WgRelayClient::bind("127.0.0.1:0".parse().unwrap(), relay_addr, kp_b.peer_id())
        .await
        .unwrap();

    client_a.register_session().await.unwrap();
    client_b.register_session().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;

    // Forward multiple datagrams in both directions.
    for i in 0u8..3 {
        let msg = format!("ping-{i}");
        client_a
            .send_to_peer(kp_b.peer_id(), msg.as_bytes())
            .await
            .unwrap();
        let rx = tokio::time::timeout(std::time::Duration::from_secs(2), client_b.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.payload, msg.as_bytes());
    }

    // Unregister edge-b; subsequent relay packets must be dropped.
    assert!(reg.unregister_peer(&store, "edge-b").unwrap());
    client_a
        .send_to_peer(kp_b.peer_id(), b"after-revoke")
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let snap = reg.metrics().snapshot();
    assert_eq!(snap.relay_packets_total, 3);
    assert_eq!(snap.relay_dropped_packets_total, 1);

    // Updating unregistered peer must return PeerNotFound.
    let err = reg
        .update_endpoint(
            &store,
            WgEndpointUpdate {
                node_name: "edge-b".into(),
                public_key: kp_b.public_key_base64(),
                endpoint: "127.0.0.1:51822".parse().unwrap(),
                nat_behind: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, WgMeshError::PeerNotFound(_)));

    let _ = stop_tx.send(());
    let _ = relay_task.await;
}
