use bytes::Bytes;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::{Client, Endpoint, Server, ServerSecurity};
use tachyk_security::{
    AutoRenewConfig, CertRotator, RbacEngine, build_reloadable_client_tls_config,
    build_reloadable_server_tls_config, init_cluster_certs,
};
use tachyk_store::{Store, StoreConfig};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[tokio::test]
async fn zero_downtime_server_and_client_mtls_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let pki = dir.path().join("pki");
    init_cluster_certs(&pki).unwrap();

    let server_cert = pki.join("server.crt");
    let server_key = pki.join("server.key");
    let ca_cert = pki.join("ca.crt");
    let client_cert = pki.join("admin.crt");
    let client_key = pki.join("admin.key");

    let (server_tls, server_resolver) =
        build_reloadable_server_tls_config(&server_cert, &server_key, &ca_cert).unwrap();
    let (client_tls, client_resolver) =
        build_reloadable_client_tls_config(&ca_cert, &client_cert, &client_key).unwrap();

    let rbac = RbacEngine::with_default_roles();
    let store = Arc::new(Store::open(dir.path().join("data"), StoreConfig::default()).unwrap());
    let server = Server::bind_with_options(
        &Endpoint::Tcp("127.0.0.1:0".parse().unwrap()),
        store,
        None,
        Some(ServerSecurity {
            tls_config: Some(server_tls),
            rbac: Some(rbac),
            audit: None,
            ..ServerSecurity::default()
        }),
    )
    .await
    .unwrap();
    let ep = server.local_endpoint().unwrap();
    let tcp_addr = match ep {
        Endpoint::Tcp(a) => a,
        _ => panic!("expected TCP endpoint"),
    };

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    // Spawn disk watcher rotator for server cert.
    let _rotator = CertRotator::spawn(
        Arc::clone(&server_resolver),
        Duration::from_millis(25),
        None,
    );

    // 1. Open persistent mTLS client connection BEFORE server cert rotation.
    let mut persistent_client = Client::connect_tls(&ep, Arc::clone(&client_tls), "localhost")
        .await
        .unwrap();
    persistent_client.put(b"/k1", b"v1", false).await.unwrap();

    // Inspect initial server leaf certificate via a direct TLS handshake.
    let initial_peer_der = {
        let tcp = TcpStream::connect(tcp_addr).await.unwrap();
        let connector = TlsConnector::from(Arc::clone(&client_tls));
        let tls = connector
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        tls.get_ref().1.peer_certificates().unwrap()[0]
            .as_ref()
            .to_vec()
    };
    assert_eq!(initial_peer_der, server_resolver.leaf_cert_der());

    // 2. Rotate server certificate on disk using cluster CA without restarting listener.
    let renew = AutoRenewConfig {
        ca_dir: pki.clone(),
        common_name: "tachyk-server".into(),
        role: None,
        dns_sans: vec!["localhost".into(), "tachyk.local".into()],
        ip_sans: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        validity: Duration::from_secs(3600),
        renew_before: Duration::from_secs(600),
        server_auth: true,
        client_auth: true,
    };
    assert!(server_resolver.renew_from_ca(&renew).unwrap());
    let rotated_server_der = server_resolver.leaf_cert_der();
    assert_ne!(rotated_server_der, initial_peer_der);

    // 3. Existing connection MUST remain alive and continue serving requests.
    let got = persistent_client.get(b"/k1").await.unwrap();
    assert_eq!(got.map(|e| e.value), Some(Bytes::from_static(b"v1")));
    persistent_client.put(b"/k2", b"v2", false).await.unwrap();

    // 4. New TLS handshake on the SAME listener MUST immediately see the rotated cert.
    let post_rotation_peer_der = {
        let tcp = TcpStream::connect(tcp_addr).await.unwrap();
        let connector = TlsConnector::from(Arc::clone(&client_tls));
        let tls = connector
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        tls.get_ref().1.peer_certificates().unwrap()[0]
            .as_ref()
            .to_vec()
    };
    assert_eq!(post_rotation_peer_der, rotated_server_der);
    assert_ne!(post_rotation_peer_der, initial_peer_der);

    // 5. Hot-reload client certificate from admin -> viewer without rebuilding ClientConfig.
    std::fs::copy(pki.join("viewer.crt"), &client_cert).unwrap();
    std::fs::copy(pki.join("viewer.key"), &client_key).unwrap();
    assert!(client_resolver.reload_now().unwrap());

    let mut viewer_client = Client::connect_tls(&ep, Arc::clone(&client_tls), "localhost")
        .await
        .unwrap();
    // Viewer can GET...
    let v2 = viewer_client.get(b"/k2").await.unwrap();
    assert_eq!(v2.map(|e| e.value), Some(Bytes::from_static(b"v2")));
    // ...but PUT is now denied by RBAC because the new handshake presented CN=viewer!
    let denied = viewer_client.put(b"/k3", b"v3", false).await;
    assert!(denied.is_err(), "rotated viewer cert must be denied PUT");

    let _ = tx.send(());
    let _ = srv_task.await;
}
