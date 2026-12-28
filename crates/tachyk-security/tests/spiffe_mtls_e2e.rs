use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ProtocolVersion, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tachyk_security::{
    SpiffeCa, SpiffeId, SpiffeMountManager, build_spiffe_mtls_client_config,
    build_spiffe_mtls_server_config, extract_spiffe_id_from_der, verify_jwt_svid_against_bundle,
    verify_peer_spiffe_id,
};
use tempfile::TempDir;

#[test]
fn x509_svid_issuance_and_exact_spiffe_uri_san() {
    let ca = SpiffeCa::new("prod.example", Duration::from_secs(3600)).unwrap();
    let svid = ca
        .issue_x509_svid("payments", "checkout-api", None)
        .unwrap();

    assert_eq!(
        svid.spiffe_id.uri(),
        "spiffe://prod.example/ns/payments/sa/checkout-api"
    );
    let extracted = extract_spiffe_id_from_der(&svid.cert_der).expect("SPIFFE URI SAN in DER");
    assert_eq!(extracted, svid.spiffe_id);
    assert_eq!(ca.metrics().issued_count(), 1);

    // Ensure Debug redacts private key (CodeQL cleartext-logging clean)
    let dbg = format!("{svid:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("BEGIN PRIVATE KEY"));
}

#[test]
fn real_tls13_mutual_tls_handshake_between_two_pod_svids() {
    let ca = SpiffeCa::new("cluster.local", Duration::from_secs(3600)).unwrap();
    let bundle = ca.trust_bundle();

    let server_svid = ca.issue_x509_svid("backend", "orders-svc", None).unwrap();
    let client_svid = ca.issue_x509_svid("frontend", "web-gateway", None).unwrap();

    let server_cfg = build_spiffe_mtls_server_config(
        &server_svid.cert_pem,
        &server_svid.private_key_pem,
        &bundle.bundle_pem,
        "cluster.local",
        None,
    )
    .unwrap();
    let client_cfg = build_spiffe_mtls_client_config(
        &client_svid.cert_pem,
        &client_svid.private_key_pem,
        &bundle.bundle_pem,
        "cluster.local",
        Some(SpiffeId::for_workload("cluster.local", "backend", "orders-svc").unwrap()),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(server_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 32];
        let n = tls.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping-mtls");
        assert_eq!(tls.conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        let peer_certs = tls.conn.peer_certificates().expect("client cert presented");
        let peer_id = verify_peer_spiffe_id(peer_certs, "cluster.local").unwrap();
        assert_eq!(
            peer_id.uri(),
            "spiffe://cluster.local/ns/frontend/sa/web-gateway"
        );
        tls.write_all(b"pong-mtls").unwrap();
        tls.flush().unwrap();
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let server_name = ServerName::try_from("orders-svc.backend.svc.cluster.local").unwrap();
    let conn = ClientConnection::new(client_cfg, server_name).unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(b"ping-mtls").unwrap();
    tls.flush().unwrap();
    let mut resp = [0u8; 32];
    let n = tls.read(&mut resp).unwrap();
    assert_eq!(&resp[..n], b"pong-mtls");
    assert_eq!(tls.conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    let srv_certs = tls.conn.peer_certificates().expect("server cert presented");
    let srv_id = verify_peer_spiffe_id(srv_certs, "cluster.local").unwrap();
    assert_eq!(
        srv_id.uri(),
        "spiffe://cluster.local/ns/backend/sa/orders-svc"
    );

    srv_handle.join().unwrap();
}

#[test]
fn mtls_rejects_untrusted_ca_and_wrong_trust_domain() {
    let trusted_ca = SpiffeCa::new("cluster.local", Duration::from_secs(3600)).unwrap();
    let trusted_bundle = trusted_ca.trust_bundle();

    let untrusted_ca = SpiffeCa::new("cluster.local", Duration::from_secs(3600)).unwrap();
    let wrong_domain_ca = SpiffeCa::new("evil.external", Duration::from_secs(3600)).unwrap();

    let server_svid = trusted_ca.issue_x509_svid("default", "api", None).unwrap();
    let untrusted_client_svid = untrusted_ca
        .issue_x509_svid("default", "rogue", None)
        .unwrap();
    let wrong_domain_svid = wrong_domain_ca
        .issue_x509_svid("default", "attacker", None)
        .unwrap();

    // 1. Untrusted CA client rejected by server
    let server_cfg = build_spiffe_mtls_server_config(
        &server_svid.cert_pem,
        &server_svid.private_key_pem,
        &trusted_bundle.bundle_pem,
        "cluster.local",
        None,
    )
    .unwrap();
    let client_cfg = build_spiffe_mtls_client_config(
        &untrusted_client_svid.cert_pem,
        &untrusted_client_svid.private_key_pem,
        &trusted_bundle.bundle_pem,
        "cluster.local",
        None,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(server_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 16];
        let res = tls.read(&mut buf);
        assert!(res.is_err(), "server must reject untrusted CA client cert");
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let conn = ClientConnection::new(
        client_cfg,
        ServerName::try_from("api.default.svc.cluster.local").unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    let _ = tls.write_all(b"hello");
    let mut resp = [0u8; 16];
    assert!(
        tls.read(&mut resp).is_err(),
        "client handshake/read must fail when server rejects untrusted cert"
    );
    srv_handle.join().unwrap();

    // 2. Wrong trust domain rejected even if CA bundle includes both CAs
    let combined_bundle = format!(
        "{}
{}",
        trusted_bundle.bundle_pem,
        wrong_domain_ca.trust_bundle().bundle_pem
    );
    let server_cfg2 = build_spiffe_mtls_server_config(
        &server_svid.cert_pem,
        &server_svid.private_key_pem,
        &combined_bundle,
        "cluster.local",
        None,
    )
    .unwrap();
    let wrong_domain_client_cfg = build_spiffe_mtls_client_config(
        &wrong_domain_svid.cert_pem,
        &wrong_domain_svid.private_key_pem,
        &combined_bundle,
        "cluster.local",
        None,
    )
    .unwrap();

    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv_handle2 = thread::spawn(move || {
        let (tcp, _) = listener2.accept().unwrap();
        let conn = ServerConnection::new(server_cfg2).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 16];
        assert!(
            tls.read(&mut buf).is_err(),
            "server must reject cert from wrong trust domain"
        );
    });

    let tcp2 = TcpStream::connect(addr2).unwrap();
    let conn2 = ClientConnection::new(
        wrong_domain_client_cfg,
        ServerName::try_from("api.default.svc.cluster.local").unwrap(),
    )
    .unwrap();
    let mut tls2 = StreamOwned::new(conn2, tcp2);
    let _ = tls2.write_all(b"hello");
    let mut resp2 = [0u8; 16];
    assert!(tls2.read(&mut resp2).is_err());
    srv_handle2.join().unwrap();
}

#[test]
fn jwt_svid_verification_against_trust_bundle_jwks() {
    let ca = SpiffeCa::new("cluster.local", Duration::from_secs(600)).unwrap();
    let bundle = ca.trust_bundle();

    let jwt = ca
        .issue_jwt_svid(
            "billing",
            "invoice-worker",
            &["spiffe://cluster.local/ns/payments/sa/ledger".to_string()],
            None,
        )
        .unwrap();

    // Ensure Debug redacts raw JWT token
    let dbg = format!("{jwt:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(&jwt.token));

    let verified = verify_jwt_svid_against_bundle(
        &jwt.token,
        &bundle,
        "spiffe://cluster.local/ns/payments/sa/ledger",
    )
    .unwrap();
    assert_eq!(
        verified.sub,
        "spiffe://cluster.local/ns/billing/sa/invoice-worker"
    );
    assert_eq!(verified.iss, "spiffe://cluster.local");

    // Wrong audience rejected
    assert!(
        verify_jwt_svid_against_bundle(&jwt.token, &bundle, "spiffe://cluster.local/ns/other/sa/x")
            .is_err()
    );

    // Tampered token rejected
    let mut tampered = jwt.token.clone();
    tampered.push('A');
    assert!(
        verify_jwt_svid_against_bundle(
            &tampered,
            &bundle,
            "spiffe://cluster.local/ns/payments/sa/ledger"
        )
        .is_err()
    );
}

#[test]
fn projected_svid_mount_permissions_and_automatic_half_ttl_rotation() {
    let tmp = TempDir::new().unwrap();
    let ca = Arc::new(SpiffeCa::new("cluster.local", Duration::from_millis(600)).unwrap());
    let mgr = SpiffeMountManager::new(Arc::clone(&ca));

    let mount_dir = tmp.path().join("spiffe.io");
    let projected = mgr
        .project_pod_svid(
            &mount_dir,
            "prod",
            "api-server",
            Some(Duration::from_millis(600)),
        )
        .unwrap();
    assert_eq!(projected.generation, 1);

    let cert_v1 = std::fs::read_to_string(mount_dir.join("svid.crt")).unwrap();
    let key_v1 = std::fs::read_to_string(mount_dir.join("svid.key")).unwrap();
    let bundle_v1 = std::fs::read_to_string(mount_dir.join("bundle.crt")).unwrap();
    let jwt_v1 = std::fs::read_to_string(mount_dir.join("svid.jwt")).unwrap();

    assert!(cert_v1.contains("BEGIN CERTIFICATE"));
    assert!(key_v1.contains("BEGIN PRIVATE KEY"));
    assert!(bundle_v1.contains("BEGIN CERTIFICATE"));
    assert_eq!(jwt_v1.split('.').count(), 3);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_meta = std::fs::metadata(mount_dir.join("svid.key")).unwrap();
        assert_eq!(
            key_meta.permissions().mode() & 0o777,
            0o600,
            "svid.key must have strict 0600 permissions"
        );
        let jwt_meta = std::fs::metadata(mount_dir.join("svid.jwt")).unwrap();
        assert_eq!(
            jwt_meta.permissions().mode() & 0o777,
            0o600,
            "svid.jwt must have strict 0600 permissions"
        );
    }

    // Before half-TTL (0ms elapsed), rotation is not yet due
    assert_eq!(mgr.rotate_due_mounts().unwrap(), 0);

    // Wait past 45% of 600ms (~270ms) so pre-half-TTL rotation triggers
    thread::sleep(Duration::from_millis(320));
    let rotated = mgr.rotate_due_mounts().unwrap();
    assert_eq!(rotated, 1);
    assert_eq!(ca.metrics().rotated_count(), 1);

    let cert_v2 = std::fs::read_to_string(mount_dir.join("svid.crt")).unwrap();
    let key_v2 = std::fs::read_to_string(mount_dir.join("svid.key")).unwrap();
    assert_ne!(cert_v1, cert_v2, "rotated svid.crt must differ");
    assert_ne!(key_v1, key_v2, "rotated svid.key must differ");

    // Verify rotated cert+key works for a fresh TLS 1.3 mTLS config
    let _srv =
        build_spiffe_mtls_server_config(&cert_v2, &key_v2, &bundle_v1, "cluster.local", None)
            .expect("rotated SVID must build valid TLS 1.3 mTLS ServerConfig");

    let prom = ca.render_prometheus_metrics();
    assert!(prom.contains("tachyk_spiffe_svids_issued_total 2"));
    assert!(prom.contains("tachyk_spiffe_svids_rotated_total 1"));
}
