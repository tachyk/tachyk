use std::sync::Arc;
use std::time::Duration;
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_on_listener_with_config};
use tachyk_security::{
    KtlsCapabilities, KtlsComponent, KtlsMode, build_client_tls_config, build_server_tls_config,
    init_cluster_certs, ktls_metrics_snapshot,
};
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

#[tokio::test]
async fn k8s_https_api_and_watch_fanout_with_ktls_auto_and_metrics() {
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

    let store = Arc::new(Store::open(dir.path().join("store"), StoreConfig::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let cfg = HttpShimConfig {
        tls_config: Some(server_tls),
        ktls_mode: KtlsMode::Auto,
        auth: None,
        ..HttpShimConfig::default()
    };
    let srv_task = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async {
            let _ = stop_rx.await;
        })
        .await;
    });

    let before = ktls_metrics_snapshot(KtlsComponent::K8sApi);
    let connector = TlsConnector::from(Arc::clone(&client_tls));
    let sni = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap()
        .to_owned();

    // 1. Open HTTPS watch stream on ConfigMaps
    let mut watch_stream = connector
        .connect(sni.clone(), TcpStream::connect(addr).await.unwrap())
        .await
        .unwrap();
    watch_stream
        .write_all(
            b"GET /api/v1/namespaces/default/configmaps?watch=true HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();

    // 2. Create a ConfigMap over a second HTTPS connection
    let mut post_stream = connector
        .connect(sni.clone(), TcpStream::connect(addr).await.unwrap())
        .await
        .unwrap();
    let cm_body = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"ktls-cm","namespace":"default"},"data":{"k":"v"}}"#;
    let post_req = format!(
        "POST /api/v1/namespaces/default/configmaps HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        cm_body.len(),
        cm_body
    );
    post_stream.write_all(post_req.as_bytes()).await.unwrap();
    let mut post_resp = String::new();
    post_stream.read_to_string(&mut post_resp).await.unwrap();
    assert!(
        post_resp.starts_with("HTTP/1.1 201"),
        "expected 201 Created, got: {post_resp}"
    );

    // 3. Read the watch fan-out event from the streaming HTTPS connection
    let mut watch_buf = vec![0u8; 4096];
    let mut accumulated = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !accumulated.contains("ktls-cm") && tokio::time::Instant::now() < deadline {
        let n = tokio::time::timeout(Duration::from_secs(2), watch_stream.read(&mut watch_buf))
            .await
            .expect("watch read timeout")
            .unwrap();
        if n == 0 {
            break;
        }
        accumulated.push_str(&String::from_utf8_lossy(&watch_buf[..n]));
    }
    assert!(
        accumulated.contains("ktls-cm"),
        "watch stream did not receive ConfigMap event: {accumulated}"
    );

    // 4. Scrape /metrics over HTTPS and verify tachyk_ktls_* exposition
    let mut m_stream = connector
        .connect(sni, TcpStream::connect(addr).await.unwrap())
        .await
        .unwrap();
    m_stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut m_resp = String::new();
    m_stream.read_to_string(&mut m_resp).await.unwrap();
    assert!(m_resp.contains("tachyk_ktls_available "));
    assert!(m_resp.contains("tachyk_ktls_offloaded_connections_total{component=\"k8s_api\""));
    assert!(m_resp.contains("tachyk_ktls_fallback_connections_total{component=\"k8s_api\""));
    assert!(m_resp.contains("tachyk_ktls_active_connections{component=\"k8s_api\""));

    let after = ktls_metrics_snapshot(KtlsComponent::K8sApi);
    let caps = KtlsCapabilities::probe();
    if caps.any_supported() && !caps.fips_blocked {
        assert!(after.offloaded_total > before.offloaded_total);
    } else {
        assert!(after.fallback_total > before.fallback_total);
    }

    drop(watch_stream);
    let _ = stop_tx.send(());
    let _ = srv_task.await;
}
