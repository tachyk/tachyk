use std::sync::Arc;
use tachyk_api::{Client, Endpoint, Server, ServerSecurity};
use tachyk_security::{
    KtlsCapabilities, KtlsComponent, KtlsMode, build_client_tls_config, build_server_tls_config,
    init_cluster_certs, ktls_metrics_snapshot,
};
use tachyk_store::{Store, StoreConfig};

#[tokio::test]
async fn native_api_mtls_and_watch_work_with_ktls_off_and_auto() {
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

    for mode in [KtlsMode::Off, KtlsMode::Auto] {
        let store_dir = dir.path().join(format!("store-{mode}"));
        let store = Arc::new(Store::open(&store_dir, StoreConfig::default()).unwrap());
        let server = Server::bind_with_options(
            &Endpoint::Tcp("127.0.0.1:0".parse().unwrap()),
            Arc::clone(&store),
            None,
            Some(ServerSecurity {
                tls_config: Some(Arc::clone(&server_tls)),
                ktls_mode: mode,
                ..ServerSecurity::default()
            }),
        )
        .await
        .unwrap();
        let ep = server.local_endpoint().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(async move {
            let _ = server
                .serve(async {
                    let _ = stop_rx.await;
                })
                .await;
        });

        let before = ktls_metrics_snapshot(KtlsComponent::Api);
        let mut client =
            Client::connect_tls_with_ktls(&ep, Arc::clone(&client_tls), "localhost", mode)
                .await
                .unwrap();

        let (rev, _) = client.put(b"k/ktls", b"hello-ktls", false).await.unwrap();
        assert!(rev >= 1);
        let got = client
            .get(b"k/ktls")
            .await
            .unwrap()
            .expect("key must exist");
        assert_eq!(got.value.as_ref(), b"hello-ktls");

        // Verify watch fan-out over the same TLS/kTLS transport
        let watch_client =
            Client::connect_tls_with_ktls(&ep, Arc::clone(&client_tls), "localhost", mode)
                .await
                .unwrap();
        let mut watcher = watch_client.watch(b"k/").await.unwrap();
        client
            .put(b"k/ktls-watch", b"event-1", false)
            .await
            .unwrap();
        let ev = tokio::time::timeout(std::time::Duration::from_secs(5), watcher.recv())
            .await
            .expect("watch timed out")
            .unwrap();
        assert_eq!(ev.key.as_ref(), b"k/ktls-watch");
        assert_eq!(ev.value.as_deref(), Some(b"event-1".as_slice()));

        let after = ktls_metrics_snapshot(KtlsComponent::Api);
        let caps = KtlsCapabilities::probe();
        if mode == KtlsMode::Auto && caps.any_supported() && !caps.fips_blocked {
            assert!(
                after.offloaded_total > before.offloaded_total,
                "expected kTLS offloaded counter to increment on capable Linux kernel"
            );
        } else {
            assert!(
                after.fallback_total > before.fallback_total,
                "expected fallback counter to increment when kTLS is off/unsupported/FIPS"
            );
        }

        let _ = stop_tx.send(());
        let _ = srv_task.await;
    }
}
