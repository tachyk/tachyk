use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_shim_with_config};
use tachyk_scheduler::{Pod, pod_key};
use tachyk_security::{
    AUTO_SPIFFE_VOLUME_NAME, SPIFFE_ANNOTATION_KEY, SPIFFE_MOUNT_PATH, SpiffeCa,
    build_spiffe_mtls_client_config, build_spiffe_mtls_server_config, extract_spiffe_id_from_der,
    verify_jwt_svid_against_bundle, verify_peer_spiffe_id,
};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

async fn spawn_shim(
    store: Arc<Store>,
    spiffe_ca: Arc<SpiffeCa>,
    enable_pod_mtls: bool,
) -> (std::net::SocketAddr, oneshot::Sender<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let (tx, rx) = oneshot::channel::<()>();
    let cfg = HttpShimConfig {
        spiffe_ca: Some(spiffe_ca),
        enable_pod_mtls,
        auth: None,
        ..HttpShimConfig::default()
    };
    tokio::spawn(async move {
        let _ = serve_k8s_http_shim_with_config(addr, store, cfg, async move {
            let _ = rx.await;
        })
        .await;
    });

    // Wait for HTTP shim to accept connections
    let client = reqwest::Client::new();
    for _ in 0..50 {
        if client
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (addr, tx)
}

#[tokio::test]
async fn spiffe_bundle_endpoints_metrics_and_pod_projection() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());

    // Seed a Ready node so pods schedule and materialize volumes immediately
    let node = json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": { "name": "worker-1" },
        "status": {
            "conditions": [{ "type": "Ready", "status": "True" }],
            "allocatable": { "cpu": "4", "memory": "8Gi", "pods": "110" }
        }
    });
    store
        .put(
            b"k8s/v1/nodes/_cluster/worker-1".to_vec(),
            serde_json::to_vec(&node).unwrap(),
        )
        .unwrap();

    let ca = Arc::new(SpiffeCa::new("prod.tachyk", Duration::from_secs(1800)).unwrap());
    let (addr, stop_tx) = spawn_shim(Arc::clone(&store), Arc::clone(&ca), false).await;
    let client = reqwest::Client::new();

    // 1. Verify /.well-known/spiffe-bundle returns SPIFFE Trust Bundle JSON
    let well_known: Value = client
        .get(format!("http://{addr}/.well-known/spiffe-bundle"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(well_known["trust_domain"], "prod.tachyk");
    assert_eq!(well_known["keys"].as_array().unwrap().len(), 2);
    assert!(
        well_known["bundle_pem"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );

    // 2. Verify /api/v1/spiffe/bundle returns JSON and ?format=pem returns PEM
    let api_json: Value = client
        .get(format!("http://{addr}/api/v1/spiffe/bundle"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(api_json["trust_domain"], "prod.tachyk");

    let api_pem = client
        .get(format!("http://{addr}/api/v1/spiffe/bundle?format=pem"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(api_pem.contains("BEGIN CERTIFICATE"));

    // 3. Create a pod WITH annotation tachyk.dev/spiffe-identity: "true" -> projected SVID mounted!
    let annotated_pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "checkout-pod",
            "namespace": "default",
            "annotations": {
                SPIFFE_ANNOTATION_KEY: "true"
            }
        },
        "spec": {
            "serviceAccountName": "checkout-sa",
            "containers": [{
                "name": "app",
                "image": "busybox:latest",
                "command": ["sleep", "60"]
            }]
        }
    });
    let resp = client
        .post(format!("http://{addr}/api/v1/namespaces/default/pods"))
        .json(&annotated_pod)
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "pod create failed: {}",
        resp.status()
    );

    // Read bridged native pod from store and inspect TACHYK_VOLUMES_JSON
    let native_entry = store
        .get(pod_key("default", "checkout-pod").as_bytes())
        .expect("bridged native pod must exist");
    let native_pod = Pod::decode(&native_entry.value).unwrap();
    let vols: Value = serde_json::from_str(
        native_pod
            .runtime_spec
            .env
            .get("TACHYK_VOLUMES_JSON")
            .expect("TACHYK_VOLUMES_JSON must exist"),
    )
    .unwrap();
    let spiffe_vol = vols
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == AUTO_SPIFFE_VOLUME_NAME)
        .expect("spiffe-svid volume must be projected");

    let files = spiffe_vol["files"].as_array().unwrap();
    let mut cert_pem = String::new();
    let mut key_pem = String::new();
    let mut bundle_pem = String::new();
    let mut jwt_token = String::new();
    for f in files {
        let p = f["path"].as_str().unwrap();
        let bytes = BASE64_STD
            .decode(f["content_b64"].as_str().unwrap())
            .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        match p {
            "svid.crt" => cert_pem = text,
            "svid.key" => {
                assert_eq!(f["mode"].as_u64(), Some(0o600));
                key_pem = text;
            }
            "bundle.crt" => bundle_pem = text,
            "svid.jwt" => {
                assert_eq!(f["mode"].as_u64(), Some(0o600));
                jwt_token = text;
            }
            other => panic!("unexpected file in spiffe-svid volume: {other}"),
        }
    }

    // Verify container volumeMounts includes /var/run/secrets/spiffe.io
    let containers_json: Value = serde_json::from_str(
        native_pod
            .runtime_spec
            .env
            .get("TACHYK_CONTAINERS_JSON")
            .unwrap(),
    )
    .unwrap();
    let mounts = containers_json[0]["volume_mounts"].as_array().unwrap();
    assert!(
        mounts
            .iter()
            .any(|m| m["name"] == AUTO_SPIFFE_VOLUME_NAME && m["mount_path"] == SPIFFE_MOUNT_PATH),
        "container must mount /var/run/secrets/spiffe.io"
    );

    // Verify JWT-SVID against the HTTP-fetched trust bundle
    let trust_bundle = ca.trust_bundle();
    let claims =
        verify_jwt_svid_against_bundle(&jwt_token, &trust_bundle, "spiffe://prod.tachyk").unwrap();
    assert_eq!(claims.sub, "spiffe://prod.tachyk/ns/default/sa/checkout-sa");

    // Verify X.509-SVID works in an async tokio-rustls TLS 1.3 mTLS handshake with another pod SVID
    let peer_svid = ca.issue_x509_svid("default", "ledger-sa", None).unwrap();
    let srv_cfg =
        build_spiffe_mtls_server_config(&cert_pem, &key_pem, &bundle_pem, "prod.tachyk", None)
            .unwrap();
    let cli_cfg = build_spiffe_mtls_client_config(
        &peer_svid.cert_pem,
        &peer_svid.private_key_pem,
        &bundle_pem,
        "prod.tachyk",
        None,
    )
    .unwrap();

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(srv_cfg);
    let srv_task = tokio::spawn(async move {
        let (stream, _) = tls_listener.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        let (_, conn) = tls.get_ref();
        let peer_id =
            verify_peer_spiffe_id(conn.peer_certificates().unwrap(), "prod.tachyk").unwrap();
        assert_eq!(
            peer_id.uri(),
            "spiffe://prod.tachyk/ns/default/sa/ledger-sa"
        );
        let mut buf = [0u8; 8];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"mtls-ok!");
        tls.write_all(b"ack").await.unwrap();
    });

    let connector = TlsConnector::from(cli_cfg);
    let tcp = TcpStream::connect(tls_addr).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("checkout.default.svc.prod.tachyk").unwrap();
    let mut tls = connector.connect(sni, tcp).await.unwrap();
    let (_, conn) = tls.get_ref();
    let srv_id = extract_spiffe_id_from_der(conn.peer_certificates().unwrap()[0].as_ref()).unwrap();
    assert_eq!(
        srv_id.uri(),
        "spiffe://prod.tachyk/ns/default/sa/checkout-sa"
    );
    tls.write_all(b"mtls-ok!").await.unwrap();
    let mut resp_buf = [0u8; 8];
    let n = tls.read(&mut resp_buf).await.unwrap();
    assert_eq!(&resp_buf[..n], b"ack");
    srv_task.await.unwrap();

    // 4. Verify Prometheus /metrics exposes tachyk_spiffe_svids_issued_total & rotated_total
    let metrics_text = client
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("tachyk_spiffe_svids_issued_total 2"));
    assert!(metrics_text.contains("tachyk_spiffe_svids_rotated_total 0"));

    // 5. Verify a pod WITHOUT annotation and enable_pod_mtls=false does NOT get spiffe-svid volume
    let plain_pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "plain-pod", "namespace": "default" },
        "spec": {
            "containers": [{ "name": "app", "image": "busybox:latest", "command": ["sleep", "60"] }]
        }
    });
    let resp2 = client
        .post(format!("http://{addr}/api/v1/namespaces/default/pods"))
        .json(&plain_pod)
        .send()
        .await
        .unwrap();
    assert!(resp2.status().is_success());
    let plain_native = Pod::decode(
        &store
            .get(pod_key("default", "plain-pod").as_bytes())
            .unwrap()
            .value,
    )
    .unwrap();
    let plain_vols: Value = serde_json::from_str(
        plain_native
            .runtime_spec
            .env
            .get("TACHYK_VOLUMES_JSON")
            .unwrap(),
    )
    .unwrap();
    assert!(
        !plain_vols
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == AUTO_SPIFFE_VOLUME_NAME),
        "unannotated pod must not get spiffe-svid when enable_pod_mtls=false"
    );

    let _ = stop_tx.send(());
}

#[tokio::test]
async fn enable_pod_mtls_flag_auto_projects_spiffe_svids_to_all_pods() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
    let node = json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": { "name": "worker-1" },
        "status": {
            "conditions": [{ "type": "Ready", "status": "True" }],
            "allocatable": { "cpu": "4", "memory": "8Gi", "pods": "110" }
        }
    });
    store
        .put(
            b"k8s/v1/nodes/_cluster/worker-1".to_vec(),
            serde_json::to_vec(&node).unwrap(),
        )
        .unwrap();

    let ca = Arc::new(SpiffeCa::new("cluster.local", Duration::from_secs(3600)).unwrap());
    let (addr, stop_tx) = spawn_shim(Arc::clone(&store), Arc::clone(&ca), true).await;
    let client = reqwest::Client::new();

    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "auto-mtls-pod", "namespace": "default" },
        "spec": {
            "serviceAccountName": "api-sa",
            "containers": [{ "name": "app", "image": "busybox:latest", "command": ["sleep", "60"] }]
        }
    });
    let resp = client
        .post(format!("http://{addr}/api/v1/namespaces/default/pods"))
        .json(&pod)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    let native = Pod::decode(
        &store
            .get(pod_key("default", "auto-mtls-pod").as_bytes())
            .unwrap()
            .value,
    )
    .unwrap();
    let vols: Value =
        serde_json::from_str(native.runtime_spec.env.get("TACHYK_VOLUMES_JSON").unwrap()).unwrap();
    assert!(
        vols.as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == AUTO_SPIFFE_VOLUME_NAME),
        "pod must automatically receive spiffe-svid volume when enable_pod_mtls=true"
    );
    assert_eq!(ca.metrics().issued_count(), 1);

    let _ = stop_tx.send(());
}
