//! Attack regression tests for API authentication and multi-tenant Cell isolation.
//!
//! These tests exercise live in-process listeners and stores to guard against
//! regressions in header-spoofing protection, Cell workload sanitization, and
//! Cell control-plane TLS authentication.

use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tachyk_compat::cell::{CellConfig, CellManager};
use tachyk_compat::http_shim::{
    HttpAuthConfig, HttpShimConfig, serve_k8s_http_on_listener_with_config,
};
use tachyk_security::RbacEngine;
use tachyk_store::{Store, StoreConfig};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spoofed_remote_user_headers_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store =
        Arc::new(Store::open(tmp.path().join("store"), StoreConfig::default()).expect("store"));

    let cfg = HttpShimConfig {
        auth: Some(HttpAuthConfig {
            rbac: RbacEngine::with_default_roles(),
            bearer_tokens: HashMap::new(),
            trust_remote_user: false,
            oidc: None,
        }),
        ..HttpShimConfig::default()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async move {
            let _ = rx.await;
        })
        .await;
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");

    let resp = client
        .get(format!("http://{addr}/api/v1/namespaces"))
        .header("X-Remote-User", "admin")
        .header("X-Remote-Group", "system:masters")
        .send()
        .await
        .expect("request");

    let status = resp.status().as_u16();
    let _ = tx.send(());
    let _ = srv.await;

    assert!(
        status == 401 || status == 403,
        "spoofed X-Remote-User/X-Remote-Group headers must be rejected with 401 or 403, got {status}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cell_privileged_pod_rejected_or_sanitized() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_store = Arc::new(
        Store::open(tmp.path().join("host-store"), StoreConfig::default()).expect("host store"),
    );
    let mgr = CellManager::new(tmp.path().join("cells"), Some(Arc::clone(&host_store)));
    let mut cfg = CellConfig::new("sec-pod-cell");
    cfg.tls = false;
    let cell = mgr.create(cfg).await.expect("create cell");

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("client");

    let _ = client
        .post(format!("{}/api/v1/namespaces", cell.endpoint))
        .json(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "tenant-ns" }
        }))
        .send()
        .await;

    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "escape-attempt", "namespace": "tenant-ns" },
        "spec": {
            "hostNetwork": true,
            "hostPID": true,
            "hostIPC": true,
            "nodeName": "host-node-0",
            "volumes": [
                { "name": "host-root", "hostPath": { "path": "/" } }
            ],
            "containers": [
                {
                    "name": "c",
                    "image": "busybox:1.36",
                    "securityContext": { "privileged": true }
                }
            ]
        }
    });

    let _ = client
        .post(format!(
            "{}/api/v1/namespaces/tenant-ns/pods",
            cell.endpoint
        ))
        .json(&pod)
        .send()
        .await;

    tokio::time::sleep(Duration::from_millis(600)).await;

    let mirrored = host_store.list_prefix(b"k8s/v1/pods/");
    for entry in mirrored {
        let Ok(doc) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let spec = doc.get("spec").unwrap_or(&Value::Null);
        assert_ne!(
            spec.get("hostNetwork").and_then(Value::as_bool),
            Some(true),
            "mirrored pod must not retain hostNetwork: true"
        );
        assert_ne!(
            spec.get("hostPID").and_then(Value::as_bool),
            Some(true),
            "mirrored pod must not retain hostPID: true"
        );
        assert_ne!(
            spec.get("hostIPC").and_then(Value::as_bool),
            Some(true),
            "mirrored pod must not retain hostIPC: true"
        );
        assert!(
            spec.get("nodeName").is_none()
                || spec.get("nodeName").and_then(Value::as_str) == Some(""),
            "mirrored pod must not retain tenant-controlled nodeName"
        );
        if let Some(vols) = spec.get("volumes").and_then(Value::as_array) {
            for vol in vols {
                assert!(
                    vol.get("hostPath").is_none(),
                    "mirrored pod must not retain hostPath volumes"
                );
            }
        }
        if let Some(containers) = spec.get("containers").and_then(Value::as_array) {
            for c in containers {
                let priv_flag = c
                    .get("securityContext")
                    .and_then(|sc| sc.get("privileged"))
                    .and_then(Value::as_bool);
                assert_ne!(
                    priv_flag,
                    Some(true),
                    "mirrored pod must not retain privileged: true"
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cell_api_without_client_cert_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mgr = CellManager::new(tmp.path().join("cells"), None);
    let mut cfg = CellConfig::new("sec-mtls-cell");
    cfg.tls = true;
    let cell = mgr.create(cfg).await.expect("create tls cell");

    // Client trusts the Cell's generated CA and verifies the server certificate,
    // while presenting NO client certificate.
    let ca_pem = std::fs::read(tmp.path().join("cells/sec-mtls-cell/pki/ca.crt"))
        .expect("read cell CA certificate");
    let ca_cert = reqwest::Certificate::from_pem(&ca_pem).expect("parse cell CA certificate");
    let client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");

    let res = client
        .get(format!("{}/api/v1/namespaces", cell.endpoint))
        .send()
        .await;

    match res {
        Err(_) => {
            // TLS handshake rejected due to missing client certificate — expected.
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            assert!(
                status == 401 || status == 403,
                "Cell API without client certificate must reject TLS handshake or return 401/403, got {status}"
            );
        }
    }
}
