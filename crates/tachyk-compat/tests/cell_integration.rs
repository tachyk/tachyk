//! Real integration tests for `tachyk cell` ("Cells") virtual sub-clusters.
//!
//! Verifies:
//! 1. Sub-second creation of isolated Cells (`alpha`, `beta`) with dedicated kubeconfigs.
//! 2. Complete Namespace / ConfigMap / Secret / Pod isolation between Cells.
//! 3. Host-namespace workload syncing for Pods created inside each Cell.
//! 4. Explicit `sleep` + transparent auto-wake on live HTTP Kubernetes API request.
//! 5. Automatic idle-timeout sleep + transparent auto-wake without dropping client requests.
//! 6. Instant copy-on-write / hardlink `snapshot` + `clone` into `alpha-clone` with full
//!    bidirectional mutation isolation.

use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tachyk_compat::cell::{CellCloneOptions, CellConfig, CellManager, CellState};
use tachyk_store::{Store, StoreConfig};

fn client_with_token(token: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).expect("auth header"),
    );
    reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .default_headers(headers)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client")
}

async fn k8s_post(
    client: &reqwest::Client,
    endpoint: &str,
    path: &str,
    body: Value,
) -> (u16, Value) {
    let url = format!("{endpoint}{path}");
    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .expect("POST request failed");
    let status = resp.status().as_u16();
    let val = resp.json::<Value>().await.unwrap_or(Value::Null);
    (status, val)
}

async fn k8s_get(client: &reqwest::Client, endpoint: &str, path: &str) -> (u16, Value) {
    let url = format!("{endpoint}{path}");
    let resp = client.get(&url).send().await.expect("GET request failed");
    let status = resp.status().as_u16();
    let val = resp.json::<Value>().await.unwrap_or(Value::Null);
    (status, val)
}

async fn k8s_put(
    client: &reqwest::Client,
    endpoint: &str,
    path: &str,
    body: Value,
) -> (u16, Value) {
    let url = format!("{endpoint}{path}");
    let resp = client
        .put(&url)
        .json(&body)
        .send()
        .await
        .expect("PUT request failed");
    let status = resp.status().as_u16();
    let val = resp.json::<Value>().await.unwrap_or(Value::Null);
    (status, val)
}

async fn k8s_delete(client: &reqwest::Client, endpoint: &str, path: &str) -> (u16, Value) {
    let url = format!("{endpoint}{path}");
    let resp = client
        .delete(&url)
        .send()
        .await
        .expect("DELETE request failed");
    let status = resp.status().as_u16();
    let val = resp.json::<Value>().await.unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cells_full_isolation_sleep_autowake_snapshot_and_clone() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_store = Arc::new(
        Store::open(tmp.path().join("host-store"), StoreConfig::default()).expect("host store"),
    );
    let mgr = CellManager::new(tmp.path().join("cells"), Some(Arc::clone(&host_store)));
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    // 1. Create two isolated cells (alpha, beta) in sub-second time.
    let t0 = Instant::now();
    let mut cfg_alpha = CellConfig::new("alpha");
    cfg_alpha.tls = false;
    let alpha = mgr.create(cfg_alpha).await.expect("create alpha");
    let alpha_client = client_with_token(&mgr.admin_token("alpha").expect("alpha admin token"));

    let mut cfg_beta = CellConfig::new("beta");
    cfg_beta.tls = false;
    let beta = mgr.create(cfg_beta).await.expect("create beta");
    let beta_client = client_with_token(&mgr.admin_token("beta").expect("beta admin token"));

    // Unauthenticated requests to a Cell API server must be rejected with 401.
    let (unauth_code, _) = k8s_get(&client, &alpha.endpoint, "/api/v1/namespaces").await;
    assert_eq!(
        unauth_code, 401,
        "unauthenticated request to Cell must return 401"
    );
    // Cross-cell token must also be rejected with 401.
    let (cross_code, _) = k8s_get(&beta_client, &alpha.endpoint, "/api/v1/namespaces").await;
    assert_eq!(
        cross_code, 401,
        "beta token must not authenticate against alpha Cell"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "cell creation should be sub-second per cell, took {:?}",
        t0.elapsed()
    );
    assert_eq!(alpha.state, CellState::Running);
    assert_eq!(beta.state, CellState::Running);
    assert_ne!(alpha.endpoint, beta.endpoint);
    assert!(alpha.kubeconfig_path.is_file());
    assert!(beta.kubeconfig_path.is_file());

    // 2. Populate Namespace, ConfigMap, Secret, and Pod in alpha and verify complete isolation from beta.
    let (code, _) = k8s_post(
        &alpha_client,
        &alpha.endpoint,
        "/api/v1/namespaces",
        json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "team-a" } }),
    )
    .await;
    assert!(
        code == 200 || code == 201,
        "create ns in alpha failed: {code}"
    );

    let (code, _) = k8s_post(
        &alpha_client,
        &alpha.endpoint,
        "/api/v1/namespaces/team-a/configmaps",
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "app-cfg", "namespace": "team-a" },
            "data": { "env": "alpha-prod" }
        }),
    )
    .await;
    assert!(
        code == 200 || code == 201,
        "create cm in alpha failed: {code}"
    );

    let (code, _) = k8s_post(
        &alpha_client,
        &alpha.endpoint,
        "/api/v1/namespaces/team-a/secrets",
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "db-creds", "namespace": "team-a" },
            "data": { "password": "c2VjcmV0LWFscGhh" }
        }),
    )
    .await;
    assert!(
        code == 200 || code == 201,
        "create secret in alpha failed: {code}"
    );

    let (code, _) = k8s_post(
        &alpha_client,
        &alpha.endpoint,
        "/api/v1/namespaces/team-a/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "web-1", "namespace": "team-a" },
            "spec": { "containers": [{ "name": "app", "image": "nginx:1.27" }] }
        }),
    )
    .await;
    assert!(
        code == 200 || code == 201,
        "create pod in alpha failed: {code}"
    );

    // Verify beta cannot see alpha's namespace, ConfigMap, Secret, or Pod.
    let (code, _) = k8s_get(&beta_client, &beta.endpoint, "/api/v1/namespaces/team-a").await;
    assert_eq!(code, 404, "beta must not see alpha's namespace");
    let (code, _) = k8s_get(
        &beta_client,
        &beta.endpoint,
        "/api/v1/namespaces/team-a/configmaps/app-cfg",
    )
    .await;
    assert_eq!(code, 404, "beta must not see alpha's ConfigMap");
    let (code, _) = k8s_get(
        &beta_client,
        &beta.endpoint,
        "/api/v1/namespaces/team-a/secrets/db-creds",
    )
    .await;
    assert_eq!(code, 404, "beta must not see alpha's Secret");
    let (code, _) = k8s_get(
        &beta_client,
        &beta.endpoint,
        "/api/v1/namespaces/team-a/pods/web-1",
    )
    .await;
    assert_eq!(code, 404, "beta must not see alpha's Pod");

    // Verify host-namespace workload syncing mirrored alpha's pod into tachyk-cell-alpha.
    let host_pod_key = b"k8s/v1/pods/tachyk-cell-alpha/alpha--team-a--web-1";
    let mut synced = false;
    for _ in 0..40 {
        if host_store.get(host_pod_key).is_some() {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        synced,
        "alpha pod should be mirrored into scoped host namespace"
    );

    // 3. Explicit sleep + transparent auto-wake on live HTTP API request.
    let slept = mgr.sleep("alpha").await.expect("sleep alpha");
    assert_eq!(slept.state, CellState::Sleeping);
    assert_eq!(slept.sleep_count, 1);

    // Hit sleeping alpha directly via HTTP — must transparently wake without dropping connection!
    let (code, cm_val) = k8s_get(
        &alpha_client,
        &alpha.endpoint,
        "/api/v1/namespaces/team-a/configmaps/app-cfg",
    )
    .await;
    assert_eq!(code, 200, "transparent wake-on-request should return 200");
    assert_eq!(cm_val["data"]["env"], "alpha-prod");

    let woke_status = mgr.status("alpha").await.expect("status alpha");
    assert_eq!(woke_status.state, CellState::Running);
    assert!(woke_status.wake_count >= 1);
    assert_eq!(woke_status.pod_count, 1);

    // 4. Instant snapshot + clone into alpha-clone and verify bidirectional mutation isolation.
    let snap = mgr
        .snapshot("alpha", "snap-1")
        .await
        .expect("snapshot alpha");
    assert_eq!(snap.cell_name, "alpha");
    assert_eq!(snap.snapshot_id, "snap-1");
    assert!(
        snap.hardlinked_files >= 1,
        "snapshot should hardlink snapshot.bin"
    );

    let clone_start = Instant::now();
    let cloned = mgr
        .clone_cell(
            "alpha@snap-1",
            "alpha-clone",
            CellCloneOptions {
                tls: Some(false),
                ..Default::default()
            },
        )
        .await
        .expect("clone alpha-clone");
    let clone_client =
        client_with_token(&mgr.admin_token("alpha-clone").expect("clone admin token"));
    assert!(
        clone_start.elapsed() < Duration::from_secs(2),
        "clone should complete in milliseconds/sub-second"
    );
    assert_eq!(cloned.state, CellState::Running);

    // All objects from alpha are immediately queryable in alpha-clone!
    let (code, cloned_cm) = k8s_get(
        &clone_client,
        &cloned.endpoint,
        "/api/v1/namespaces/team-a/configmaps/app-cfg",
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(cloned_cm["data"]["env"], "alpha-prod");

    let (code, cloned_secret) = k8s_get(
        &clone_client,
        &cloned.endpoint,
        "/api/v1/namespaces/team-a/secrets/db-creds",
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(cloned_secret["data"]["password"], "c2VjcmV0LWFscGhh");

    let (code, _) = k8s_get(
        &clone_client,
        &cloned.endpoint,
        "/api/v1/namespaces/team-a/pods/web-1",
    )
    .await;
    assert_eq!(code, 200);

    // Mutate alpha-clone and delete its pod — verify alpha is completely untouched!
    let (code, _) = k8s_put(
        &clone_client,
        &cloned.endpoint,
        "/api/v1/namespaces/team-a/configmaps/app-cfg",
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "app-cfg", "namespace": "team-a" },
            "data": { "env": "clone-mutated" }
        }),
    )
    .await;
    assert_eq!(code, 200);

    let (code, _) = k8s_delete(
        &clone_client,
        &cloned.endpoint,
        "/api/v1/namespaces/team-a/pods/web-1",
    )
    .await;
    assert!(code == 200 || code == 202);

    // Verify alpha still has original ConfigMap data and Pod!
    let (code, orig_cm) = k8s_get(
        &alpha_client,
        &alpha.endpoint,
        "/api/v1/namespaces/team-a/configmaps/app-cfg",
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(
        orig_cm["data"]["env"], "alpha-prod",
        "mutating alpha-clone must not mutate alpha"
    );
    let (code, _) = k8s_get(
        &alpha_client,
        &alpha.endpoint,
        "/api/v1/namespaces/team-a/pods/web-1",
    )
    .await;
    assert_eq!(
        code, 200,
        "deleting pod in alpha-clone must not delete pod in alpha"
    );

    // 5. Cleanup via remove() cleans up host-mirrored pods too.
    mgr.remove("alpha").await.expect("remove alpha");
    assert!(
        host_store.get(host_pod_key).is_none(),
        "removing alpha must clean up its mirrored host pod"
    );
    mgr.shutdown_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cell_auto_sleep_controller_and_transparent_https_wake() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mgr = CellManager::new(tmp.path().join("cells"), None);

    // Create a TLS-enabled cell with a short idle timeout (200ms) to verify auto-sleep + HTTPS wake.
    let mut cfg = CellConfig::new("sleeper");
    cfg.idle_timeout = Some(Duration::from_millis(200));
    cfg.tls = true;
    let status = mgr.create(cfg).await.expect("create sleeper");
    assert_eq!(status.state, CellState::Running);
    assert!(status.endpoint.starts_with("https://"));

    // Wait for auto-sleep controller to transition sleeper -> Sleeping.
    let mut auto_slept = false;
    for _ in 0..40 {
        let st = mgr.status("sleeper").await.expect("status");
        if st.state == CellState::Sleeping {
            auto_slept = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        auto_slept,
        "cell should automatically transition to Sleeping after idle_timeout"
    );

    // Verify that a TLS client without a client certificate is rejected (mandatory mTLS).
    let ca_pem = std::fs::read(tmp.path().join("cells/sleeper/pki/ca.crt")).expect("ca.crt");
    let ca_cert = reqwest::Certificate::from_pem(&ca_pem).expect("parse ca");
    let no_mtls_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert.clone())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("no-mtls client");
    let no_mtls_res = no_mtls_client
        .get(format!("{}/api/v1/namespaces", status.endpoint))
        .send()
        .await;
    assert!(
        no_mtls_res.is_err(),
        "TLS request without client certificate must fail mTLS handshake"
    );

    // Send a live mTLS HTTPS request using the cell's dedicated CA and admin client certificate.
    let mut identity_pem =
        std::fs::read(tmp.path().join("cells/sleeper/pki/admin.crt")).expect("admin.crt");
    identity_pem.extend_from_slice(
        &std::fs::read(tmp.path().join("cells/sleeper/pki/admin.key")).expect("admin.key"),
    );
    let identity = reqwest::Identity::from_pem(&identity_pem).expect("parse admin mTLS identity");
    let https_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .identity(identity)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("https mtls client");

    let (code, body) = k8s_get(&https_client, &status.endpoint, "/api/v1/namespaces").await;
    assert_eq!(
        code, 200,
        "mTLS HTTPS request to sleeping cell should transparently wake it"
    );
    assert_eq!(body["kind"], "NamespaceList");

    let woke = mgr.status("sleeper").await.expect("status after wake");
    assert_eq!(woke.state, CellState::Running);
    assert!(woke.wake_count >= 1);

    mgr.shutdown_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cell_pod_mirror_blocks_privileged_and_strips_host_fields() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let host_store = Arc::new(
        Store::open(tmp.path().join("host-store"), StoreConfig::default()).expect("host store"),
    );
    let mgr = CellManager::new(tmp.path().join("cells"), Some(Arc::clone(&host_store)));
    let mut cfg = CellConfig::new("tenant");
    cfg.tls = false;
    let status = mgr.create(cfg).await.expect("create tenant");
    let client = client_with_token(&mgr.admin_token("tenant").expect("tenant admin token"));

    let (code, _) = k8s_post(
        &client,
        &status.endpoint,
        "/api/v1/namespaces",
        json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "work" } }),
    )
    .await;
    assert!(code == 200 || code == 201);

    // 1. Privileged / hostNetwork / hostPath pod must NOT be mirrored into host_store.
    let (code, _) = k8s_post(
        &client,
        &status.endpoint,
        "/api/v1/namespaces/work/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "escape-pod", "namespace": "work" },
            "spec": {
                "hostNetwork": true,
                "volumes": [{ "name": "host", "hostPath": { "path": "/" } }],
                "containers": [{
                    "name": "pwn",
                    "image": "alpine:3.20",
                    "securityContext": { "privileged": true }
                }]
            }
        }),
    )
    .await;
    assert!(code == 200 || code == 201);

    // 2. Safe pod with host-targeting fields must be mirrored with host fields stripped.
    let (code, _) = k8s_post(
        &client,
        &status.endpoint,
        "/api/v1/namespaces/work/pods",
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "safe-pod", "namespace": "work" },
            "spec": {
                "nodeName": "control-plane-0",
                "serviceAccountName": "host-admin",
                "containers": [{ "name": "app", "image": "nginx:1.25" }]
            }
        }),
    )
    .await;
    assert!(code == 200 || code == 201);

    let safe_key = b"k8s/v1/pods/tachyk-cell-tenant/tenant--work--safe-pod";
    let escape_key = b"k8s/v1/pods/tachyk-cell-tenant/tenant--work--escape-pod";
    let mut mirrored = None;
    for _ in 0..40 {
        if let Some(entry) = host_store.get(safe_key) {
            mirrored = Some(serde_json::from_slice::<Value>(&entry.value).expect("pod json"));
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mirrored = mirrored.expect("safe pod should be mirrored to host_store");
    assert!(
        host_store.get(escape_key).is_none(),
        "privileged/hostNetwork/hostPath pod must NEVER be mirrored to host_store"
    );
    assert!(mirrored["spec"].get("nodeName").is_none());
    assert!(mirrored["spec"].get("serviceAccountName").is_none());
    assert_eq!(mirrored["spec"]["automountServiceAccountToken"], false);
    assert_eq!(
        mirrored["spec"]["containers"][0]["securityContext"]["allowPrivilegeEscalation"],
        false
    );

    mgr.shutdown_all().await;
}
