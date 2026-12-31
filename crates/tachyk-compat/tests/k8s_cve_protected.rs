//! CVE-specific regression tests for Kubernetes CVEs marked protected.

use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use tachyk_compat::http_shim::{
    HttpAuthConfig, HttpShimConfig, serve_k8s_http_on_listener_with_config,
};
use tachyk_net::EndpointRegistry;
use tachyk_security::RbacEngine;
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn http_req_raw(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

async fn http_json(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let payload = body
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let (st, text) = http_req_raw(addr, method, path, &[], &payload).await;
    let body_str = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    let val = serde_json::from_str(body_str).unwrap_or_else(|_| json!({ "raw": body_str }));
    (st, val)
}

async fn spawn_shim(
    auth: Option<HttpAuthConfig>,
    multi_tenancy_isolation: bool,
) -> (
    tempfile::TempDir,
    std::net::SocketAddr,
    Arc<Store>,
    Arc<EndpointRegistry>,
    tokio::task::JoinHandle<()>,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let registry = EndpointRegistry::new();
    let cfg = HttpShimConfig {
        endpoint_registry: Arc::clone(&registry),
        auth,
        multi_tenancy_isolation,
        ..HttpShimConfig::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store_clone = Arc::clone(&store);
    let handle = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(
            listener,
            store_clone,
            cfg,
            std::future::pending(),
        )
        .await;
    });
    (dir, addr, store, registry, handle)
}

fn build_auth_config() -> HttpAuthConfig {
    let mut bearer_tokens = HashMap::new();
    bearer_tokens.insert("admin-tok-test".to_string(), "admin".to_string());
    bearer_tokens.insert("reader-tok-test".to_string(), "reader".to_string());
    HttpAuthConfig {
        rbac: RbacEngine::with_default_roles(),
        trust_remote_user: false,
        bearer_tokens,
        oidc: None,
    }
}

async fn create_ns(addr: std::net::SocketAddr, name: &str) {
    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": name }
        })),
    )
    .await;
    assert_eq!(st, 201, "namespace {name}: {body}");
}

#[tokio::test]
async fn cve_2026_2270_controller_revision_cross_namespace_pod_blocked() {
    let (_dir, addr, store, _reg, handle) = spawn_shim(None, false).await;
    for ns in ["tenant-a", "tenant-b"] {
        create_ns(addr, ns).await;
    }
    let (st, _) = http_json(
        addr,
        "POST",
        "/apis/apps/v1/namespaces/tenant-a/statefulsets",
        Some(&json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": { "name": "web" },
            "spec": {
                "serviceName": "web",
                "replicas": 1,
                "selector": { "matchLabels": { "app": "web" } },
                "template": {
                    "metadata": {
                        "namespace": "tenant-b",
                        "labels": { "app": "web" }
                    },
                    "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
                }
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    let revisions = store.list_prefix(b"k8s/apps/v1/controllerrevisions/tenant-a/");
    assert!(
        !revisions.is_empty(),
        "StatefulSet reconcile must record a ControllerRevision"
    );
    for entry in &revisions {
        let mut rev: Value = serde_json::from_slice(&entry.value).unwrap();
        rev["data"]["spec"]["template"]["metadata"]["namespace"] = json!("tenant-b");
        store
            .put(entry.key.clone(), serde_json::to_vec(&rev).unwrap())
            .unwrap();
    }

    for entry in store.list_prefix(b"k8s/v1/pods/tenant-a/") {
        let _ = store.delete(&entry.key);
    }
    let (st, _) = http_json(
        addr,
        "PUT",
        "/apis/apps/v1/namespaces/tenant-a/statefulsets/web",
        Some(&json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": { "name": "web", "namespace": "tenant-a" },
            "spec": {
                "serviceName": "web",
                "replicas": 1,
                "selector": { "matchLabels": { "app": "web" } },
                "template": {
                    "metadata": {
                        "namespace": "tenant-b",
                        "labels": { "app": "web" }
                    },
                    "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
                }
            }
        })),
    )
    .await;
    assert!(st == 200 || st == 201, "statefulset update status {st}");

    assert!(
        store.list_prefix(b"k8s/v1/pods/tenant-b/").is_empty(),
        "ControllerRevision template namespace must not create pods in another namespace"
    );
    let pods_a = store.list_prefix(b"k8s/v1/pods/tenant-a/");
    assert!(
        !pods_a.is_empty(),
        "StatefulSet must recreate its pod in its own namespace"
    );
    for entry in pods_a {
        let pod: Value = serde_json::from_slice(&entry.value).unwrap();
        assert_eq!(pod["metadata"]["namespace"], "tenant-a");
    }
    handle.abort();
}

#[tokio::test]
async fn cve_2022_3294_node_proxy_does_not_dial_node_reported_address() {
    let (_dir, addr, store, _reg, handle) = spawn_shim(None, false).await;
    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/nodes",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "edge-1" },
            "status": {
                "addresses": [
                    { "type": "InternalIP", "address": "169.254.169.254" },
                    { "type": "Hostname", "address": "metadata.google.internal" }
                ]
            }
        })),
    )
    .await;
    assert_eq!(st, 201, "node create: {body}");

    store
        .put(
            b"k8s/v1/pods/default/on-edge".to_vec(),
            serde_json::to_vec(&json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "on-edge", "namespace": "default" },
                "spec": { "nodeName": "edge-1", "containers": [{ "name": "c", "image": "busybox" }] }
            }))
            .unwrap(),
        )
        .unwrap();

    let (st, text) = http_req_raw(
        addr,
        "GET",
        "/api/v1/nodes/edge-1:10250/proxy/pods",
        &[],
        &[],
    )
    .await;
    assert_eq!(st, 200, "node proxy: {text}");
    assert!(
        text.contains("PodList"),
        "node proxy must answer from local state: {text}"
    );
    assert!(
        text.contains("on-edge"),
        "node proxy must list pods scheduled on the node: {text}"
    );
    assert!(
        !text.contains("ami-id") && !text.contains("meta-data"),
        "node proxy must not fetch a node-reported metadata address"
    );
    handle.abort();
}

#[tokio::test]
async fn cve_2018_1002105_proxy_error_does_not_reuse_backend_connection() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = backend.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = sock
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror")
                    .await;
                let mut extra = vec![0u8; 1024];
                if let Ok(Ok(n)) = tokio::time::timeout(
                    std::time::Duration::from_millis(300),
                    sock.read(&mut extra),
                )
                .await
                    && n > 0
                {
                    hits.fetch_add(10, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });

    let (_dir, addr, _store, _reg, handle) = spawn_shim(None, false).await;
    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "proxy-pod" },
            "spec": { "containers": [{ "name": "c", "image": "busybox", "ports": [{ "containerPort": backend_addr.port() }] }] },
            "status": { "podIP": "127.0.0.1" }
        })),
    )
    .await;
    assert_eq!(st, 201, "pod create: {body}");

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let path = format!(
        "/api/v1/namespaces/default/pods/proxy-pod:{}/proxy/",
        backend_addr.port()
    );
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\nGET /admin HTTP/1.1\r\nHost: localhost\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stream.read_to_end(&mut raw),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let seen = hits.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        seen >= 1,
        "proxy must have reached the backend, hits={seen}"
    );
    assert!(
        seen < 10,
        "backend connection must not carry a second client request, hits={seen}"
    );
    handle.abort();
}

#[tokio::test]
async fn cve_2018_1002102_pod_proxy_does_not_follow_backend_redirect() {
    let redirect_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_target.local_addr().unwrap();
    let followed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let followed_clone = Arc::clone(&followed);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = redirect_target.accept().await else {
                break;
            };
            followed_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = vec![0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK
Content-Length: 6

secret",
                )
                .await;
        }
    });

    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let location = format!("http://127.0.0.1:{}/latest/meta-data", redirect_addr.port());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = backend.accept().await else {
                break;
            };
            let location = location.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found
Location: {location}
Content-Length: 0
Connection: close

"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (_dir, addr, _store, _reg, handle) = spawn_shim(None, false).await;
    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "redir-pod" },
            "spec": { "containers": [{ "name": "c", "image": "busybox" }] },
            "status": { "podIP": "127.0.0.1" }
        })),
    )
    .await;
    assert_eq!(st, 201, "pod create: {body}");

    let path = format!(
        "/api/v1/namespaces/default/pods/redir-pod:{}/proxy/",
        backend_addr.port()
    );
    let (st, text) = http_req_raw(addr, "GET", &path, &[], &[]).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        followed.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "proxy must not follow backend redirect"
    );
    assert!(
        !text.contains("secret"),
        "proxy must not return redirected body: {text}"
    );
    assert!(
        st == 302 || st == 200 || st == 502,
        "unexpected proxy status {st}: {text}"
    );
    handle.abort();
}

#[tokio::test]
async fn cve_2020_8562_pod_proxy_rejects_hostname_target_without_reresolution() {
    let (_dir, addr, store, _reg, handle) = spawn_shim(None, false).await;
    store
        .put(
            b"k8s/v1/pods/default/dns-pod".to_vec(),
            serde_json::to_vec(&json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": "dns-pod", "namespace": "default" },
                "spec": { "containers": [{ "name": "c", "image": "busybox" }] },
                "status": { "podIP": "metadata.google.internal" }
            }))
            .unwrap(),
        )
        .unwrap();
    let (st, text) = http_req_raw(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/dns-pod:80/proxy/",
        &[],
        &[],
    )
    .await;
    assert_ne!(st, 200, "hostname podIP must not be proxied: {text}");
    assert!(
        text.contains("no assigned podIP") || st == 503 || st == 400,
        "hostname target must be rejected before dialing: {st} {text}"
    );
    handle.abort();
}

#[tokio::test]
async fn cve_2020_8565_bearer_token_absent_from_audit_events() {
    use tachyk_compat::audit_stream::{
        AuditStreamConfig, AuditStreamDispatcher, WebhookSinkConfig,
    };
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let captured_clone = Arc::clone(&captured);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = sink.accept().await else {
                break;
            };
            let captured = Arc::clone(&captured_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                captured.lock().await.extend_from_slice(&buf[..n]);
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK
Content-Length: 0

",
                    )
                    .await;
            });
        }
    });

    let dispatcher = AuditStreamDispatcher::spawn(AuditStreamConfig {
        webhook: Some(WebhookSinkConfig {
            endpoint: format!("http://{sink_addr}/audit"),
            hmac_signing_key: None,
            bearer_credential: None,
        }),
        flush_interval: std::time::Duration::from_millis(50),
        ..AuditStreamConfig::default()
    })
    .expect("audit dispatcher");

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let cfg = HttpShimConfig {
        endpoint_registry: EndpointRegistry::new(),
        auth: Some(build_auth_config()),
        audit_stream: Some(dispatcher),
        ..HttpShimConfig::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ =
            serve_k8s_http_on_listener_with_config(listener, store, cfg, std::future::pending())
                .await;
    });

    let token = "admin-tok-test";
    let (st, text) = http_req_raw(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods",
        &[("Authorization", &format!("Bearer {token}"))],
        &[],
    )
    .await;
    assert_eq!(st, 200, "admin list: {text}");
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    let logs = String::from_utf8_lossy(&captured.lock().await).into_owned();
    assert!(!logs.is_empty(), "audit sink should receive events");
    assert!(
        !logs.contains(token),
        "audit events must not contain bearer tokens"
    );
    handle.abort();
}

#[tokio::test]
async fn cve_2024_7598_terminating_namespace_keeps_cross_namespace_deny() {
    use tachyk_net::{EndpointIdentity, PolicyDirection, PolicyProtocol, PolicyVerdict};
    let (_dir, addr, store, registry, handle) = spawn_shim(None, true).await;
    for ns in ["tenant-a", "tenant-b"] {
        let (st, body) = http_json(
            addr,
            "POST",
            "/api/v1/namespaces",
            Some(&json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": ns,
                    "finalizers": ["kubernetes"],
                    "labels": {
                        "kubernetes.io/metadata.name": ns,
                        "tachyk.dev/tenant-isolation": "strict"
                    }
                }
            })),
        )
        .await;
        assert_eq!(st, 201, "{body}");
    }

    let (st, _) = http_json(
        addr,
        "POST",
        "/apis/networking.k8s.io/v1/namespaces/tenant-b/networkpolicies",
        Some(&json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": { "name": "deny-all", "namespace": "tenant-b" },
            "spec": { "podSelector": {}, "policyTypes": ["Ingress"] }
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, deleted) = http_json(addr, "DELETE", "/api/v1/namespaces/tenant-b", None).await;
    let ns_key = b"k8s/v1/namespaces/_cluster/tenant-b";
    let ns_obj = store
        .get(ns_key)
        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok());
    let terminating = ns_obj
        .as_ref()
        .and_then(|v| v.pointer("/metadata/deletionTimestamp"))
        .is_some();

    // Remove namespace-scoped policies while the namespace is terminating, which is the race window.
    for entry in store.list_prefix(b"k8s/networking.k8s.io/v1/networkpolicies/tenant-b/") {
        let _ = store.delete(&entry.key);
    }

    let src = EndpointIdentity {
        ip: "10.244.1.10".parse().unwrap(),
        namespace: Some("tenant-a".into()),
        pod_labels: std::collections::BTreeMap::new(),
        namespace_labels: std::collections::BTreeMap::from([(
            "kubernetes.io/metadata.name".into(),
            "tenant-a".into(),
        )]),
    };
    let dst = EndpointIdentity {
        ip: "10.244.2.20".parse().unwrap(),
        namespace: Some("tenant-b".into()),
        pod_labels: std::collections::BTreeMap::new(),
        namespace_labels: std::collections::BTreeMap::from([(
            "kubernetes.io/metadata.name".into(),
            "tenant-b".into(),
        )]),
    };
    let verdict = registry.snapshot().policy_engine.evaluate(
        PolicyDirection::Ingress,
        &src,
        &dst,
        PolicyProtocol::Tcp,
        8080,
    );
    assert_eq!(
        verdict,
        PolicyVerdict::Deny,
        "cross-namespace traffic must stay denied while tenant-b terminates; delete_status={st} terminating={terminating} body={deleted}"
    );
    handle.abort();
}

#[tokio::test]
async fn cve_2019_11255_snapshot_cannot_source_pvc_from_another_namespace() {
    let (_dir, addr, store, _reg, handle) = spawn_shim(None, false).await;
    for ns in ["tenant-a", "tenant-b"] {
        create_ns(addr, ns).await;
    }
    store
        .put(
            b"k8s/v1/persistentvolumeclaims/tenant-b/secret-data".to_vec(),
            serde_json::to_vec(&json!({
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": { "name": "secret-data", "namespace": "tenant-b" },
                "spec": { "volumeName": "pv-tenant-b" },
                "status": { "phase": "Bound" }
            }))
            .unwrap(),
        )
        .unwrap();
    store.put(
        b"k8s/v1/persistentvolumes/_cluster/pv-tenant-b".to_vec(),
        serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "metadata": { "name": "pv-tenant-b" },
            "spec": { "csi": { "driver": "local-path.tachyk.dev", "volumeHandle": "vol-tenant-b" } }
        })).unwrap(),
    ).unwrap();

    let (st, body) = http_json(
        addr,
        "POST",
        "/apis/snapshot.storage.k8s.io/v1/namespaces/tenant-a/volumesnapshots",
        Some(&json!({
            "apiVersion": "snapshot.storage.k8s.io/v1",
            "kind": "VolumeSnapshot",
            "metadata": { "name": "steal", "namespace": "tenant-a" },
            "spec": {
                "source": {
                    "persistentVolumeClaimName": "secret-data",
                    "volumeSnapshotContentName": "tenant-b-content"
                }
            }
        })),
    )
    .await;
    assert!(
        st == 201 || st == 400 || st == 403 || st == 422,
        "snapshot create {st}: {body}"
    );

    let contents = store.list_prefix(b"k8s/snapshot.storage.k8s.io/v1/volumesnapshotcontents/");
    for entry in contents {
        let obj: Value = serde_json::from_slice(&entry.value).unwrap();
        let handle_name = obj
            .pointer("/status/snapshotHandle")
            .and_then(Value::as_str)
            .unwrap_or("");
        let src = obj.pointer("/spec/source").cloned().unwrap_or(json!({}));
        assert!(
            !src.to_string().contains("vol-tenant-b") && !handle_name.contains("vol-tenant-b"),
            "snapshot in tenant-a must not capture tenant-b volume: {obj}"
        );
    }
    let snap = store.get(b"k8s/snapshot.storage.k8s.io/v1/volumesnapshots/tenant-a/steal");
    if let Some(entry) = snap {
        let obj: Value = serde_json::from_slice(&entry.value).unwrap();
        let ready = obj
            .pointer("/status/readyToUse")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        assert!(
            !ready,
            "cross-namespace snapshot source must not become ready: {obj}"
        );
    }
    handle.abort();
}

#[tokio::test]
async fn cve_2021_25735_validating_webhook_receives_previous_object_on_update() {
    let webhook = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let webhook_addr = webhook.local_addr().unwrap();
    let captured = Arc::new(tokio::sync::Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = webhook.accept().await else {
                break;
            };
            let captured = Arc::clone(&captured_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let body = req
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.to_string())
                    .unwrap_or_default();
                *captured.lock().await = body.clone();
                let uid = serde_json::from_str::<Value>(&body)
                    .ok()
                    .and_then(|v| {
                        v.pointer("/request/uid")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| "uid".into());
                let resp_body = json!({
                    "apiVersion": "admission.k8s.io/v1",
                    "kind": "AdmissionReview",
                    "response": { "uid": uid, "allowed": true }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (_dir, addr, _store, _reg, handle) = spawn_shim(None, false).await;
    let (st, body) = http_json(
        addr,
        "POST",
        "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
        Some(&json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "observe-old" },
            "webhooks": [{
                "name": "observe.old.example",
                "clientConfig": { "url": format!("http://{webhook_addr}/validate") },
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["UPDATE"],
                    "resources": ["configmaps"]
                }],
                "failurePolicy": "Fail",
                "sideEffects": "None",
                "admissionReviewVersions": ["v1"]
            }]
        })),
    )
    .await;
    assert_eq!(st, 201, "webhook config: {body}");

    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "watched", "labels": { "keep": "previous" } },
            "data": { "color": "blue" }
        })),
    )
    .await;
    assert_eq!(st, 201, "configmap create: {body}");

    let (st, body) = http_json(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps/watched",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "watched", "labels": { "keep": "next" } },
            "data": { "color": "red" }
        })),
    )
    .await;
    assert_eq!(st, 200, "configmap update: {body}");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let review = captured.lock().await.clone();
    assert!(
        review.contains("oldObject"),
        "validating webhook must receive oldObject: {review}"
    );
    assert!(
        review.contains("previous"),
        "oldObject must retain previous labels: {review}"
    );
    assert!(
        review.contains("blue"),
        "oldObject must retain previous data: {review}"
    );
    handle.abort();
}

#[tokio::test]
async fn cve_2022_3172_aggregated_api_redirect_location_not_forwarded() {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::task::JoinHandle;

    struct AbortOnDrop(JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "test-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut srv_params =
        CertificateParams::new(vec!["sample-api.default.svc".to_string()]).unwrap();
    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CommonName, "sample-api.default.svc");
    srv_params.distinguished_name = srv_dn;
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![srv_cert.der().clone()],
        PrivatePkcs8KeyDer::from(srv_key.serialize_der()).into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = listener.local_addr().unwrap().port();
    let served = Arc::new(AtomicUsize::new(0));
    let served_clone = Arc::clone(&served);
    let backend = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let served = Arc::clone(&served_clone);
            connections.spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                {
                    let mut reader = BufReader::new(&mut tls);
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) if line == "\r\n" => break,
                            Ok(_) => {}
                        }
                    }
                }
                let response = b"HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/latest\r\nContent-Length: 9\r\nConnection: close\r\n\r\nredirected";
                if tls.write_all(response).await.is_ok() {
                    served.fetch_add(1, Ordering::SeqCst);
                }
                let _ = tls.shutdown().await;
            });
            while connections.try_join_next().is_some() {}
        }
    });
    let backend = AbortOnDrop(backend);

    let (_dir, addr, store, _reg, handle) = spawn_shim(None, false).await;
    let ca_b64 = base64_encode(ca_cert.pem().as_bytes());
    store
        .put(
            b"k8s/v1/services/default/sample-api".to_vec(),
            serde_json::to_vec(&json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": { "name": "sample-api", "namespace": "default" },
                "spec": { "ports": [{ "port": 443, "targetPort": backend_port }] }
            }))
            .unwrap(),
        )
        .unwrap();
    store.put(
        b"k8s/v1/endpoints/default/sample-api".to_vec(),
        serde_json::to_vec(&json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": { "name": "sample-api", "namespace": "default" },
            "subsets": [{ "addresses": [{ "ip": "127.0.0.1" }], "ports": [{ "port": backend_port }] }]
        })).unwrap(),
    ).unwrap();
    store
        .put(
            b"k8s/apiregistration.k8s.io/v1/apiservices/_cluster/v1alpha1.wardle.example.com"
                .to_vec(),
            serde_json::to_vec(&json!({
                "apiVersion": "apiregistration.k8s.io/v1",
                "kind": "APIService",
                "metadata": { "name": "v1alpha1.wardle.example.com" },
                "spec": {
                    "group": "wardle.example.com",
                    "version": "v1alpha1",
                    "service": { "namespace": "default", "name": "sample-api", "port": 443 },
                    "caBundle": ca_b64
                }
            }))
            .unwrap(),
        )
        .unwrap();

    let (st, text) = http_req_raw(
        addr,
        "GET",
        "/apis/wardle.example.com/v1alpha1/flunders",
        &[],
        &[],
    )
    .await;
    drop(backend);
    assert!(
        served.load(Ordering::SeqCst) > 0,
        "aggregated backend must serve the TLS redirect: {st} {text}"
    );
    assert!(
        text.contains("redirected") || st == 302,
        "aggregated backend redirect response must reach the proxy path: {st} {text}"
    );
    assert!(
        !text.to_ascii_lowercase().contains("location:"),
        "aggregated API redirect Location must not be forwarded: {st} {text}"
    );
    handle.abort();
}

fn base64_encode(input: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(T[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
