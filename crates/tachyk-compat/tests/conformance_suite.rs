use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tachyk_compat::http_shim::{
    HttpAuthConfig, HttpShimConfig, serve_k8s_http_on_listener_with_config,
};
use tachyk_net::{
    EndpointIdentity, GatewayRouter, HttpBackendRef, HttpPathMatch, HttpRoute, HttpRouteMatch,
    HttpRouteRule, LabelSelector, NetworkPolicy, NetworkPolicyEngine, NetworkPolicyIngressRule,
    NetworkPolicyPeer, NetworkPolicyPort, PathMatchType, PolicyDirection, PolicyProtocol,
    PolicyVerdict, RouteRequest,
};
use tachyk_security::{RbacEngine, RoleBinding};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_shim(
    cfg: HttpShimConfig,
) -> (
    TempDir,
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async move {
            let _ = rx.await;
        })
        .await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    (dir, addr, tx, handle)
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    auth_header: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let ct = content_type.unwrap_or("application/json");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(auth) = auth_header {
        req.push_str(&format!("Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(payload);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body_out = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(rest)
    } else {
        rest.to_string()
    };
    (status, body_out)
}

fn decode_chunked(mut s: &str) -> String {
    let mut out = String::new();
    while let Some((len_hex, rest)) = s.split_once("\r\n") {
        let len = usize::from_str_radix(len_hex.trim(), 16).unwrap_or(0);
        if len == 0 {
            break;
        }
        if rest.len() < len {
            out.push_str(rest);
            break;
        }
        out.push_str(&rest[..len]);
        s = rest.get(len + 2..).unwrap_or("");
    }
    out
}

async fn open_watch(addr: SocketAddr, path: &str) -> BufReader<TcpStream> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1

"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let mut status_ok = false;
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line.contains("200 OK") {
            status_ok = true;
        }
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    assert!(status_ok, "watch stream must return 200 OK for {path}");
    reader
}

async fn read_watch_until(reader: &mut BufReader<TcpStream>, needle: &str) -> String {
    let mut acc = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_millis(500), reader.read_line(&mut line)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(_)) => {
                acc.push_str(&line);
                if acc.contains(needle) {
                    return acc;
                }
            }
            _ => continue,
        }
    }
    acc
}

#[tokio::test]
async fn conformance_01_api_discovery_health_and_openapi_v2() {
    let (_dir, addr, stop, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // Health endpoints
    for ep in ["/healthz", "/livez", "/readyz"] {
        let (st, body) = http_req(addr, "GET", ep, None, None, None).await;
        assert_eq!(st, 200, "{ep} must return 200");
        assert_eq!(body.trim(), "ok");
    }

    // /version
    let (st, body) = http_req(addr, "GET", "/version", None, None, None).await;
    assert_eq!(st, 200);
    let ver: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(ver["major"], "1");
    assert_eq!(ver["minor"], "38");
    assert!(ver["gitVersion"].as_str().unwrap().starts_with("v1.38."));

    // /api and /api/v1
    let (st, body) = http_req(addr, "GET", "/api", None, None, None).await;
    assert_eq!(st, 200);
    let api: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(api["kind"], "APIVersions");
    assert_eq!(api["versions"], json!(["v1"]));

    let (st, body) = http_req(addr, "GET", "/api/v1", None, None, None).await;
    assert_eq!(st, 200);
    let v1: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v1["kind"], "APIResourceList");
    assert_eq!(v1["groupVersion"], "v1");
    let v1_names: Vec<&str> = v1["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    for expected in [
        "pods",
        "pods/status",
        "services",
        "configmaps",
        "secrets",
        "namespaces",
        "nodes",
        "endpoints",
        "events",
        "serviceaccounts",
        "persistentvolumes",
        "persistentvolumeclaims",
    ] {
        assert!(
            v1_names.contains(&expected),
            "missing /api/v1 resource {expected}"
        );
    }

    // /apis + single-group /apis/{group} + /apis/{group}/{version}
    let (st, body) = http_req(addr, "GET", "/apis", None, None, None).await;
    assert_eq!(st, 200);
    let apis: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(apis["kind"], "APIGroupList");

    for (group, version) in [
        ("apps", "v1"),
        ("batch", "v1"),
        ("apiextensions.k8s.io", "v1"),
        ("admissionregistration.k8s.io", "v1"),
        ("networking.k8s.io", "v1"),
        ("gateway.networking.k8s.io", "v1"),
    ] {
        let (st, gbody) = http_req(addr, "GET", &format!("/apis/{group}"), None, None, None).await;
        assert_eq!(st, 200, "/apis/{group} must return 200");
        let grp: Value = serde_json::from_str(&gbody).unwrap();
        assert_eq!(grp["kind"], "APIGroup");
        assert_eq!(grp["name"], group);

        let (st, gvbody) = http_req(
            addr,
            "GET",
            &format!("/apis/{group}/{version}"),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "/apis/{group}/{version} must return 200");
        let rl: Value = serde_json::from_str(&gvbody).unwrap();
        assert_eq!(rl["kind"], "APIResourceList");
        assert_eq!(rl["groupVersion"], format!("{group}/{version}"));
    }

    // /openapi/v2
    let (st, body) = http_req(addr, "GET", "/openapi/v2", None, None, None).await;
    assert_eq!(st, 200);
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["swagger"], "2.0");
    assert!(
        doc["paths"]
            .as_object()
            .unwrap()
            .contains_key("/api/v1/namespaces/{namespace}/pods")
    );
    assert!(
        doc["definitions"]
            .as_object()
            .unwrap()
            .contains_key("io.k8s.api.core.v1.Pod")
    );

    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_02_resource_lifecycle_selectors_and_validation() {
    let (_dir, addr, stop, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // Lifecycle matrix across core, apps, batch resources
    let cases = [
        ("/api/v1/namespaces/default/pods", "pod-a", "Pod"),
        ("/api/v1/namespaces/default/configmaps", "cm-a", "ConfigMap"),
        ("/api/v1/namespaces/default/secrets", "sec-a", "Secret"),
        ("/api/v1/namespaces/default/services", "svc-a", "Service"),
        ("/api/v1/namespaces/default/endpoints", "ep-a", "Endpoints"),
        ("/api/v1/namespaces/default/events", "ev-a", "Event"),
        (
            "/api/v1/namespaces/default/serviceaccounts",
            "sa-a",
            "ServiceAccount",
        ),
        (
            "/api/v1/namespaces/default/persistentvolumeclaims",
            "pvc-a",
            "PersistentVolumeClaim",
        ),
        ("/api/v1/namespaces", "ns-a", "Namespace"),
        ("/api/v1/nodes", "node-a", "Node"),
        ("/api/v1/persistentvolumes", "pv-a", "PersistentVolume"),
        (
            "/apis/apps/v1/namespaces/default/deployments",
            "dep-a",
            "Deployment",
        ),
        (
            "/apis/apps/v1/namespaces/default/replicasets",
            "rs-a",
            "ReplicaSet",
        ),
        (
            "/apis/apps/v1/namespaces/default/statefulsets",
            "sts-a",
            "StatefulSet",
        ),
        (
            "/apis/apps/v1/namespaces/default/daemonsets",
            "ds-a",
            "DaemonSet",
        ),
        ("/apis/batch/v1/namespaces/default/jobs", "job-a", "Job"),
        (
            "/apis/batch/v1/namespaces/default/cronjobs",
            "cj-a",
            "CronJob",
        ),
    ];

    for (collection, name, expected_kind) in cases {
        let manifest = json!({
            "metadata": {
                "name": name,
                "labels": { "suite": "conformance", "tier": "core" }
            },
            "spec": { "replicas": 1 }
        })
        .to_string();

        // POST -> 201
        let (st, created) = http_req(addr, "POST", collection, None, None, Some(&manifest)).await;
        assert_eq!(st, 201, "POST {collection} failed: {created}");
        let cval: Value = serde_json::from_str(&created).unwrap();
        assert_eq!(cval["kind"], expected_kind);
        assert_eq!(cval["metadata"]["name"], name);
        let uid = cval["metadata"]["uid"].as_str().unwrap().to_string();
        let rv1 = cval["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .to_string();

        // Duplicate POST -> 409 AlreadyExists
        let (st, dup) = http_req(addr, "POST", collection, None, None, Some(&manifest)).await;
        assert_eq!(
            st, 409,
            "duplicate POST {collection} must return 409: {dup}"
        );

        // GET item -> 200
        let item_path = format!("{collection}/{name}");
        let (st, got) = http_req(addr, "GET", &item_path, None, None, None).await;
        assert_eq!(st, 200);
        let gval: Value = serde_json::from_str(&got).unwrap();
        assert_eq!(gval["metadata"]["uid"], uid);

        // LIST with labelSelector and fieldSelector
        let (st, listed) = http_req(
            addr,
            "GET",
            &format!(
                "{collection}?labelSelector=suite=conformance&fieldSelector=metadata.name={name}"
            ),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(st, 200);
        let lval: Value = serde_json::from_str(&listed).unwrap();
        assert_eq!(lval["items"].as_array().unwrap().len(), 1);

        // PUT with matching resourceVersion -> 200 + UID preserved
        let updated_manifest = json!({
            "metadata": {
                "name": name,
                "resourceVersion": rv1,
                "labels": { "suite": "conformance", "tier": "updated" }
            },
            "spec": { "replicas": 2 }
        })
        .to_string();
        let (st, put_resp) =
            http_req(addr, "PUT", &item_path, None, None, Some(&updated_manifest)).await;
        assert_eq!(st, 200, "PUT {item_path} failed: {put_resp}");
        let pval: Value = serde_json::from_str(&put_resp).unwrap();
        assert_eq!(
            pval["metadata"]["uid"], uid,
            "PUT must preserve metadata.uid"
        );
        assert_eq!(pval["spec"]["replicas"], 2);

        // DELETE -> 200, second DELETE -> 404
        let (st, del_resp) = http_req(addr, "DELETE", &item_path, None, None, None).await;
        assert_eq!(st, 200);
        let dval: Value = serde_json::from_str(&del_resp).unwrap();
        assert_eq!(dval["status"], "Success");

        let (st, _) = http_req(addr, "DELETE", &item_path, None, None, None).await;
        assert_eq!(st, 404);
    }

    // Validation edge cases:
    // 1. PUT on non-existent resource -> 404
    let (st, _) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps/does-not-exist",
        None,
        None,
        Some(r#"{"metadata":{"name":"does-not-exist"}}"#),
    )
    .await;
    assert_eq!(st, 404);

    // 2. POST with namespace mismatch -> 400
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/ns-one/configmaps",
        None,
        None,
        Some(r#"{"metadata":{"name":"bad-ns","namespace":"ns-two"}}"#),
    )
    .await;
    assert_eq!(st, 400);

    // 3. PUT with name mismatch -> 400
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        None,
        None,
        Some(r#"{"metadata":{"name":"good-name"}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let (st, _) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps/good-name",
        None,
        None,
        Some(r#"{"metadata":{"name":"wrong-name"}}"#),
    )
    .await;
    assert_eq!(st, 400);

    // 4. Unknown path -> 404, invalid method -> 405
    let (st, _) = http_req(
        addr,
        "GET",
        "/apis/nonexistent.io/v1/things",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404);
    let (st, _) = http_req(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/configmaps",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 405);

    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_03_optimistic_concurrency_rv_monotonicity_and_watch() {
    let cfg = HttpShimConfig {
        bookmark_interval: Duration::from_millis(80),
        auth: None,
        ..HttpShimConfig::default()
    };
    let (_dir, addr, stop, handle) = spawn_shim(cfg).await;

    // Create pod
    let pod = json!({
        "metadata": { "name": "watch-pod", "labels": { "app": "watcher" } },
        "spec": { "containers": [{ "name": "app", "image": "busybox:1.36" }] }
    })
    .to_string();
    let (st, body) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        None,
        None,
        Some(&pod),
    )
    .await;
    assert_eq!(st, 201);
    let v1: Value = serde_json::from_str(&body).unwrap();
    let rv1: u64 = v1["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // Update pod -> rv2 > rv1
    let pod_v2 = json!({
        "metadata": {
            "name": "watch-pod",
            "resourceVersion": rv1.to_string(),
            "labels": { "app": "watcher", "rev": "2" }
        },
        "spec": { "containers": [{ "name": "app", "image": "busybox:1.37" }] }
    })
    .to_string();
    let (st, body) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/pods/watch-pod",
        None,
        None,
        Some(&pod_v2),
    )
    .await;
    assert_eq!(st, 200);
    let v2: Value = serde_json::from_str(&body).unwrap();
    let rv2: u64 = v2["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(rv2 > rv1, "resourceVersion must be strictly monotonic");

    // Stale PUT with rv1 -> 409 Conflict
    let (st, conflict_body) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/pods/watch-pod",
        None,
        None,
        Some(&pod_v2),
    )
    .await;
    assert_eq!(
        st, 409,
        "stale resourceVersion PUT must return 409: {conflict_body}"
    );
    let cerr: Value = serde_json::from_str(&conflict_body).unwrap();
    assert_eq!(cerr["reason"], "Conflict");

    // Stale PUT /status with rv1 -> 409 Conflict
    let stale_status = json!({
        "metadata": { "resourceVersion": rv1.to_string() },
        "status": { "phase": "Running" }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/pods/watch-pod/status",
        None,
        None,
        Some(&stale_status),
    )
    .await;
    assert_eq!(st, 409);

    // Valid PUT /status with rv2 -> 200, rv3 > rv2
    let fresh_status = json!({
        "metadata": { "resourceVersion": rv2.to_string() },
        "status": { "phase": "Running" }
    })
    .to_string();
    let (st, sbody) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/pods/watch-pod/status",
        None,
        None,
        Some(&fresh_status),
    )
    .await;
    assert_eq!(st, 200);
    let v3: Value = serde_json::from_str(&sbody).unwrap();
    let rv3: u64 = v3["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(rv3 > rv2);

    // Watch with resourceVersion resume + allowWatchBookmarks=true
    let mut watch = open_watch(
        addr,
        &format!(
            "/api/v1/namespaces/default/pods?watch=true&resourceVersion={rv3}&allowWatchBookmarks=true"
        ),
    )
    .await;

    // Trigger ADDED and DELETED events after rv3
    let pod2 = json!({
        "metadata": { "name": "watch-pod-2" },
        "spec": { "containers": [{ "name": "c", "image": "alpine:3.20" }] }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        None,
        None,
        Some(&pod2),
    )
    .await;
    assert_eq!(st, 201);

    let added_chunk = read_watch_until(&mut watch, "watch-pod-2").await;
    assert!(
        added_chunk.contains("ADDED"),
        "expected ADDED event: {added_chunk}"
    );
    assert!(
        !added_chunk.contains("\"watch-pod\""),
        "resume from rv3 must not replay older watch-pod: {added_chunk}"
    );

    let (st, _) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/pods/watch-pod-2",
        Some("application/merge-patch+json"),
        None,
        Some(r#"{"metadata":{"labels":{"patched":"true"}}}"#),
    )
    .await;
    assert_eq!(st, 200);
    let modified_chunk = read_watch_until(&mut watch, "MODIFIED").await;
    assert!(
        modified_chunk.contains("MODIFIED"),
        "expected MODIFIED event: {modified_chunk}"
    );

    let (st, _) = http_req(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/pods/watch-pod-2",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let deleted_chunk = read_watch_until(&mut watch, "DELETED").await;
    assert!(
        deleted_chunk.contains("DELETED"),
        "expected DELETED event: {deleted_chunk}"
    );

    let bookmark_chunk = read_watch_until(&mut watch, "BOOKMARK").await;
    assert!(
        bookmark_chunk.contains("BOOKMARK"),
        "expected BOOKMARK frame: {bookmark_chunk}"
    );

    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_04_status_isolation_patches_and_ssa_conflicts() {
    let (_dir, addr, stop, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    let dep = json!({
        "metadata": { "name": "api-srv", "labels": { "app": "api" } },
        "spec": {
            "replicas": 2,
            "template": {
                "spec": {
                    "containers": [
                        { "name": "web", "image": "nginx:1.25", "env": [{ "name": "LOG", "value": "info" }] }
                    ]
                }
            }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/apps/v1/namespaces/default/deployments",
        None,
        None,
        Some(&dep),
    )
    .await;
    assert_eq!(st, 201);

    // 1. PUT /status sets status while ignoring spec changes
    let (st, sresp) = http_req(
        addr,
        "PUT",
        "/apis/apps/v1/namespaces/default/deployments/api-srv/status",
        None,
        None,
        Some(r#"{"spec":{"replicas":999},"status":{"readyReplicas":2,"availableReplicas":2}}"#),
    )
    .await;
    assert_eq!(st, 200);
    let sval: Value = serde_json::from_str(&sresp).unwrap();
    assert_eq!(sval["spec"]["replicas"], 2);
    assert_eq!(sval["status"]["readyReplicas"], 2);

    // 2. Main-resource PUT preserves existing .status even if client tries to overwrite or omit it
    let (st, mresp) = http_req(
        addr,
        "PUT",
        "/apis/apps/v1/namespaces/default/deployments/api-srv",
        None,
        None,
        Some(r#"{"metadata":{"name":"api-srv","labels":{"app":"api"}},"spec":{"replicas":3},"status":{"readyReplicas":0}}"#),
    )
    .await;
    assert_eq!(st, 200);
    let mval: Value = serde_json::from_str(&mresp).unwrap();
    assert_eq!(mval["spec"]["replicas"], 3);
    assert_eq!(
        mval["status"]["readyReplicas"], 2,
        "main PUT must preserve .status"
    );

    // 3. RFC 6902 JSON Patch (application/json-patch+json) on main resource & failing test op -> 422
    let jp_ok = json!([
        { "op": "test", "path": "/spec/replicas", "value": 3 },
        { "op": "replace", "path": "/spec/replicas", "value": 4 },
        { "op": "add", "path": "/metadata/labels/patched", "value": "json-patch" }
    ])
    .to_string();
    let (st, jresp) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/api-srv",
        Some("application/json-patch+json"),
        None,
        Some(&jp_ok),
    )
    .await;
    assert_eq!(st, 200, "RFC 6902 JSON Patch failed: {jresp}");
    let jval: Value = serde_json::from_str(&jresp).unwrap();
    assert_eq!(jval["spec"]["replicas"], 4);
    assert_eq!(jval["metadata"]["labels"]["patched"], "json-patch");

    let jp_fail = json!([
        { "op": "test", "path": "/spec/replicas", "value": 99 }
    ])
    .to_string();
    let (st, _) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/api-srv",
        Some("application/json-patch+json"),
        None,
        Some(&jp_fail),
    )
    .await;
    assert_eq!(st, 422, "failing JSON Patch test op must return 422");

    // 4. JSON Patch on /status preserves spec
    let jp_status = json!([
        { "op": "replace", "path": "/status/readyReplicas", "value": 4 },
        { "op": "replace", "path": "/spec/replicas", "value": 0 }
    ])
    .to_string();
    let (st, jsresp) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/api-srv/status",
        Some("application/json-patch+json"),
        None,
        Some(&jp_status),
    )
    .await;
    assert_eq!(st, 200);
    let jsval: Value = serde_json::from_str(&jsresp).unwrap();
    assert_eq!(jsval["status"]["readyReplicas"], 4);
    assert_eq!(
        jsval["spec"]["replicas"], 4,
        "PATCH /status must not modify .spec"
    );

    // 5. Server-Side Apply ownership, 409 Conflict, and force=true
    let ssa_mgr_a = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "ssa-cm" },
        "data": { "mode": "prod", "region": "eu-central" }
    })
    .to_string();
    let (st, ssa_resp) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/ssa-cm?fieldManager=platform-cli",
        Some("application/apply-patch+json"),
        None,
        Some(&ssa_mgr_a),
    )
    .await;
    assert_eq!(st, 201);
    let ssa_val: Value = serde_json::from_str(&ssa_resp).unwrap();
    assert!(ssa_val["metadata"]["managedFields"].is_array());

    // Conflicting manager without force -> 409
    let ssa_mgr_b = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "ssa-cm" },
        "data": { "mode": "staging" }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/ssa-cm?fieldManager=gitops-agent",
        Some("application/apply-patch+json"),
        None,
        Some(&ssa_mgr_b),
    )
    .await;
    assert_eq!(st, 409, "SSA cross-manager conflict must return 409");

    // Same change with force=true -> 200
    let (st, forced_resp) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/ssa-cm?fieldManager=gitops-agent&force=true",
        Some("application/apply-patch+json"),
        None,
        Some(&ssa_mgr_b),
    )
    .await;
    assert_eq!(st, 200);
    let fval: Value = serde_json::from_str(&forced_resp).unwrap();
    assert_eq!(fval["data"]["mode"], "staging");
    assert_eq!(fval["data"]["region"], "eu-central");

    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_05_dynamic_crd_discovery_crud_and_openapi() {
    let (_dir, addr, stop, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "testwidgets.conformance.example.io" },
        "spec": {
            "group": "conformance.example.io",
            "scope": "Namespaced",
            "names": {
                "plural": "testwidgets",
                "singular": "testwidget",
                "kind": "TestWidget",
                "listKind": "TestWidgetList"
            },
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "subresources": { "status": {} }
            }]
        }
    })
    .to_string();

    let (st, created) = http_req(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        None,
        None,
        Some(&crd),
    )
    .await;
    assert_eq!(st, 201, "CRD creation failed: {created}");

    // Single-group discovery for dynamic CRD group
    let (st, gbody) = http_req(
        addr,
        "GET",
        "/apis/conformance.example.io",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let gval: Value = serde_json::from_str(&gbody).unwrap();
    assert_eq!(gval["kind"], "APIGroup");
    assert_eq!(gval["name"], "conformance.example.io");

    // Create CR instance + update /status + verify /openapi/v2 includes it
    let cr = json!({
        "metadata": { "name": "w1" },
        "spec": { "size": "large" }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/conformance.example.io/v1/namespaces/default/testwidgets",
        None,
        None,
        Some(&cr),
    )
    .await;
    assert_eq!(st, 201);

    let (st, sresp) = http_req(
        addr,
        "PUT",
        "/apis/conformance.example.io/v1/namespaces/default/testwidgets/w1/status",
        None,
        None,
        Some(r#"{"spec":{"size":"tiny"},"status":{"ready":true}}"#),
    )
    .await;
    assert_eq!(st, 200);
    let sval: Value = serde_json::from_str(&sresp).unwrap();
    assert_eq!(sval["spec"]["size"], "large");
    assert_eq!(sval["status"]["ready"], true);

    let (st, oapi) = http_req(addr, "GET", "/openapi/v2", None, None, None).await;
    assert_eq!(st, 200);
    assert!(oapi.contains("/apis/conformance.example.io/v1/namespaces/{namespace}/testwidgets"));

    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_06_rbac_cel_admission_and_webhooks() {
    // 1. RBAC 401/403 enforcement
    let rbac = RbacEngine::with_default_roles();
    rbac.bind(RoleBinding {
        subject: "alice".to_string(),
        role: "viewer".to_string(),
    });
    rbac.bind(RoleBinding {
        subject: "bob".to_string(),
        role: "admin".to_string(),
    });

    let mut tokens = HashMap::new();
    tokens.insert("tok-viewer".to_string(), "alice".to_string());
    tokens.insert("tok-admin".to_string(), "bob".to_string());

    let cfg = HttpShimConfig {
        auth: Some(HttpAuthConfig::with_tokens(rbac, tokens)),
        ..HttpShimConfig::default()
    };
    let (_dir, addr, stop, handle) = spawn_shim(cfg).await;

    // Missing token -> 401
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 401);

    // Viewer GET -> 200, POST -> 403
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods",
        None,
        Some("Bearer tok-viewer"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        None,
        Some("Bearer tok-viewer"),
        Some(r#"{"metadata":{"name":"blocked"}}"#),
    )
    .await;
    assert_eq!(st, 403);

    // Admin registers a CEL ValidatingAdmissionPolicy requiring metadata.labels.env == 'prod'
    let vap = json!({
        "metadata": { "name": "require-prod-label" },
        "spec": {
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["configmaps"]
                }]
            },
            "validations": [{
                "expression": "has(object.metadata.labels) && object.metadata.labels.env == 'prod'",
                "message": "configmaps must carry label env=prod"
            }]
        }
    })
    .to_string();
    let (st, vresp) = http_req(
        addr,
        "POST",
        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
        None,
        Some("Bearer tok-admin"),
        Some(&vap),
    )
    .await;
    assert_eq!(st, 201, "VAP creation failed: {vresp}");

    // Spawn local mutating webhook server that injects label mutated=yes
    let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    let wh_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = wh_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                    let review: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
                    let uid = review["request"]["uid"].as_str().unwrap_or("u1");
                    let patch = json!([
                        { "op": "add", "path": "/metadata/labels/mutated", "value": "yes" }
                    ]);
                    let patch_b64 = base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        patch.to_string(),
                    );
                    let resp_body = json!({
                        "apiVersion": "admission.k8s.io/v1",
                        "kind": "AdmissionReview",
                        "response": {
                            "uid": uid,
                            "allowed": true,
                            "patchType": "JSONPatch",
                            "patch": patch_b64
                        }
                    })
                    .to_string();
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(resp_body)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let mwc = json!({
        "metadata": { "name": "inject-mutated-label" },
        "webhooks": [{
            "name": "mutate.conformance.local",
            "clientConfig": { "url": format!("http://{wh_addr}/mutate") },
            "rules": [{
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "operations": ["CREATE"],
                "resources": ["configmaps"]
            }],
            "failurePolicy": "Fail"
        }]
    })
    .to_string();
    let (st, mresp) = http_req(
        addr,
        "POST",
        "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations",
        None,
        Some("Bearer tok-admin"),
        Some(&mwc),
    )
    .await;
    assert_eq!(st, 201, "MWC creation failed: {mresp}");

    let binding = json!({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": { "name": "require-env-prod-binding" },
        "spec": {
            "policyName": "require-prod-label",
            "validationActions": ["Deny"]
        }
    })
    .to_string();
    let (st, bresp) = http_req(
        addr,
        "POST",
        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
        None,
        Some("Bearer tok-admin"),
        Some(&binding),
    )
    .await;
    assert_eq!(st, 201, "VAPB creation failed: {bresp}");

    // Non-compliant ConfigMap -> denied by CEL (422 Invalid)
    let (st, deny_resp) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        None,
        Some("Bearer tok-admin"),
        Some(r#"{"metadata":{"name":"bad-cm","labels":{"env":"dev"}}}"#),
    )
    .await;
    assert_eq!(
        st, 422,
        "CEL policy must deny non-prod configmap: {deny_resp}"
    );
    assert!(deny_resp.contains("env=prod"));

    // Compliant ConfigMap -> mutated by webhook + allowed by CEL (201)
    let (st, allow_resp) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        None,
        Some("Bearer tok-admin"),
        Some(r#"{"metadata":{"name":"good-cm","labels":{"env":"prod"}}}"#),
    )
    .await;
    assert_eq!(
        st, 201,
        "compliant configmap should be allowed: {allow_resp}"
    );
    let aval: Value = serde_json::from_str(&allow_resp).unwrap();
    assert_eq!(aval["metadata"]["labels"]["mutated"], "yes");

    wh_task.abort();
    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_07_networkpolicy_gateway_api_and_prometheus_metrics() {
    let (_dir, addr, stop, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // NetworkPolicy CRUD
    let np = json!({
        "metadata": { "name": "allow-web" },
        "spec": {
            "podSelector": { "matchLabels": { "app": "api" } },
            "policyTypes": ["Ingress"]
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies",
        None,
        None,
        Some(&np),
    )
    .await;
    assert_eq!(st, 201);

    // Evaluate NetworkPolicyEngine directly
    let mut engine = NetworkPolicyEngine::new(vec![]);
    engine.upsert(NetworkPolicy {
        name: "allow-web".to_string(),
        namespace: "default".to_string(),
        pod_selector: LabelSelector {
            match_labels: BTreeMap::from([("app".to_string(), "api".to_string())]),
            match_expressions: vec![],
        },
        policy_types: vec![PolicyDirection::Ingress],
        ingress: vec![NetworkPolicyIngressRule {
            from: vec![NetworkPolicyPeer {
                pod_selector: Some(LabelSelector {
                    match_labels: BTreeMap::from([("role".to_string(), "frontend".to_string())]),
                    match_expressions: vec![],
                }),
                namespace_selector: None,
                ip_block: None,
            }],
            ports: vec![NetworkPolicyPort {
                protocol: PolicyProtocol::Tcp,
                port: Some(8080),
                end_port: None,
            }],
        }],
        egress: vec![],
    });
    let api_pod = EndpointIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(10, 42, 0, 10)),
        namespace: Some("default".to_string()),
        namespace_labels: BTreeMap::new(),
        pod_labels: BTreeMap::from([("app".to_string(), "api".to_string())]),
    };
    let fe_pod = EndpointIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(10, 42, 0, 11)),
        namespace: Some("default".to_string()),
        namespace_labels: BTreeMap::new(),
        pod_labels: BTreeMap::from([("role".to_string(), "frontend".to_string())]),
    };
    let rogue_pod = EndpointIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(10, 42, 0, 12)),
        namespace: Some("default".to_string()),
        namespace_labels: BTreeMap::new(),
        pod_labels: BTreeMap::from([("role".to_string(), "rogue".to_string())]),
    };
    assert_eq!(
        engine.evaluate(
            PolicyDirection::Ingress,
            &fe_pod,
            &api_pod,
            PolicyProtocol::Tcp,
            8080
        ),
        PolicyVerdict::Allow
    );
    assert_eq!(
        engine.evaluate(
            PolicyDirection::Ingress,
            &rogue_pod,
            &api_pod,
            PolicyProtocol::Tcp,
            8080
        ),
        PolicyVerdict::Deny
    );

    // Gateway API CRUD (GatewayClass, Gateway, HTTPRoute)
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
        None,
        None,
        Some(r#"{"metadata":{"name":"tachyk-gw"},"spec":{"controllerName":"tachyk.dev/gateway"}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/gateway.networking.k8s.io/v1/namespaces/default/gateways",
        None,
        None,
        Some(r#"{"metadata":{"name":"edge-gw"},"spec":{"gatewayClassName":"tachyk-gw"}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes",
        None,
        None,
        Some(r#"{"metadata":{"name":"api-route"},"spec":{"hostnames":["api.tachyk.dev"]}}"#),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/gateway.networking.k8s.io/v1/namespaces/default/tlsroutes",
        None,
        None,
        Some(r#"{"metadata":{"name":"tls-route"},"spec":{"hostnames":["tls.tachyk.dev"]}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/gateway.networking.k8s.io/v1/namespaces/default/grpcroutes",
        None,
        None,
        Some(r#"{"metadata":{"name":"grpc-route"},"spec":{"hostnames":["grpc.tachyk.dev"]}}"#),
    )
    .await;
    assert_eq!(st, 201);

    // GatewayRouter path + host matching
    let mut router = GatewayRouter::new();
    router.upsert_route(HttpRoute {
        name: "api-route".to_string(),
        namespace: "default".to_string(),
        parent_refs: vec![],
        hostnames: vec!["api.tachyk.dev".to_string()],
        rules: vec![HttpRouteRule {
            matches: vec![HttpRouteMatch {
                path: Some(HttpPathMatch {
                    match_type: PathMatchType::PathPrefix,
                    value: "/v1/".to_string(),
                }),
                ..Default::default()
            }],
            backend_refs: vec![HttpBackendRef {
                name: "api-svc".to_string(),
                namespace: None,
                port: 8080,
                weight: 100,
            }],
            ..Default::default()
        }],
    });
    let empty_hdrs = BTreeMap::new();
    let matched = router.resolve(&RouteRequest {
        host: "api.tachyk.dev",
        path: "/v1/orders",
        method: "GET",
        headers: &empty_hdrs,
    });
    assert_eq!(
        matched.map(|b| (b.service_name, b.port)),
        Some(("api-svc".to_string(), 8080))
    );
    assert!(
        router
            .resolve(&RouteRequest {
                host: "other.tachyk.dev",
                path: "/v1/orders",
                method: "GET",
                headers: &empty_hdrs,
            })
            .is_none()
    );

    // Prometheus /metrics
    let (st, metrics) = http_req(addr, "GET", "/metrics", None, None, None).await;
    assert_eq!(st, 200);
    assert!(metrics.contains("tachyk_http_requests_total"));
    assert!(metrics.contains("tachyk_store_revision"));
    assert!(metrics.contains("tachyk_watch_active_streams"));

    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_08_http2_h2c_multiplexed_client_compatibility() {
    let (_dir, addr, stop, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Send 4 concurrent multiplexed requests over a single HTTP/2 connection
    let f1 = sender.send_request(
        Request::builder()
            .method(Method::GET)
            .uri("http://127.0.0.1/version")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    );
    let f2 = sender.send_request(
        Request::builder()
            .method(Method::GET)
            .uri("http://127.0.0.1/apis/apps")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    );
    let f3 = sender.send_request(
        Request::builder()
            .method(Method::POST)
            .uri("http://127.0.0.1/api/v1/namespaces/default/configmaps")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"metadata":{"name":"h2-cm"},"data":{"proto":"h2c"}}"#,
            )))
            .unwrap(),
    );
    let f4 = sender.send_request(
        Request::builder()
            .method(Method::GET)
            .uri("http://127.0.0.1/openapi/v2")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    );

    let (r1, r2, r3, r4) = tokio::try_join!(f1, f2, f3, f4).unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r3.status(), StatusCode::CREATED);
    assert_eq!(r4.status(), StatusCode::OK);

    let b3 = r3.into_body().collect().await.unwrap().to_bytes();
    let v3: Value = serde_json::from_slice(&b3).unwrap();
    assert_eq!(v3["data"]["proto"], "h2c");

    conn_task.abort();
    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_09_finalizers_and_deletion_timestamp_lifecycle() {
    let (_dir, addr, stop, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    let (st, created) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        None,
        Some(
            r#"{"metadata":{"name":"fin-cm","finalizers":["example.com/cleanup"]},"data":{"k":"v"}}"#,
        ),
    )
    .await;
    assert_eq!(st, 201, "create fin-cm failed: {created}");
    let cv: Value = serde_json::from_str(&created).unwrap();
    let rv1 = cv["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();

    let mut watch = open_watch(
        addr,
        &format!("/api/v1/namespaces/default/configmaps?watch=true&resourceVersion={rv1}"),
    )
    .await;

    // DELETE with active finalizer -> 200 with deletionTimestamp, object still present
    let (st, del_resp) = http_req(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/fin-cm",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "DELETE fin-cm failed: {del_resp}");
    let dv: Value = serde_json::from_str(&del_resp).unwrap();
    assert!(
        dv["metadata"]["deletionTimestamp"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "deletionTimestamp must be set: {dv}"
    );
    let mod_event = read_watch_until(&mut watch, "MODIFIED").await;
    assert!(mod_event.contains("deletionTimestamp"));

    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/fin-cm",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "object with finalizer must remain readable");

    // Clear finalizers via PATCH -> immediately finalized and DELETED watch event emitted
    let (st, patch_resp) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/fin-cm",
        Some("application/merge-patch+json"),
        None,
        Some(r#"{"metadata":{"finalizers":[]}}"#),
    )
    .await;
    assert_eq!(st, 200, "PATCH clearing finalizers failed: {patch_resp}");

    let del_event = read_watch_until(&mut watch, "DELETED").await;
    assert!(del_event.contains("fin-cm"));

    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/fin-cm",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404, "object must be removed once finalizers clear");

    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_10_owner_references_gc_and_propagation_policy() {
    let (_dir, addr, stop, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // 1. Background cascade respecting dependent finalizers
    let (st, p1) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"gc-parent"}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let p1_uid = serde_json::from_str::<Value>(&p1).unwrap()["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        None,
        Some(&format!(
            r#"{{"metadata":{{"name":"gc-child-plain","ownerReferences":[{{"apiVersion":"v1","kind":"ConfigMap","name":"gc-parent","uid":"{p1_uid}"}}]}}}}"#
        )),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        None,
        Some(&format!(
            r#"{{"metadata":{{"name":"gc-child-fin","finalizers":["example.com/hold"],"ownerReferences":[{{"apiVersion":"v1","kind":"ConfigMap","name":"gc-parent","uid":"{p1_uid}"}}]}}}}"#
        )),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_req(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/gc-parent?propagationPolicy=Background",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/gc-child-plain",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404, "unblocked dependent must be garbage collected");

    let (st, held_body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/gc-child-fin",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(
        st, 200,
        "dependent with finalizer must stay until finalized"
    );
    let held_val: Value = serde_json::from_str(&held_body).unwrap();
    assert!(held_val["metadata"]["deletionTimestamp"].as_str().is_some());

    // 2. Orphan propagationPolicy preserves dependents
    let (st, p2) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"orphan-parent"}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let p2_uid = serde_json::from_str::<Value>(&p2).unwrap()["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        None,
        Some(&format!(
            r#"{{"metadata":{{"name":"orphan-child","ownerReferences":[{{"apiVersion":"v1","kind":"ConfigMap","name":"orphan-parent","uid":"{p2_uid}"}}]}}}}"#
        )),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_req(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/orphan-parent?propagationPolicy=Orphan",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/orphan-child",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "Orphan policy must preserve dependents");

    // 3. Foreground deletion retains owner until finalizer-blocked dependent clears
    let (st, p3) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"fg-parent"}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let p3_uid = serde_json::from_str::<Value>(&p3).unwrap()["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        None,
        Some(&format!(
            r#"{{"metadata":{{"name":"fg-child","finalizers":["example.com/fg"],"ownerReferences":[{{"apiVersion":"v1","kind":"ConfigMap","name":"fg-parent","uid":"{p3_uid}"}}]}}}}"#
        )),
    )
    .await;
    assert_eq!(st, 201);

    let (st, fg_del) = http_req(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/configmaps/fg-parent?propagationPolicy=Foreground",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let fg_val: Value = serde_json::from_str(&fg_del).unwrap();
    assert_eq!(
        fg_val["metadata"]["finalizers"],
        json!(["foregroundDeletion"])
    );

    let (st, _) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/fg-child",
        Some("application/merge-patch+json"),
        None,
        Some(r#"{"metadata":{"finalizers":[]}}"#),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/fg-parent",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(
        st, 404,
        "foreground parent must finalize once dependent clears"
    );

    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_11_namespace_deletion_lifecycle_and_protection() {
    let (_dir, addr, stop, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // Protected system namespaces cannot be deleted
    for sys_ns in ["default", "kube-system", "kube-public", "kube-node-lease"] {
        let (st, _) = http_req(
            addr,
            "DELETE",
            &format!("/api/v1/namespaces/{sys_ns}"),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(st, 403, "system namespace {sys_ns} must be protected");
    }

    // Create user namespace -> Active phase
    let (st, ns_created) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"wave1-ns"}}"#),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(
        serde_json::from_str::<Value>(&ns_created).unwrap()["status"]["phase"],
        "Active"
    );

    // Populate plain ConfigMap and finalizer-protected Secret inside wave1-ns
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/wave1-ns/configmaps",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"cm-plain"}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/wave1-ns/secrets",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"sec-fin","finalizers":["example.com/ns-hold"]}}"#),
    )
    .await;
    assert_eq!(st, 201);

    // DELETE namespace -> Terminating, plain CM purged, finalizer Secret marked terminating
    let (st, del_ns) = http_req(
        addr,
        "DELETE",
        "/api/v1/namespaces/wave1-ns",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let ns_val: Value = serde_json::from_str(&del_ns).unwrap();
    assert_eq!(ns_val["status"]["phase"], "Terminating");
    assert!(ns_val["metadata"]["deletionTimestamp"].as_str().is_some());

    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/wave1-ns/configmaps/cm-plain",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(
        st, 404,
        "plain resource in terminating namespace must be purged"
    );

    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/wave1-ns/secrets/sec-fin",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "finalizer-blocked resource must remain");

    // Clear Secret finalizer -> Secret and terminating Namespace both finalize
    let (st, _) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/wave1-ns/secrets/sec-fin",
        Some("application/merge-patch+json"),
        None,
        Some(r#"{"metadata":{"finalizers":[]}}"#),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = http_req(addr, "GET", "/api/v1/namespaces/wave1-ns", None, None, None).await;
    assert_eq!(st, 404, "namespace must finalize once all resources clear");

    let _ = stop.send(());
    let _ = handle.await;
}

async fn read_ws_frame_client(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    if stream.read_exact(&mut hdr).await.is_err() {
        return None;
    }
    let opcode = hdr[0] & 0x0F;
    let mut len = (hdr[1] & 0x7F) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.ok()?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.ok()?;
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload).await.ok()?;
    }
    Some((opcode, payload))
}

async fn write_ws_masked_client_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) {
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    let mut buf = Vec::with_capacity(6 + payload.len());
    buf.push(0x80 | (opcode & 0x0F));
    buf.push(0x80 | (payload.len() as u8));
    buf.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        buf.push(b ^ mask[i & 3]);
    }
    stream.write_all(&buf).await.unwrap();
    stream.flush().await.unwrap();
}

#[tokio::test]
async fn conformance_12_pod_log_exec_v5_websocket_portforward_and_proxy() {
    use tachyk_agent::streams::{LogStreamKind, PodLogRegistry};

    let logs = PodLogRegistry::new();
    let pod_buf = logs.get_or_create("pods/default/stream-pod").await;
    pod_buf.push(LogStreamKind::Stdout, "line-1");
    pod_buf.push(LogStreamKind::Stdout, "line-2");
    pod_buf.push(LogStreamKind::Stdout, "line-3");

    let cfg = HttpShimConfig {
        log_registry: logs,
        auth: None,
        ..HttpShimConfig::default()
    };
    let (_dir, addr, stop, handle) = spawn_shim(cfg).await;

    // Create Pod
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"stream-pod","labels":{"app":"echo"}},"spec":{"containers":[{"name":"app","image":"busybox"}]}}"#),
    )
    .await;
    assert_eq!(st, 201);

    // 1. Pod /log with tailLines & timestamps + 404 for missing pod
    let (st, log_body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/stream-pod/log?tailLines=2&timestamps=true",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let log_lines: Vec<&str> = log_body.lines().collect();
    assert_eq!(log_lines.len(), 2, "expected 2 tailed lines: {log_body}");
    assert!(log_lines[0].ends_with("line-2"));
    assert!(log_lines[1].ends_with("line-3"));

    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/missing-pod/log",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404);

    // 2. Non-upgrade probe to /exec -> 400 BadRequest
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/stream-pod/exec?command=echo&command=hi",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 400);

    // 3. Real WebSocket v5.channel.k8s.io /exec handshake & stdout/status frames
    let mut ws = TcpStream::connect(addr).await.unwrap();
    let req = concat!(
        "GET /api/v1/namespaces/default/pods/stream-pod/exec?command=echo&command=wave1-ok&stdout=true&stderr=true HTTP/1.1\r\n",
        "Host: localhost\r\n",
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        "Sec-WebSocket-Version: 13\r\n",
        "Sec-WebSocket-Protocol: v5.channel.k8s.io, v4.channel.k8s.io\r\n",
        "\r\n"
    );
    ws.write_all(req.as_bytes()).await.unwrap();
    let mut hdr_buf = Vec::new();
    let mut b = [0u8; 1];
    while !hdr_buf.ends_with(b"\r\n\r\n") {
        ws.read_exact(&mut b).await.unwrap();
        hdr_buf.push(b[0]);
    }
    let hdr_str = String::from_utf8_lossy(&hdr_buf);
    assert!(
        hdr_str.starts_with("HTTP/1.1 101"),
        "expected 101: {hdr_str}"
    );
    assert!(hdr_str.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    assert!(
        hdr_str
            .to_ascii_lowercase()
            .contains("sec-websocket-protocol: v5.channel.k8s.io")
    );

    let mut stdout_data = Vec::new();
    let mut status_json = String::new();
    while let Some((op, payload)) = read_ws_frame_client(&mut ws).await {
        if op == 0x8 {
            break;
        }
        if op == 0x2 && !payload.is_empty() {
            match payload[0] {
                1 => stdout_data.extend_from_slice(&payload[1..]),
                3 => status_json.push_str(&String::from_utf8_lossy(&payload[1..])),
                _ => {}
            }
        }
    }
    assert_eq!(String::from_utf8_lossy(&stdout_data).trim(), "wave1-ok");
    let st_val: Value = serde_json::from_str(&status_json).unwrap();
    assert_eq!(st_val["status"], "Success");

    // 4. Real WebSocket /portforward to local TCP echo server
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let mut pf = TcpStream::connect(addr).await.unwrap();
    let pf_req = format!(
        "GET /api/v1/namespaces/default/pods/stream-pod/portforward?ports={echo_port} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"
    );
    pf.write_all(pf_req.as_bytes()).await.unwrap();
    let mut pf_hdr = Vec::new();
    while !pf_hdr.ends_with(b"\r\n\r\n") {
        pf.read_exact(&mut b).await.unwrap();
        pf_hdr.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&pf_hdr).starts_with("HTTP/1.1 101"));
    // Read initial 2-byte port header frames on channels 0 and 1
    let (_, p0) = read_ws_frame_client(&mut pf).await.unwrap();
    let (_, p1) = read_ws_frame_client(&mut pf).await.unwrap();
    assert_eq!(p0[0], 0);
    assert_eq!(u16::from_le_bytes([p0[1], p0[2]]), echo_port);
    assert_eq!(p1[0], 1);
    // Send data on channel 0 and verify echo
    let mut send_frame = vec![0u8];
    send_frame.extend_from_slice(b"ping-pf");
    write_ws_masked_client_frame(&mut pf, 0x2, &send_frame).await;
    let (_, echoed) = read_ws_frame_client(&mut pf).await.unwrap();
    assert_eq!(echoed[0], 0);
    assert_eq!(&echoed[1..], b"ping-pf");
    write_ws_masked_client_frame(&mut pf, 0x2, &[255, 0]).await;
    let _ = echo_task.await;

    // 5. Service /proxy forwarding + 503 when no ready endpoints exist
    let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    let backend_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = backend_listener.accept().await {
            let mut req_buf = [0u8; 512];
            let n = s.read(&mut req_buf).await.unwrap_or(0);
            let req_line = String::from_utf8_lossy(&req_buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let body = format!("proxied:{req_line}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    // Empty service -> 503 ServiceUnavailable
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/services",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"empty-svc"},"spec":{"selector":{"app":"nobody"},"ports":[{"port":80}]}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/services/empty-svc/proxy",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 301);
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/services/empty-svc/proxy/",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 503);

    // Backed service -> 200 OK with forwarded path and query
    let (st, _) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/pods/stream-pod/status",
        Some("application/json"),
        None,
        Some(r#"{"status":{"phase":"Running","podIP":"127.0.0.1"}}"#),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/services",
        Some("application/json"),
        None,
        Some(&format!(
            r#"{{"metadata":{{"name":"proxy-svc"}},"spec":{{"selector":{{"app":"echo"}},"ports":[{{"port":{backend_port},"targetPort":{backend_port}}}]}}}}"#
        )),
    )
    .await;
    assert_eq!(st, 201);

    let (st, proxied) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/services/proxy-svc/proxy/hello/world?x=1",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "Service /proxy failed: {proxied}");
    assert!(
        proxied.contains("/hello/world?x=1"),
        "unexpected proxy body: {proxied}"
    );
    let _ = backend_task.await;

    let _ = stop.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_13_service_clusterip_endpointslice_and_cluster_dns() {
    use tachyk_net::{DNS_TYPE_A, DnsServer, EndpointRegistry, build_dns_query};

    let registry = EndpointRegistry::new();
    let cfg = HttpShimConfig {
        endpoint_registry: std::sync::Arc::clone(&registry),
        auth: None,
        ..HttpShimConfig::default()
    };
    let (_dir, addr, stop, handle) = spawn_shim(cfg).await;

    // 1. discovery.k8s.io/v1 discovery & OpenAPI v2
    let (st, disc_body) =
        http_req(addr, "GET", "/apis/discovery.k8s.io/v1", None, None, None).await;
    assert_eq!(st, 200);
    assert!(disc_body.contains("endpointslices"));

    let (st, oa_body) = http_req(addr, "GET", "/openapi/v2", None, None, None).await;
    assert_eq!(st, 200);
    assert!(oa_body.contains("/apis/discovery.k8s.io/v1/namespaces/{namespace}/endpointslices"));

    // 2. Service ClusterIP, Headless, and NodePort allocation
    let (st, s1) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/services",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"api-svc"},"spec":{"selector":{"app":"api"},"ports":[{"name":"http","port":80,"targetPort":8080}]}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let s1_val: Value = serde_json::from_str(&s1).unwrap();
    assert_eq!(s1_val["spec"]["clusterIP"], "10.96.0.2");

    let (st, hl) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/services",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"headless-svc"},"spec":{"clusterIP":"None","selector":{"app":"api"},"ports":[{"port":8080}]}}"#),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(
        serde_json::from_str::<Value>(&hl).unwrap()["spec"]["clusterIP"],
        "None"
    );

    let (st, np) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/services",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"np-svc"},"spec":{"type":"NodePort","ports":[{"port":80}]}}"#),
    )
    .await;
    assert_eq!(st, 201);
    let np_val: Value = serde_json::from_str(&np).unwrap();
    assert_eq!(np_val["spec"]["clusterIP"], "10.96.0.3");
    let assigned_np = np_val["spec"]["ports"][0]["nodePort"].as_u64().unwrap();
    assert!((30000..=32767).contains(&assigned_np));

    // 3. Create matching Pod + set podIP -> auto-syncs Endpoints, EndpointSlice, and live DNS
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some("application/json"),
        None,
        Some(r#"{"metadata":{"name":"api-pod-1","labels":{"app":"api"}},"spec":{"containers":[{"name":"api","image":"nginx"}]}}"#),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/pods/api-pod-1/status",
        Some("application/json"),
        None,
        Some(r#"{"status":{"phase":"Running","podIP":"10.244.0.15"}}"#),
    )
    .await;
    assert_eq!(st, 200);

    let (st, ep_body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/endpoints/api-svc",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "Endpoints not auto-synced: {ep_body}");
    let ep_val: Value = serde_json::from_str(&ep_body).unwrap();
    assert_eq!(ep_val["subsets"][0]["addresses"][0]["ip"], "10.244.0.15");

    let (st, slice_body) = http_req(
        addr,
        "GET",
        "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/api-svc",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "EndpointSlice not auto-synced: {slice_body}");
    let slice_val: Value = serde_json::from_str(&slice_body).unwrap();
    assert_eq!(slice_val["addressType"], "IPv4");
    assert_eq!(
        slice_val["metadata"]["labels"]["kubernetes.io/service-name"],
        "api-svc"
    );
    assert_eq!(slice_val["endpoints"][0]["addresses"][0], "10.244.0.15");
    assert_eq!(slice_val["endpoints"][0]["conditions"]["ready"], true);

    // 4. Live in-cluster DNS resolution for *.svc.cluster.local
    let dns_server = DnsServer::bind("127.0.0.1:0".parse().unwrap(), registry).unwrap();
    let dns_addr = dns_server.local_addr();
    let (dns_stop_tx, dns_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let dns_task = tokio::spawn(async move {
        let _ = dns_server
            .serve(async move {
                let _ = dns_stop_rx.await;
            })
            .await;
    });

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // ClusterIP lookup
    let q1 = build_dns_query(0x1111, "api-svc.default.svc.cluster.local", DNS_TYPE_A);
    client.send_to(&q1, dns_addr).await.unwrap();
    let mut rbuf = [0u8; 512];
    let (n, _) = client.recv_from(&mut rbuf).await.unwrap();
    assert_eq!(
        &rbuf[n - 4..n],
        &[10, 96, 0, 2],
        "expected ClusterIP 10.96.0.2"
    );

    // Headless lookup -> resolves to Pod IP 10.244.0.15
    let q2 = build_dns_query(0x2222, "headless-svc.default.svc.cluster.local", DNS_TYPE_A);
    client.send_to(&q2, dns_addr).await.unwrap();
    let (n, _) = client.recv_from(&mut rbuf).await.unwrap();
    assert_eq!(
        &rbuf[n - 4..n],
        &[10, 244, 0, 15],
        "expected Pod IP 10.244.0.15"
    );

    let _ = dns_stop_tx.send(());
    let _ = dns_task.await;
    let _ = stop.send(());
    let _ = handle.await;
}

// ---------------------------------------------------------------------------
// 14. Deployment RollingUpdate, Revision Rollback, /scale, and Cascade Delete
// ---------------------------------------------------------------------------

#[tokio::test]
async fn conformance_14_deployment_rolling_update_rollback_scale_and_cascade_delete() {
    let (_tmp, addr, _tx, _handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // 1. Discovery and OpenAPI v2 advertise /scale, ReplicationController, and ControllerRevision.
    let (st, v1_res) = http_req(addr, "GET", "/api/v1", None, None, None).await;
    assert_eq!(st, 200);
    let v1_json: Value = serde_json::from_str(&v1_res).unwrap();
    let v1_names: Vec<&str> = v1_json["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    assert!(v1_names.contains(&"replicationcontrollers"));
    assert!(v1_names.contains(&"replicationcontrollers/scale"));

    let (st, apps_res) = http_req(addr, "GET", "/apis/apps/v1", None, None, None).await;
    assert_eq!(st, 200);
    let apps_json: Value = serde_json::from_str(&apps_res).unwrap();
    let apps_names: Vec<&str> = apps_json["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    assert!(apps_names.contains(&"deployments/scale"));
    assert!(apps_names.contains(&"replicasets/scale"));
    assert!(apps_names.contains(&"statefulsets/scale"));
    assert!(apps_names.contains(&"controllerrevisions"));

    // 2. Create Deployment (replicas=2, image=nginx:1.25).
    let dep_v1 = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "web-roll", "namespace": "default" },
        "spec": {
            "replicas": 2,
            "selector": { "matchLabels": { "app": "web-roll" } },
            "strategy": {
                "type": "RollingUpdate",
                "rollingUpdate": { "maxSurge": 1, "maxUnavailable": 1 }
            },
            "template": {
                "metadata": { "labels": { "app": "web-roll" } },
                "spec": {
                    "containers": [{ "name": "web", "image": "nginx:1.25" }]
                }
            }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/apps/v1/namespaces/default/deployments",
        Some("application/json"),
        None,
        Some(&dep_v1),
    )
    .await;
    assert_eq!(st, 201);

    let (st, dep_get) = http_req(
        addr,
        "GET",
        "/apis/apps/v1/namespaces/default/deployments/web-roll",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let dep_val: Value = serde_json::from_str(&dep_get).unwrap();
    assert_eq!(dep_val["status"]["replicas"], 2);
    assert_eq!(dep_val["status"]["readyReplicas"], 2);
    assert_eq!(dep_val["status"]["availableReplicas"], 2);
    assert_eq!(
        dep_val["metadata"]["annotations"]["deployment.kubernetes.io/revision"],
        "1"
    );

    // Verify 1 owned ReplicaSet and 2 owned Pods materialized.
    let (st, rs_list) = http_req(
        addr,
        "GET",
        "/apis/apps/v1/namespaces/default/replicasets?labelSelector=app%3Dweb-roll",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let rs_items = serde_json::from_str::<Value>(&rs_list).unwrap()["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(rs_items.len(), 1);
    let rs1_name = rs_items[0]["metadata"]["name"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        rs_items[0]["metadata"]["annotations"]["deployment.kubernetes.io/revision"],
        "1"
    );

    let (st, pod_list) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods?labelSelector=app%3Dweb-roll",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pods_v1 = serde_json::from_str::<Value>(&pod_list).unwrap()["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(pods_v1.len(), 2);
    assert_eq!(pods_v1[0]["spec"]["containers"][0]["image"], "nginx:1.25");

    // 3. Rolling update to nginx:1.26 -> creates revision 2 RS and scales down revision 1 RS.
    let patch_v2 = json!({
        "spec": {
            "template": {
                "metadata": { "labels": { "app": "web-roll" } },
                "spec": {
                    "containers": [{ "name": "web", "image": "nginx:1.26" }]
                }
            }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/web-roll",
        Some("application/merge-patch+json"),
        None,
        Some(&patch_v2),
    )
    .await;
    assert_eq!(st, 200);

    let (st, rs_list2) = http_req(
        addr,
        "GET",
        "/apis/apps/v1/namespaces/default/replicasets?labelSelector=app%3Dweb-roll",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let rs_items2 = serde_json::from_str::<Value>(&rs_list2).unwrap()["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(rs_items2.len(), 2, "old RS must be retained at 0 replicas");
    let old_rs = rs_items2
        .iter()
        .find(|r| r["metadata"]["name"] == rs1_name)
        .unwrap();
    let new_rs = rs_items2
        .iter()
        .find(|r| r["metadata"]["name"] != rs1_name)
        .unwrap();
    assert_eq!(old_rs["spec"]["replicas"], 0);
    assert_eq!(new_rs["spec"]["replicas"], 2);
    assert_eq!(
        new_rs["metadata"]["annotations"]["deployment.kubernetes.io/revision"],
        "2"
    );

    // 4. Revision rollback back to nginx:1.25 reuses original RS and bumps revision to 3.
    let rollback_v1 = json!({
        "spec": {
            "template": {
                "metadata": { "labels": { "app": "web-roll" } },
                "spec": {
                    "containers": [{ "name": "web", "image": "nginx:1.25" }]
                }
            }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/web-roll",
        Some("application/merge-patch+json"),
        None,
        Some(&rollback_v1),
    )
    .await;
    assert_eq!(st, 200);
    let (st, dep_rb) = http_req(
        addr,
        "GET",
        "/apis/apps/v1/namespaces/default/deployments/web-roll",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&dep_rb).unwrap()["metadata"]["annotations"]["deployment.kubernetes.io/revision"],
        "3"
    );

    // 5. /scale GET, PUT, PATCH, and validation error.
    let (st, sc_get) = http_req(
        addr,
        "GET",
        "/apis/apps/v1/namespaces/default/deployments/web-roll/scale",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let sc_val: Value = serde_json::from_str(&sc_get).unwrap();
    assert_eq!(sc_val["apiVersion"], "autoscaling/v1");
    assert_eq!(sc_val["kind"], "Scale");
    assert_eq!(sc_val["spec"]["replicas"], 2);
    assert_eq!(sc_val["status"]["replicas"], 2);
    assert_eq!(sc_val["status"]["selector"], "app=web-roll");

    let (st, sc_put) = http_req(
        addr,
        "PUT",
        "/apis/apps/v1/namespaces/default/deployments/web-roll/scale",
        Some("application/json"),
        None,
        Some(r#"{"apiVersion":"autoscaling/v1","kind":"Scale","spec":{"replicas":3}}"#),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&sc_put).unwrap()["status"]["replicas"],
        3
    );

    let (st, sc_patch) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/web-roll/scale",
        Some("application/merge-patch+json"),
        None,
        Some(r#"{"spec":{"replicas":1}}"#),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&sc_patch).unwrap()["status"]["replicas"],
        1
    );

    let (st, _) = http_req(
        addr,
        "PUT",
        "/apis/apps/v1/namespaces/default/deployments/web-roll/scale",
        Some("application/json"),
        None,
        Some(r#"{"spec":{"replicas":-2}}"#),
    )
    .await;
    assert_eq!(st, 422);

    // 6. Cascade delete removes owned ReplicaSets and Pods.
    let (st, _) = http_req(
        addr,
        "DELETE",
        "/apis/apps/v1/namespaces/default/deployments/web-roll",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, rs_after) = http_req(
        addr,
        "GET",
        "/apis/apps/v1/namespaces/default/replicasets?labelSelector=app%3Dweb-roll",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&rs_after).unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let (st, pods_after) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods?labelSelector=app%3Dweb-roll",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&pods_after).unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

// ---------------------------------------------------------------------------
// 15. StatefulSet Ordered Ordinals, ControllerRevision, PVCs, Reverse Scale-Down
// ---------------------------------------------------------------------------

#[tokio::test]
async fn conformance_15_statefulset_ordinals_controllerrevision_pvc_and_reverse_scaledown() {
    let (_tmp, addr, _tx, _handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    let sts = json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": { "name": "pg", "namespace": "default" },
        "spec": {
            "serviceName": "pg-headless",
            "replicas": 2,
            "selector": { "matchLabels": { "app": "pg" } },
            "template": {
                "metadata": { "labels": { "app": "pg" } },
                "spec": {
                    "containers": [{ "name": "pg", "image": "postgres:17" }]
                }
            },
            "volumeClaimTemplates": [{
                "metadata": { "name": "data" },
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": { "requests": { "storage": "10Gi" } }
                }
            }]
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/apps/v1/namespaces/default/statefulsets",
        Some("application/json"),
        None,
        Some(&sts),
    )
    .await;
    assert_eq!(st, 201);

    // Verify pg-0 and pg-1 Pods with statefulset.kubernetes.io/pod-name label.
    for ord in 0..2 {
        let pname = format!("pg-{ord}");
        let (st, pbody) = http_req(
            addr,
            "GET",
            &format!("/api/v1/namespaces/default/pods/{pname}"),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "missing ordinal pod {pname}");
        let pval: Value = serde_json::from_str(&pbody).unwrap();
        assert_eq!(
            pval["metadata"]["labels"]["statefulset.kubernetes.io/pod-name"],
            pname
        );
        assert_eq!(pval["spec"]["hostname"], pname);
        assert_eq!(pval["spec"]["subdomain"], "pg-headless");

        // Verify volumeClaimTemplate materialized PVC data-pg-{ord}.
        let pvc_name = format!("data-pg-{ord}");
        let (st, pvc_body) = http_req(
            addr,
            "GET",
            &format!("/api/v1/namespaces/default/persistentvolumeclaims/{pvc_name}"),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(st, 200, "missing PVC {pvc_name}");
        assert_eq!(
            serde_json::from_str::<Value>(&pvc_body).unwrap()["status"]["phase"],
            "Bound"
        );
    }

    // Verify ControllerRevision snapshot exists.
    let (st, rev_list) = http_req(
        addr,
        "GET",
        "/apis/apps/v1/namespaces/default/controllerrevisions",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let revs = serde_json::from_str::<Value>(&rev_list).unwrap()["items"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(revs.len(), 1);
    assert_eq!(revs[0]["revision"], 1);

    // Scale up to 3 via /scale, then scale down to 1 (reverse ordinal order deletes pg-2 and pg-1).
    let (st, sc3) = http_req(
        addr,
        "PUT",
        "/apis/apps/v1/namespaces/default/statefulsets/pg/scale",
        Some("application/json"),
        None,
        Some(r#"{"spec":{"replicas":3}}"#),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&sc3).unwrap()["status"]["replicas"],
        3
    );
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/pg-2",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);

    let (st, sc1) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/statefulsets/pg/scale",
        Some("application/merge-patch+json"),
        None,
        Some(r#"{"spec":{"replicas":1}}"#),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&sc1).unwrap()["status"]["replicas"],
        1
    );

    let (st0, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/pg-0",
        None,
        None,
        None,
    )
    .await;
    let (st1, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/pg-1",
        None,
        None,
        None,
    )
    .await;
    let (st2, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/pg-2",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st0, 200);
    assert_eq!(st1, 404);
    assert_eq!(st2, 404);
}

// ---------------------------------------------------------------------------
// 16. DaemonSet Per-Node Scheduling & ReplicationController /scale
// ---------------------------------------------------------------------------

#[tokio::test]
async fn conformance_16_daemonset_per_node_scheduling_and_replicationcontroller_scale() {
    let (_tmp, addr, _tx, _handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // Register 3 nodes: 2 workers + 1 edge.
    for (name, role) in [
        ("node-a", "worker"),
        ("node-b", "worker"),
        ("node-c", "edge"),
    ] {
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": name, "labels": { "role": role } }
        })
        .to_string();
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/nodes",
            Some("application/json"),
            None,
            Some(&node),
        )
        .await;
        assert_eq!(st, 201);
    }

    // Create DaemonSet targeting role=worker.
    let ds = json!({
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": { "name": "log-agent", "namespace": "default" },
        "spec": {
            "selector": { "matchLabels": { "app": "log-agent" } },
            "template": {
                "metadata": { "labels": { "app": "log-agent" } },
                "spec": {
                    "nodeSelector": { "role": "worker" },
                    "containers": [{ "name": "agent", "image": "fluent-bit:3" }]
                }
            }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/apps/v1/namespaces/default/daemonsets",
        Some("application/json"),
        None,
        Some(&ds),
    )
    .await;
    assert_eq!(st, 201);

    let (st, ds_get) = http_req(
        addr,
        "GET",
        "/apis/apps/v1/namespaces/default/daemonsets/log-agent",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let ds_val: Value = serde_json::from_str(&ds_get).unwrap();
    assert_eq!(ds_val["status"]["desiredNumberScheduled"], 2);
    assert_eq!(ds_val["status"]["currentNumberScheduled"], 2);
    assert_eq!(ds_val["status"]["numberReady"], 2);

    // Delete node-b -> DaemonSet automatically reconciles down to 1 Pod on node-a.
    let (st, _) = http_req(addr, "DELETE", "/api/v1/nodes/node-b", None, None, None).await;
    assert_eq!(st, 200);
    let (st, ds_after) = http_req(
        addr,
        "GET",
        "/apis/apps/v1/namespaces/default/daemonsets/log-agent",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&ds_after).unwrap()["status"]["desiredNumberScheduled"],
        1
    );

    // ReplicationController CRUD + /scale.
    let rc = json!({
        "apiVersion": "v1",
        "kind": "ReplicationController",
        "metadata": { "name": "legacy-rc", "namespace": "default" },
        "spec": {
            "replicas": 2,
            "selector": { "app": "legacy" },
            "template": {
                "metadata": { "labels": { "app": "legacy" } },
                "spec": { "containers": [{ "name": "c", "image": "busybox:1.36" }] }
            }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/replicationcontrollers",
        Some("application/json"),
        None,
        Some(&rc),
    )
    .await;
    assert_eq!(st, 201);

    let (st, rc_scale) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/replicationcontrollers/legacy-rc/scale",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let rcs: Value = serde_json::from_str(&rc_scale).unwrap();
    assert_eq!(rcs["status"]["replicas"], 2);
    assert_eq!(rcs["status"]["selector"], "app=legacy");

    let (st, rc_scaled) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/replicationcontrollers/legacy-rc/scale",
        Some("application/json"),
        None,
        Some(r#"{"spec":{"replicas":3}}"#),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&rc_scaled).unwrap()["status"]["replicas"],
        3
    );
}

// ---------------------------------------------------------------------------
// 17. Job Completions/Parallelism & CronJob ConcurrencyPolicy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn conformance_17_job_completions_parallelism_and_cronjob_concurrency_policies() {
    let (_tmp, addr, _tx, _handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    let job = json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": { "name": "batch-calc", "namespace": "default" },
        "spec": {
            "completions": 2,
            "parallelism": 1,
            "backoffLimit": 1,
            "template": {
                "metadata": { "labels": { "job": "batch-calc" } },
                "spec": {
                    "restartPolicy": "Never",
                    "containers": [{ "name": "worker", "image": "busybox:1.36" }]
                }
            }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/batch/v1/namespaces/default/jobs",
        Some("application/json"),
        None,
        Some(&job),
    )
    .await;
    assert_eq!(st, 201);

    // Parallelism=1 -> 1 active Pod initially.
    let (st, j1) = http_req(
        addr,
        "GET",
        "/apis/batch/v1/namespaces/default/jobs/batch-calc",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let j1v: Value = serde_json::from_str(&j1).unwrap();
    assert_eq!(j1v["status"]["active"], 1);
    assert_eq!(j1v["status"]["succeeded"], 0);

    // Complete first Pod -> controller spawns second Pod.
    let (st, plist) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods?labelSelector=job-name%3Dbatch-calc",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pod1 = serde_json::from_str::<Value>(&plist).unwrap()["items"][0]["metadata"]["name"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _) = http_req(
        addr,
        "PATCH",
        &format!("/api/v1/namespaces/default/pods/{pod1}/status"),
        Some("application/merge-patch+json"),
        None,
        Some(r#"{"status":{"phase":"Succeeded"}}"#),
    )
    .await;
    assert_eq!(st, 200);

    let (st, j2) = http_req(
        addr,
        "GET",
        "/apis/batch/v1/namespaces/default/jobs/batch-calc",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let j2v: Value = serde_json::from_str(&j2).unwrap();
    assert_eq!(j2v["status"]["succeeded"], 1);
    assert_eq!(j2v["status"]["active"], 1);

    // Complete second Pod -> Job reaches Complete condition.
    let (st, plist2) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods?labelSelector=job-name%3Dbatch-calc",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pod2 = serde_json::from_str::<Value>(&plist2).unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["metadata"]["name"] != pod1)
        .unwrap()["metadata"]["name"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _) = http_req(
        addr,
        "PATCH",
        &format!("/api/v1/namespaces/default/pods/{pod2}/status"),
        Some("application/merge-patch+json"),
        None,
        Some(r#"{"status":{"phase":"Succeeded"}}"#),
    )
    .await;
    assert_eq!(st, 200);

    let (st, j3) = http_req(
        addr,
        "GET",
        "/apis/batch/v1/namespaces/default/jobs/batch-calc",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let j3v: Value = serde_json::from_str(&j3).unwrap();
    assert_eq!(j3v["status"]["succeeded"], 2);
    assert_eq!(j3v["status"]["active"], 0);
    assert!(j3v["status"]["completionTime"].as_str().is_some());
    assert_eq!(j3v["status"]["conditions"][0]["type"], "Complete");
    assert_eq!(j3v["status"]["conditions"][0]["status"], "True");

    // CronJob with ConcurrencyPolicy=Forbid spawns 1 Job and forbids concurrent second Job.
    let cj = json!({
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": { "name": "nightly", "namespace": "default" },
        "spec": {
            "schedule": "*/5 * * * *",
            "concurrencyPolicy": "Forbid",
            "jobTemplate": {
                "spec": {
                    "template": {
                        "spec": { "containers": [{ "name": "run", "image": "busybox:1.36" }] }
                    }
                }
            }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/batch/v1/namespaces/default/cronjobs",
        Some("application/json"),
        None,
        Some(&cj),
    )
    .await;
    assert_eq!(st, 201);

    let (st, cj_get) = http_req(
        addr,
        "GET",
        "/apis/batch/v1/namespaces/default/cronjobs/nightly",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let cjv: Value = serde_json::from_str(&cj_get).unwrap();
    assert!(cjv["status"]["lastScheduleTime"].as_str().is_some());
    assert_eq!(cjv["status"]["active"].as_array().unwrap().len(), 1);
    let first_job_name = cjv["status"]["active"][0]["name"]
        .as_str()
        .unwrap()
        .to_string();

    // Patching CronJob with Forbid still keeps only 1 active Job.
    let (st, _) = http_req(
        addr,
        "PATCH",
        "/apis/batch/v1/namespaces/default/cronjobs/nightly",
        Some("application/merge-patch+json"),
        None,
        Some(r#"{"metadata":{"labels":{"check":"forbid"}}}"#),
    )
    .await;
    assert_eq!(st, 200);
    let (st, cj_get2) = http_req(
        addr,
        "GET",
        "/apis/batch/v1/namespaces/default/cronjobs/nightly",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let cjv2: Value = serde_json::from_str(&cj_get2).unwrap();
    assert_eq!(cjv2["status"]["active"].as_array().unwrap().len(), 1);
    assert_eq!(cjv2["status"]["active"][0]["name"], first_job_name);

    // Switching concurrencyPolicy to Replace spawns a replacement Job.
    let (st, _) = http_req(
        addr,
        "PATCH",
        "/apis/batch/v1/namespaces/default/cronjobs/nightly",
        Some("application/merge-patch+json"),
        None,
        Some(r#"{"spec":{"concurrencyPolicy":"Replace"}}"#),
    )
    .await;
    assert_eq!(st, 200);
    let (st, cj_get3) = http_req(
        addr,
        "GET",
        "/apis/batch/v1/namespaces/default/cronjobs/nightly",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let cjv3: Value = serde_json::from_str(&cj_get3).unwrap();
    assert_eq!(cjv3["status"]["active"].as_array().unwrap().len(), 1);
    assert_ne!(cjv3["status"]["active"][0]["name"], first_job_name);
}

// ---------------------------------------------------------------------------
// 18. Projected Volumes, Downward API Volumes, and $(VAR) Env/Args Expansion
// ---------------------------------------------------------------------------

#[tokio::test]
async fn conformance_18_projected_downward_api_volumes_and_env_expansion() {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use tachyk_agent::env::{
        ContainerResources, EnvFromEntry, EnvFromSource, EnvLookupData, EnvVarSource, EnvVarSpec,
        PodDownwardContext, expand_command_and_args, resolve_container_env,
    };
    use tachyk_agent::volumes::{
        DownwardApiVolumeFile, DownwardApiVolumeSource, KeyToPath, ProjectedVolumeSource,
        ResourceFieldRef, VolumeMount, VolumeMounter, VolumeProjection, VolumeSource, VolumeSpec,
    };

    let tmp = TempDir::new().unwrap();
    let mounter = VolumeMounter::new(tmp.path().to_path_buf());

    let mut labels = BTreeMap::new();
    labels.insert("app".to_string(), "checkout".to_string());
    let mut annotations = BTreeMap::new();
    annotations.insert("release".to_string(), "v0.3.0".to_string());
    let mut containers = BTreeMap::new();
    containers.insert(
        "app".to_string(),
        ContainerResources {
            limits_cpu_millis: Some(1000),
            limits_memory_bytes: Some(512 * 1024 * 1024),
            requests_cpu_millis: Some(250),
            requests_memory_bytes: Some(128 * 1024 * 1024),
        },
    );
    let ctx = PodDownwardContext {
        name: "checkout-0".to_string(),
        namespace: "shop".to_string(),
        uid: "uid-shop-0".to_string(),
        labels,
        annotations,
        node_name: "worker-1".to_string(),
        service_account_name: "checkout-sa".to_string(),
        pod_ip: "10.244.1.42".to_string(),
        host_ip: "10.0.0.11".to_string(),
        containers,
    };

    // 1. Standalone downwardAPI volume.
    let dw_spec = VolumeSpec {
        name: "dw".to_string(),
        source: VolumeSource::DownwardApi(DownwardApiVolumeSource {
            default_mode: 0o644,
            context: ctx.clone(),
            items: vec![
                DownwardApiVolumeFile {
                    path: "pod_ip".to_string(),
                    field_ref: Some("status.podIP".to_string()),
                    resource_field_ref: None,
                    mode: None,
                },
                DownwardApiVolumeFile {
                    path: "label_app".to_string(),
                    field_ref: Some("metadata.labels['app']".to_string()),
                    resource_field_ref: None,
                    mode: None,
                },
                DownwardApiVolumeFile {
                    path: "mem_req_mi".to_string(),
                    field_ref: None,
                    resource_field_ref: Some(ResourceFieldRef {
                        container_name: Some("app".to_string()),
                        resource: "requests.memory".to_string(),
                        divisor: Some("1Mi".to_string()),
                    }),
                    mode: None,
                },
            ],
        }),
    };
    let dw_mount = VolumeMount {
        name: "dw".to_string(),
        mount_path: PathBuf::from("/etc/dw"),
        sub_path: None,
        read_only: true,
    };
    let dw_prep = mounter
        .prepare_volume("uid-shop-0", &dw_spec, &dw_mount)
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(dw_prep.host_path.join("pod_ip")).unwrap(),
        "10.244.1.42"
    );
    assert_eq!(
        std::fs::read_to_string(dw_prep.host_path.join("label_app")).unwrap(),
        "checkout"
    );
    assert_eq!(
        std::fs::read_to_string(dw_prep.host_path.join("mem_req_mi")).unwrap(),
        "128"
    );

    // 2. Combined projected volume (ConfigMap + Secret + DownwardAPI + ServiceAccountToken).
    let mut cm = BTreeMap::new();
    cm.insert(
        "settings.toml".to_string(),
        "workers = 4
"
        .to_string(),
    );
    let mut sec = BTreeMap::new();
    sec.insert("tls.key".to_string(), b"PRIVATE-KEY-DATA".to_vec());
    let proj_spec = VolumeSpec {
        name: "combined".to_string(),
        source: VolumeSource::Projected(ProjectedVolumeSource {
            default_mode: 0o644,
            sources: vec![
                VolumeProjection::ConfigMap {
                    name: "app-cfg".to_string(),
                    items: vec![KeyToPath {
                        key: "settings.toml".to_string(),
                        path: "settings.toml".to_string(),
                        mode: None,
                    }],
                    optional: false,
                    data: cm.clone(),
                },
                VolumeProjection::Secret {
                    name: "app-sec".to_string(),
                    items: vec![KeyToPath {
                        key: "tls.key".to_string(),
                        path: "tls/tls.key".to_string(),
                        mode: Some(0o400),
                    }],
                    optional: false,
                    data: sec.clone(),
                },
                VolumeProjection::DownwardApi {
                    items: vec![DownwardApiVolumeFile {
                        path: "ns".to_string(),
                        field_ref: Some("metadata.namespace".to_string()),
                        resource_field_ref: None,
                        mode: None,
                    }],
                    context: ctx.clone(),
                },
                VolumeProjection::ServiceAccountToken {
                    audience: Some("https://kubernetes.default.svc".to_string()),
                    expiration_seconds: Some(3600),
                    path: "sa/token".to_string(),
                    token: "jwt-sa-token-xyz".to_string(),
                },
            ],
        }),
    };
    let proj_mount = VolumeMount {
        name: "combined".to_string(),
        mount_path: PathBuf::from("/var/run/combined"),
        sub_path: None,
        read_only: true,
    };
    let proj_prep = mounter
        .prepare_volume("uid-shop-0", &proj_spec, &proj_mount)
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(proj_prep.host_path.join("settings.toml")).unwrap(),
        "workers = 4
"
    );
    assert_eq!(
        std::fs::read(proj_prep.host_path.join("tls/tls.key")).unwrap(),
        b"PRIVATE-KEY-DATA"
    );
    assert_eq!(
        std::fs::read_to_string(proj_prep.host_path.join("ns")).unwrap(),
        "shop"
    );
    assert_eq!(
        std::fs::read_to_string(proj_prep.host_path.join("sa/token")).unwrap(),
        "jwt-sa-token-xyz"
    );

    // 3. $(VAR) and $$(LITERAL) env & command/args expansion.
    let mut lookup = EnvLookupData::default();
    let mut env_cm = BTreeMap::new();
    env_cm.insert("REGION".to_string(), "eu-central".to_string());
    lookup.configmaps.insert("env-cm".to_string(), env_cm);
    lookup.secrets.insert("app-sec".to_string(), sec);

    let env_from = vec![EnvFromEntry {
        prefix: Some("APP_".to_string()),
        source: EnvFromSource::ConfigMapRef {
            name: "env-cm".to_string(),
            optional: false,
        },
    }];
    let env_vars = vec![
        EnvVarSpec {
            name: "POD_NS".to_string(),
            value: None,
            value_from: Some(EnvVarSource::FieldRef {
                field_path: "metadata.namespace".to_string(),
            }),
        },
        EnvVarSpec {
            name: "CPU_LIM".to_string(),
            value: None,
            value_from: Some(EnvVarSource::ResourceFieldRef {
                container_name: Some("app".to_string()),
                resource: "limits.cpu".to_string(),
                divisor: Some("1m".to_string()),
            }),
        },
        EnvVarSpec {
            name: "ENDPOINT".to_string(),
            value: Some(
                "https://$(POD_NS).$(APP_REGION).svc/cpu=$(CPU_LIM)&raw=$$(POD_NS)".to_string(),
            ),
            value_from: None,
        },
    ];
    let resolved = resolve_container_env(&env_from, &env_vars, &ctx, Some("app"), &lookup).unwrap();
    assert_eq!(
        resolved["ENDPOINT"],
        "https://shop.eu-central.svc/cpu=1000&raw=$(POD_NS)"
    );
    let (cmd, args) = expand_command_and_args(
        &["/usr/local/bin/srv".to_string()],
        &[
            "--endpoint=$(ENDPOINT)".to_string(),
            "--lit=$$(CPU_LIM)".to_string(),
        ],
        &resolved,
    );
    assert_eq!(cmd, vec!["/usr/local/bin/srv"]);
    assert_eq!(
        args,
        vec![
            "--endpoint=https://shop.eu-central.svc/cpu=1000&raw=$(POD_NS)",
            "--lit=$(CPU_LIM)"
        ]
    );
}

async fn http_req_with_accept(
    addr: SocketAddr,
    method: &str,
    path: &str,
    accept: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAccept: {accept}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body_out = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(rest)
    } else {
        rest.to_string()
    };
    (status, body_out)
}

#[tokio::test]
async fn conformance_19_token_request_subject_access_review_and_certificates() {
    let (_dir, addr, shutdown, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // 1. Create ServiceAccount and request a signed JWT via /token
    let sa = json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": { "name": "ci-bot", "namespace": "default" }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/serviceaccounts",
        None,
        None,
        Some(&sa.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    let tr = json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "spec": {
            "audiences": ["https://vault.internal"],
            "expirationSeconds": 1800
        }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/serviceaccounts/ci-bot/token",
        None,
        None,
        Some(&tr.to_string()),
    )
    .await;
    assert_eq!(st, 201, "TokenRequest failed: {body}");
    let tr_resp: Value = serde_json::from_str(&body).unwrap();
    let jwt = tr_resp["status"]["token"].as_str().unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWT must have 3 segments");
    use base64::Engine as _;
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .unwrap();
    let claims: Value = serde_json::from_slice(&payload_bytes).unwrap();
    assert_eq!(claims["sub"], "system:serviceaccount:default:ci-bot");
    assert_eq!(claims["aud"], json!(["https://vault.internal"]));
    assert_eq!(claims["kubernetes.io"]["namespace"], "default");
    assert_eq!(claims["kubernetes.io"]["serviceaccount"]["name"], "ci-bot");
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        1800
    );
    assert!(
        tr_resp["status"]["expirationTimestamp"]
            .as_str()
            .is_some_and(|s| s.ends_with('Z'))
    );

    // 2. SubjectAccessReview, SelfSubjectAccessReview, LocalSubjectAccessReview
    let sar_allow = json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SubjectAccessReview",
        "spec": {
            "user": "viewer",
            "resourceAttributes": { "namespace": "default", "verb": "get", "resource": "pods" }
        }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/apis/authorization.k8s.io/v1/subjectaccessreviews",
        None,
        None,
        Some(&sar_allow.to_string()),
    )
    .await;
    assert_eq!(st, 201);
    let sar_v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(sar_v["status"]["allowed"], true);

    let sar_deny = json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SubjectAccessReview",
        "spec": {
            "user": "viewer",
            "resourceAttributes": { "namespace": "default", "verb": "delete", "resource": "pods" }
        }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/apis/authorization.k8s.io/v1/subjectaccessreviews",
        None,
        None,
        Some(&sar_deny.to_string()),
    )
    .await;
    assert_eq!(st, 201);
    let sar_v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(sar_v["status"]["allowed"], false);
    assert_eq!(sar_v["status"]["denied"], true);

    let ssar = json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SelfSubjectAccessReview",
        "spec": {
            "resourceAttributes": { "namespace": "default", "verb": "create", "resource": "configmaps" }
        }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
        None,
        None,
        Some(&ssar.to_string()),
    )
    .await;
    assert_eq!(st, 201);
    let ssar_v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(ssar_v["status"]["allowed"], true);

    let lsar = json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "LocalSubjectAccessReview",
        "spec": {
            "user": "admin",
            "resourceAttributes": { "namespace": "default", "verb": "list", "resource": "secrets" }
        }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/apis/authorization.k8s.io/v1/namespaces/default/localsubjectaccessreviews",
        None,
        None,
        Some(&lsar.to_string()),
    )
    .await;
    assert_eq!(st, 201);
    let lsar_v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(lsar_v["status"]["allowed"], true);

    // 3. Certificates v1 (CSR + /approval) and v1beta1 (ClusterTrustBundle, PodCertificateRequest)
    let csr = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "CertificateSigningRequest",
        "metadata": { "name": "node-csr-1" },
        "spec": { "request": "LS0tLS1CRUdJTi0tLS0t", "signerName": "kubernetes.io/kubelet-serving" }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/certificates.k8s.io/v1/certificatesigningrequests",
        None,
        None,
        Some(&csr.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    let approval = json!({
        "status": {
            "conditions": [{ "type": "Approved", "status": "True", "reason": "AutoApproved" }]
        }
    });
    let (st, body) = http_req(
        addr,
        "PUT",
        "/apis/certificates.k8s.io/v1/certificatesigningrequests/node-csr-1/approval",
        None,
        None,
        Some(&approval.to_string()),
    )
    .await;
    assert_eq!(st, 200);
    let approved_csr: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(approved_csr["status"]["conditions"][0]["type"], "Approved");

    let ctb = json!({
        "apiVersion": "certificates.k8s.io/v1beta1",
        "kind": "ClusterTrustBundle",
        "metadata": { "name": "corp-ca-bundle" },
        "signerName": "example.com/serving",
        "trustBundle": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/certificates.k8s.io/v1beta1/clustertrustbundles",
        None,
        None,
        Some(&ctb.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    let pcr = json!({
        "apiVersion": "certificates.k8s.io/v1beta1",
        "kind": "PodCertificateRequest",
        "metadata": { "name": "pod-cert-1", "namespace": "default" },
        "spec": { "podName": "web-0", "signerName": "example.com/serving" }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/certificates.k8s.io/v1beta1/namespaces/default/podcertificaterequests",
        None,
        None,
        Some(&pcr.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    let _ = shutdown.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_20_mutating_admission_policy_and_binding() {
    let (_dir, addr, shutdown, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // 1. Register ApplyConfiguration MutatingAdmissionPolicy + Binding for ConfigMaps
    let map_policy = json!({
        "apiVersion": "admissionregistration.k8s.io/v1beta1",
        "kind": "MutatingAdmissionPolicy",
        "metadata": { "name": "inject-env-label" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["configmaps"]
                }]
            },
            "mutations": [{
                "patchType": "ApplyConfiguration",
                "applyConfiguration": {
                    "expression": "Object{metadata: Object.metadata{labels: {\"injected-by\": \"map-v1beta1\"}}}"
                }
            }]
        }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/apis/admissionregistration.k8s.io/v1beta1/mutatingadmissionpolicies",
        None,
        None,
        Some(&map_policy.to_string()),
    )
    .await;
    assert_eq!(st, 201, "create MutatingAdmissionPolicy failed: {body}");

    let map_binding = json!({
        "apiVersion": "admissionregistration.k8s.io/v1beta1",
        "kind": "MutatingAdmissionPolicyBinding",
        "metadata": { "name": "inject-env-label-binding" },
        "spec": { "policyName": "inject-env-label" }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/admissionregistration.k8s.io/v1beta1/mutatingadmissionpolicybindings",
        None,
        None,
        Some(&map_binding.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    // 2. Create ConfigMap and verify mutation was applied before persistence
    let cm = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "mutated-cm", "namespace": "default" },
        "data": { "k": "v" }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        None,
        None,
        Some(&cm.to_string()),
    )
    .await;
    assert_eq!(st, 201, "create ConfigMap failed: {body}");
    let created: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(created["metadata"]["labels"]["injected-by"], "map-v1beta1");

    // 3. Register JSONPatch MutatingAdmissionPolicy for Pods
    let jp_policy = json!({
        "apiVersion": "admissionregistration.k8s.io/v1beta1",
        "kind": "MutatingAdmissionPolicy",
        "metadata": { "name": "annotate-pods" },
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["pods"]
                }]
            },
            "mutations": [{
                "patchType": "JSONPatch",
                "jsonPatch": {
                    "expression": "[JSONPatch{op: \"add\", path: \"/metadata/annotations\", value: {\"mesh\": \"enabled\"}}]"
                }
            }]
        }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/admissionregistration.k8s.io/v1beta1/mutatingadmissionpolicies",
        None,
        None,
        Some(&jp_policy.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "mesh-pod", "namespace": "default" },
        "spec": { "containers": [{ "name": "app", "image": "busybox" }] }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        None,
        None,
        Some(&pod.to_string()),
    )
    .await;
    assert_eq!(st, 201, "create Pod failed: {body}");
    let created_pod: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(created_pod["metadata"]["annotations"]["mesh"], "enabled");

    let _ = shutdown.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_21_openapi_v3_aggregated_discovery_table_dryrun_strict_and_pagination() {
    let (_dir, addr, shutdown, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // 1. OpenAPI v3 index and per-GV documents
    let (st, body) = http_req(addr, "GET", "/openapi/v3", None, None, None).await;
    assert_eq!(st, 200);
    let idx: Value = serde_json::from_str(&body).unwrap();
    assert!(idx["paths"]["api/v1"]["serverRelativeURL"].is_string());
    assert!(idx["paths"]["apis/apps/v1"]["serverRelativeURL"].is_string());

    let (st, body) = http_req(addr, "GET", "/openapi/v3/api/v1", None, None, None).await;
    assert_eq!(st, 200);
    let v3_core: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v3_core["openapi"], "3.0.0");
    assert!(v3_core["components"]["schemas"]["io.k8s.api.core.v1.Pod"].is_object());

    let (st, _) = http_req(
        addr,
        "GET",
        "/openapi/v3/apis/unknown.io/v9",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404);

    // 2. Aggregated Discovery v2 on /api and /apis
    let agg_accept = "application/json;as=APIGroupDiscoveryList;v=v2;g=apidiscovery.k8s.io";
    let (st, body) = http_req_with_accept(addr, "GET", "/api", agg_accept, None).await;
    assert_eq!(st, 200);
    let agg_core: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(agg_core["apiVersion"], "apidiscovery.k8s.io/v2");
    assert_eq!(agg_core["kind"], "APIGroupDiscoveryList");
    assert!(
        !agg_core["items"][0]["versions"][0]["resources"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (st, body) = http_req_with_accept(addr, "GET", "/apis", agg_accept, None).await;
    assert_eq!(st, 200);
    let agg_apis: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(agg_apis["kind"], "APIGroupDiscoveryList");
    assert!(agg_apis["items"].as_array().unwrap().len() >= 5);

    // 3. ?dryRun=All makes zero mutations
    let dry_cm = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "ephemeral-cm", "namespace": "default" },
        "data": { "a": "1" }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps?dryRun=All",
        None,
        None,
        Some(&dry_cm.to_string()),
    )
    .await;
    assert_eq!(st, 201, "dryRun POST should return 201: {body}");
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/ephemeral-cm",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404, "dryRun POST must not persist object");

    // 4. ?fieldValidation=Strict rejects unknown fields with 400 BadRequest
    let bad_cm = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "strict-cm", "namespace": "default" },
        "unknownTopLevelField": true
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps?fieldValidation=Strict",
        None,
        None,
        Some(&bad_cm.to_string()),
    )
    .await;
    assert_eq!(
        st, 400,
        "fieldValidation=Strict must reject unknown fields: {body}"
    );
    let err_v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err_v["reason"], "BadRequest");

    // 5. List Pagination (?limit & ?continue) and as=Table
    for i in 1..=5 {
        let cm = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": format!("page-cm-{i:02}"), "namespace": "default" },
            "data": { "idx": i.to_string() }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            None,
            None,
            Some(&cm.to_string()),
        )
        .await;
        assert_eq!(st, 201);
    }

    let (st, body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps?limit=2",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let p1: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(p1["items"].as_array().unwrap().len(), 2);
    assert_eq!(p1["metadata"]["remainingItemCount"], 4);
    let cont1 = p1["metadata"]["continue"].as_str().unwrap();

    let (st, body) = http_req(
        addr,
        "GET",
        &format!("/api/v1/namespaces/default/configmaps?limit=2&continue={cont1}"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let p2: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(p2["items"].as_array().unwrap().len(), 2);
    assert_eq!(p2["metadata"]["remainingItemCount"], 2);
    let cont2 = p2["metadata"]["continue"].as_str().unwrap();

    let (st, body) = http_req(
        addr,
        "GET",
        &format!("/api/v1/namespaces/default/configmaps?limit=2&continue={cont2}"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let p3: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(p3["items"].as_array().unwrap().len(), 2);
    assert!(p3["metadata"].get("continue").is_none());

    // Malformed continue token returns 410 Gone
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps?continue=bad_token!!!",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 410);

    // as=Table on LIST and GET
    let table_accept = "application/json;as=Table;g=meta.k8s.io;v=v1";
    let (st, body) = http_req_with_accept(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps?limit=2",
        table_accept,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let tbl: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(tbl["apiVersion"], "meta.k8s.io/v1");
    assert_eq!(tbl["kind"], "Table");
    assert_eq!(tbl["rows"].as_array().unwrap().len(), 2);
    assert_eq!(tbl["metadata"]["remainingItemCount"], 4);

    let (st, body) = http_req_with_accept(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/page-cm-01",
        table_accept,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let single_tbl: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(single_tbl["kind"], "Table");
    assert_eq!(single_tbl["rows"].as_array().unwrap().len(), 1);

    let _ = shutdown.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_22_resource_quota_and_limit_range_enforcement() {
    let (_dir, addr, shutdown, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // 1. Create ResourceQuota limiting configmaps to 1 and pods to 2
    let quota = json!({
        "apiVersion": "v1",
        "kind": "ResourceQuota",
        "metadata": { "name": "ns-quota", "namespace": "default" },
        "spec": {
            "hard": {
                "configmaps": "2",
                "pods": "2",
                "requests.cpu": "1"
            }
        }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/resourcequotas",
        None,
        None,
        Some(&quota.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    let cm1 = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "cm-ok", "namespace": "default" }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        None,
        None,
        Some(&cm1.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    // Second ConfigMap must be rejected with 403 Forbidden
    let cm2 = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "cm-over", "namespace": "default" }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        None,
        None,
        Some(&cm2.to_string()),
    )
    .await;
    assert_eq!(st, 403, "expected 403 over quota: {body}");

    // Verify quota status.used reflects live count
    let (st, body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/resourcequotas/ns-quota",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let q_obj: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(q_obj["status"]["used"]["configmaps"], "2");

    // 2. Create LimitRange with defaults + min/max bounds
    let lr = json!({
        "apiVersion": "v1",
        "kind": "LimitRange",
        "metadata": { "name": "container-limits", "namespace": "default" },
        "spec": {
            "limits": [{
                "type": "Container",
                "default": { "cpu": "500m", "memory": "256Mi" },
                "defaultRequest": { "cpu": "250m", "memory": "128Mi" },
                "min": { "cpu": "100m", "memory": "64Mi" },
                "max": { "cpu": "1", "memory": "512Mi" }
            }]
        }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/limitranges",
        None,
        None,
        Some(&lr.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    // Pod without resources receives defaults from LimitRange
    let pod_def = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "pod-defaulted", "namespace": "default" },
        "spec": { "containers": [{ "name": "app", "image": "busybox" }] }
    });
    let (st, body) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        None,
        None,
        Some(&pod_def.to_string()),
    )
    .await;
    assert_eq!(st, 201, "defaulted pod failed: {body}");
    let p_obj: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        p_obj["spec"]["containers"][0]["resources"]["limits"]["cpu"],
        "500m"
    );
    assert_eq!(
        p_obj["spec"]["containers"][0]["resources"]["requests"]["cpu"],
        "250m"
    );

    // Pod violating min bound returns 403
    let pod_too_small = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "pod-small", "namespace": "default" },
        "spec": {
            "containers": [{
                "name": "app",
                "image": "busybox",
                "resources": { "requests": { "cpu": "50m" } }
            }]
        }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        None,
        None,
        Some(&pod_too_small.to_string()),
    )
    .await;
    assert_eq!(st, 403);

    // Pod violating max bound returns 403
    let pod_too_big = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "pod-big", "namespace": "default" },
        "spec": {
            "containers": [{
                "name": "app",
                "image": "busybox",
                "resources": { "limits": { "memory": "1Gi" } }
            }]
        }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        None,
        None,
        Some(&pod_too_big.to_string()),
    )
    .await;
    assert_eq!(st, 403);

    let _ = shutdown.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn conformance_23_pdb_eviction_priority_class_and_lease() {
    let (_dir, addr, shutdown, handle) = spawn_shim(HttpShimConfig {
        auth: None,
        ..HttpShimConfig::default()
    })
    .await;

    // 1. PriorityClass resolution (explicit + globalDefault + missing -> 403)
    let pc_default = json!({
        "apiVersion": "scheduling.k8s.io/v1",
        "kind": "PriorityClass",
        "metadata": { "name": "standard-default" },
        "value": 100,
        "globalDefault": true
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        None,
        None,
        Some(&pc_default.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    let pc_high = json!({
        "apiVersion": "scheduling.k8s.io/v1",
        "kind": "PriorityClass",
        "metadata": { "name": "mission-critical" },
        "value": 100000
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/scheduling.k8s.io/v1/priorityclasses",
        None,
        None,
        Some(&pc_high.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    // 2. Create 2 Pods matching PDB (minAvailable: 2)
    for idx in 1..=2 {
        let mut spec = json!({ "containers": [{ "name": "web", "image": "nginx" }] });
        if idx == 1 {
            spec["priorityClassName"] = json!("mission-critical");
        }
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": format!("web-{idx}"),
                "namespace": "default",
                "labels": { "app": "web" }
            },
            "spec": spec
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            None,
            None,
            Some(&pod.to_string()),
        )
        .await;
        assert_eq!(st, 201);
        let p: Value = serde_json::from_str(&body).unwrap();
        if idx == 1 {
            assert_eq!(p["spec"]["priority"], 100000);
        } else {
            assert_eq!(p["spec"]["priorityClassName"], "standard-default");
            assert_eq!(p["spec"]["priority"], 100);
        }
    }

    let missing_pc_pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "bad-prio", "namespace": "default" },
        "spec": {
            "priorityClassName": "does-not-exist",
            "containers": [{ "name": "web", "image": "nginx" }]
        }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        None,
        None,
        Some(&missing_pc_pod.to_string()),
    )
    .await;
    assert_eq!(st, 403);

    // 3. Create PDB with minAvailable: 2 -> disruptionsAllowed == 0
    let pdb = json!({
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": { "name": "web-pdb", "namespace": "default" },
        "spec": {
            "minAvailable": 2,
            "selector": { "matchLabels": { "app": "web" } }
        }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/policy/v1/namespaces/default/poddisruptionbudgets",
        None,
        None,
        Some(&pdb.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    let (st, body) = http_req(
        addr,
        "GET",
        "/apis/policy/v1/namespaces/default/poddisruptionbudgets/web-pdb",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pdb_v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pdb_v["status"]["currentHealthy"], 2);
    assert_eq!(pdb_v["status"]["desiredHealthy"], 2);
    assert_eq!(pdb_v["status"]["disruptionsAllowed"], 0);

    // Eviction must return 429 Too Many Requests
    let evict = json!({
        "apiVersion": "policy/v1",
        "kind": "Eviction",
        "metadata": { "name": "web-1", "namespace": "default" }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods/web-1/eviction",
        None,
        None,
        Some(&evict.to_string()),
    )
    .await;
    assert_eq!(st, 429);

    // Add 3rd pod -> disruptionsAllowed == 1 -> dryRun eviction keeps pod, real eviction deletes pod
    let pod3 = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "web-3",
            "namespace": "default",
            "labels": { "app": "web" }
        },
        "spec": { "containers": [{ "name": "web", "image": "nginx" }] }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        None,
        None,
        Some(&pod3.to_string()),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods/web-3/eviction?dryRun=All",
        None,
        None,
        Some(&evict.to_string()),
    )
    .await;
    assert_eq!(st, 201);
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/web-3",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "dryRun eviction must not delete pod");

    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods/web-3/eviction",
        None,
        None,
        Some(&evict.to_string()),
    )
    .await;
    assert_eq!(st, 201);
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/web-3",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 404);

    // Next eviction must again return 429
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods/web-1/eviction",
        None,
        None,
        Some(&evict.to_string()),
    )
    .await;
    assert_eq!(st, 429);

    // 4. coordination.k8s.io/v1 Lease CRUD
    let lease = json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": { "name": "controller-leader", "namespace": "default" },
        "spec": { "holderIdentity": "node-1", "leaseDurationSeconds": 15 }
    });
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/coordination.k8s.io/v1/namespaces/default/leases",
        None,
        None,
        Some(&lease.to_string()),
    )
    .await;
    assert_eq!(st, 201);
    let (st, body) = http_req(
        addr,
        "GET",
        "/apis/coordination.k8s.io/v1/namespaces/default/leases/controller-leader",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let lease_v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(lease_v["spec"]["holderIdentity"], "node-1");

    let _ = shutdown.send(());
    let _ = handle.await;
}
