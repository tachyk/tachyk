use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{Duration, timeout};

async fn start_shim() -> (
    tempfile::TempDir,
    SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener(listener, Arc::clone(&store), async {
            let _ = rx.await;
        })
        .await;
    });
    (dir, addr, tx, handle)
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let ct_header = content_type
        .map(|ct| format!("Content-Type: {ct}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{ct_header}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_part = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_part)
}

async fn read_until(s: &mut TcpStream, needle: &str) -> String {
    let mut acc = String::new();
    let mut buf = [0u8; 4096];
    let _ = timeout(Duration::from_secs(3), async {
        while !acc.contains(needle) {
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            acc.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    })
    .await;
    acc
}

#[tokio::test]
async fn core_apps_and_batch_resources_discovery_crud_list_and_watch() {
    let (_dir, addr, tx, handle) = start_shim().await;

    // Verify /api/v1 discovery
    let (st, body) = http_req(addr, "GET", "/api/v1", None, None).await;
    assert_eq!(st, 200);
    let v1: Value = serde_json::from_str(&body).unwrap();
    let v1_names: Vec<&str> = v1["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    for expected in [
        "pods",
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
            "missing v1 resource {expected}"
        );
    }

    // Verify /apis, /apis/apps/v1, /apis/batch/v1
    let (st, body) = http_req(addr, "GET", "/apis", None, None).await;
    assert_eq!(st, 200);
    let apis: Value = serde_json::from_str(&body).unwrap();
    let group_names: Vec<&str> = apis["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["name"].as_str())
        .collect();
    assert!(group_names.contains(&"apps"));
    assert!(group_names.contains(&"batch"));
    assert!(group_names.contains(&"apiextensions.k8s.io"));

    let (st, body) = http_req(addr, "GET", "/apis/apps/v1", None, None).await;
    assert_eq!(st, 200);
    let apps: Value = serde_json::from_str(&body).unwrap();
    let app_names: Vec<&str> = apps["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    for expected in ["deployments", "replicasets", "statefulsets", "daemonsets"] {
        assert!(app_names.contains(&expected), "missing apps/v1 {expected}");
    }

    let (st, body) = http_req(addr, "GET", "/apis/batch/v1", None, None).await;
    assert_eq!(st, 200);
    let batch: Value = serde_json::from_str(&body).unwrap();
    let batch_names: Vec<&str> = batch["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    for expected in ["jobs", "cronjobs"] {
        assert!(
            batch_names.contains(&expected),
            "missing batch/v1 {expected}"
        );
    }

    // Exercise CRUD + List across new apps/v1, batch/v1, and core v1 resources
    let cases = [
        (
            "/apis/apps/v1/namespaces/default/replicasets",
            "rs-1",
            "ReplicaSet",
            "ReplicaSetList",
        ),
        (
            "/apis/apps/v1/namespaces/default/statefulsets",
            "sts-1",
            "StatefulSet",
            "StatefulSetList",
        ),
        (
            "/apis/apps/v1/namespaces/default/daemonsets",
            "ds-1",
            "DaemonSet",
            "DaemonSetList",
        ),
        (
            "/apis/batch/v1/namespaces/default/jobs",
            "job-1",
            "Job",
            "JobList",
        ),
        (
            "/apis/batch/v1/namespaces/default/cronjobs",
            "cj-1",
            "CronJob",
            "CronJobList",
        ),
        (
            "/api/v1/namespaces/default/endpoints",
            "ep-1",
            "Endpoints",
            "EndpointsList",
        ),
        (
            "/api/v1/namespaces/default/events",
            "ev-1",
            "Event",
            "EventList",
        ),
        (
            "/api/v1/namespaces/default/serviceaccounts",
            "sa-1",
            "ServiceAccount",
            "ServiceAccountList",
        ),
        (
            "/api/v1/persistentvolumes",
            "pv-1",
            "PersistentVolume",
            "PersistentVolumeList",
        ),
        (
            "/api/v1/namespaces/default/persistentvolumeclaims",
            "pvc-1",
            "PersistentVolumeClaim",
            "PersistentVolumeClaimList",
        ),
    ];
    for (col_path, name, kind, list_kind) in cases {
        let payload =
            json!({ "metadata": { "name": name, "labels": { "suite": "parity" } } }).to_string();
        let (st, created) = http_req(
            addr,
            "POST",
            col_path,
            Some("application/json"),
            Some(&payload),
        )
        .await;
        assert_eq!(st, 201, "POST {col_path} failed: {created}");
        let obj: Value = serde_json::from_str(&created).unwrap();
        assert_eq!(obj["kind"], kind);
        assert_eq!(obj["metadata"]["name"], name);

        let (st, listed) = http_req(addr, "GET", col_path, None, None).await;
        assert_eq!(st, 200);
        let list_val: Value = serde_json::from_str(&listed).unwrap();
        assert_eq!(list_val["kind"], list_kind);
        assert!(
            list_val["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["metadata"]["name"] == name)
        );

        let item_path = format!("{col_path}/{name}");
        let (st, _) = http_req(addr, "GET", &item_path, None, None).await;
        assert_eq!(st, 200);
        let (st, _) = http_req(addr, "DELETE", &item_path, None, None).await;
        assert_eq!(st, 200);
    }

    // Watch on batch/v1 jobs
    let mut watch = TcpStream::connect(addr).await.unwrap();
    watch
        .write_all(b"GET /apis/batch/v1/namespaces/default/jobs?watch=true HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    let job_body =
        json!({ "metadata": { "name": "watch-job" }, "spec": { "completions": 1 } }).to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/batch/v1/namespaces/default/jobs",
        Some("application/json"),
        Some(&job_body),
    )
    .await;
    assert_eq!(st, 201);
    let chunk = read_until(&mut watch, "watch-job").await;
    assert!(
        chunk.contains("watch-job"),
        "watch missed batch/v1 job: {chunk}"
    );

    let _ = tx.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn patch_semantics_merge_strategic_and_server_side_apply() {
    let (_dir, addr, tx, handle) = start_shim().await;

    // Create a Pod for Merge Patch and Strategic Merge Patch
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "patch-pod", "labels": { "env": "dev", "drop": "yes" } },
        "spec": {
            "containers": [
                {
                    "name": "app",
                    "image": "nginx:1.25",
                    "env": [{ "name": "LOG", "value": "info" }],
                    "ports": [{ "containerPort": 80, "name": "http" }]
                },
                { "name": "sidecar", "image": "envoy:1.30" }
            ]
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some("application/json"),
        Some(&pod),
    )
    .await;
    assert_eq!(st, 201);

    // 1. RFC 7386 JSON Merge Patch
    let merge_body =
        json!({ "metadata": { "labels": { "drop": null, "tier": "web" } } }).to_string();
    let (st, resp) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/pods/patch-pod",
        Some("application/merge-patch+json"),
        Some(&merge_body),
    )
    .await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(v["metadata"]["labels"]["env"], "dev");
    assert_eq!(v["metadata"]["labels"]["tier"], "web");
    assert!(v["metadata"]["labels"].get("drop").is_none());

    // 2. Strategic Merge Patch
    let smp_body = json!({
        "spec": {
            "containers": [
                {
                    "name": "app",
                    "env": [{ "name": "MODE", "value": "fast" }],
                    "ports": [{ "containerPort": 80, "protocol": "TCP" }, { "containerPort": 9090, "name": "metrics" }]
                },
                { "name": "sidecar", "$patch": "delete" }
            ]
        }
    })
    .to_string();
    let (st, resp) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/pods/patch-pod",
        Some("application/strategic-merge-patch+json"),
        Some(&smp_body),
    )
    .await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&resp).unwrap();
    let containers = v["spec"]["containers"].as_array().unwrap();
    assert_eq!(containers.len(), 1);
    assert_eq!(containers[0]["image"], "nginx:1.25");
    assert_eq!(containers[0]["env"].as_array().unwrap().len(), 2);
    assert_eq!(containers[0]["ports"].as_array().unwrap().len(), 2);
    assert_eq!(containers[0]["ports"][0]["protocol"], "TCP");

    // 3. Server-Side Apply (YAML create, conflict -> 409, force=true takeover, JSON non-conflicting)
    let ssa_yaml = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: ssa-web\n  labels:\n    app: web\nspec:\n  replicas: 3\n";
    let (st, resp) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/ssa-web?fieldManager=kubectl",
        Some("application/apply-patch+yaml"),
        Some(ssa_yaml),
    )
    .await;
    assert_eq!(st, 201, "SSA YAML create failed: {resp}");
    let v: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(v["spec"]["replicas"], 3);
    assert_eq!(v["metadata"]["managedFields"][0]["manager"], "kubectl");

    // Conflicting manager without force -> 409 Conflict
    let conflict_json = json!({ "spec": { "replicas": 8 } }).to_string();
    let (st, resp) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/ssa-web?fieldManager=hpa",
        Some("application/apply-patch+json"),
        Some(&conflict_json),
    )
    .await;
    assert_eq!(st, 409, "expected 409 Conflict, got {st}: {resp}");
    let err_v: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(err_v["reason"], "Conflict");

    // Same manager with force=true -> 200 OK
    let (st, resp) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/ssa-web?fieldManager=hpa&force=true",
        Some("application/apply-patch+json"),
        Some(&conflict_json),
    )
    .await;
    assert_eq!(st, 200, "forced SSA failed: {resp}");
    let v: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(v["spec"]["replicas"], 8);

    // Missing fieldManager -> 400 BadRequest
    let (st, _) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/ssa-web",
        Some("application/apply-patch+json"),
        Some(&conflict_json),
    )
    .await;
    assert_eq!(st, 400);

    // Unsupported media type -> 415
    let (st, _) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/ssa-web",
        Some("text/plain"),
        Some("{}"),
    )
    .await;
    assert_eq!(st, 415);

    let _ = tx.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn status_subresource_isolation_get_put_and_patch() {
    let (_dir, addr, tx, handle) = start_shim().await;

    let dep = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "iso-dep",
            "labels": { "app": "iso" },
            "annotations": { "owner": "platform" }
        },
        "spec": { "replicas": 3 }
    })
    .to_string();
    let (st, created) = http_req(
        addr,
        "POST",
        "/apis/apps/v1/namespaces/default/deployments",
        Some("application/json"),
        Some(&dep),
    )
    .await;
    assert_eq!(st, 201);
    let c_val: Value = serde_json::from_str(&created).unwrap();
    let rv1: u64 = c_val["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // PUT /status attempts to overwrite spec & labels, which must be ignored
    let status_put = json!({
        "metadata": { "labels": { "app": "hacked" }, "annotations": { "owner": "evil" } },
        "spec": { "replicas": 99 },
        "status": { "readyReplicas": 3, "conditions": [{ "type": "Available", "status": "True" }] }
    })
    .to_string();
    let (st, updated) = http_req(
        addr,
        "PUT",
        "/apis/apps/v1/namespaces/default/deployments/iso-dep/status",
        Some("application/json"),
        Some(&status_put),
    )
    .await;
    assert_eq!(st, 200);
    let u_val: Value = serde_json::from_str(&updated).unwrap();
    let rv2: u64 = u_val["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(rv2 > rv1, "resourceVersion must bump on /status update");
    assert_eq!(
        u_val["spec"]["replicas"], 3,
        ".spec must not be overwritten"
    );
    assert_eq!(u_val["metadata"]["labels"]["app"], "iso");
    assert_eq!(u_val["metadata"]["annotations"]["owner"], "platform");
    assert_eq!(u_val["status"]["readyReplicas"], 3);

    // PATCH /status with Strategic Merge Patch
    let status_patch = json!({
        "spec": { "replicas": 0 },
        "status": {
            "conditions": [{ "type": "Progressing", "status": "True" }]
        }
    })
    .to_string();
    let (st, patched) = http_req(
        addr,
        "PATCH",
        "/apis/apps/v1/namespaces/default/deployments/iso-dep/status",
        Some("application/strategic-merge-patch+json"),
        Some(&status_patch),
    )
    .await;
    assert_eq!(st, 200);
    let p_val: Value = serde_json::from_str(&patched).unwrap();
    let rv3: u64 = p_val["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(rv3 > rv2);
    assert_eq!(p_val["spec"]["replicas"], 3);
    assert_eq!(p_val["status"]["conditions"].as_array().unwrap().len(), 2);

    // GET /status
    let (st, got) = http_req(
        addr,
        "GET",
        "/apis/apps/v1/namespaces/default/deployments/iso-dep/status",
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let g_val: Value = serde_json::from_str(&got).unwrap();
    assert_eq!(g_val["status"]["readyReplicas"], 3);

    // Resource without status subresource returns 404
    let cm = json!({ "metadata": { "name": "cm-1" }, "data": { "k": "v" } }).to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some("application/json"),
        Some(&cm),
    )
    .await;
    assert_eq!(st, 201);
    let (st, _) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/configmaps/cm-1/status",
        None,
        None,
    )
    .await;
    assert_eq!(st, 404);

    let _ = tx.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn dynamic_crd_registration_discovery_crud_status_and_watch() {
    let (_dir, addr, tx, handle) = start_shim().await;

    // Register a Namespaced CRD with status subresource
    let ns_crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "widgets.example.com" },
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {
                "plural": "widgets",
                "singular": "widget",
                "kind": "Widget",
                "shortNames": ["wg"]
            },
            "versions": [{
                "name": "v1alpha1",
                "served": true,
                "storage": true,
                "subresources": { "status": {} },
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": { "type": "object", "properties": { "color": { "type": "string" } } },
                            "status": { "type": "object", "properties": { "phase": { "type": "string" } } }
                        }
                    }
                }
            }]
        }
    })
    .to_string();
    let (st, crd_resp) = http_req(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        Some("application/json"),
        Some(&ns_crd),
    )
    .await;
    assert_eq!(st, 201, "CRD create failed: {crd_resp}");
    let crd_v: Value = serde_json::from_str(&crd_resp).unwrap();
    assert_eq!(crd_v["status"]["conditions"][1]["type"], "Established");

    // Register a Cluster-scoped CRD
    let cluster_crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "clusterpolicies.example.com" },
        "spec": {
            "group": "example.com",
            "scope": "Cluster",
            "names": {
                "plural": "clusterpolicies",
                "kind": "ClusterPolicy"
            },
            "versions": [{ "name": "v1", "served": true, "storage": true }]
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        Some("application/json"),
        Some(&cluster_crd),
    )
    .await;
    assert_eq!(st, 201);

    // Verify dynamic /apis and /apis/example.com/v1alpha1 discovery
    let (st, apis_body) = http_req(addr, "GET", "/apis", None, None).await;
    assert_eq!(st, 200);
    assert!(apis_body.contains("example.com"));

    let (st, gv_body) = http_req(addr, "GET", "/apis/example.com/v1alpha1", None, None).await;
    assert_eq!(st, 200);
    let gv_val: Value = serde_json::from_str(&gv_body).unwrap();
    assert_eq!(gv_val["resources"][0]["name"], "widgets");
    assert_eq!(gv_val["resources"][0]["shortNames"][0], "wg");
    assert_eq!(gv_val["resources"][1]["name"], "widgets/status");

    // Watch custom resources
    let mut watch = TcpStream::connect(addr).await.unwrap();
    watch
        .write_all(b"GET /apis/example.com/v1alpha1/namespaces/default/widgets?watch=true HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    // CRUD + /status on namespaced Widget
    let widget =
        json!({ "metadata": { "name": "blue-box" }, "spec": { "color": "blue" } }).to_string();
    let (st, created) = http_req(
        addr,
        "POST",
        "/apis/example.com/v1alpha1/namespaces/default/widgets",
        Some("application/json"),
        Some(&widget),
    )
    .await;
    assert_eq!(st, 201);
    let w_val: Value = serde_json::from_str(&created).unwrap();
    assert_eq!(w_val["apiVersion"], "example.com/v1alpha1");
    assert_eq!(w_val["kind"], "Widget");

    let w_chunk = read_until(&mut watch, "blue-box").await;
    assert!(w_chunk.contains("blue-box"));

    let status_upd =
        json!({ "spec": { "color": "red" }, "status": { "phase": "Active" } }).to_string();
    let (st, s_resp) = http_req(
        addr,
        "PUT",
        "/apis/example.com/v1alpha1/namespaces/default/widgets/blue-box/status",
        Some("application/json"),
        Some(&status_upd),
    )
    .await;
    assert_eq!(st, 200);
    let s_val: Value = serde_json::from_str(&s_resp).unwrap();
    assert_eq!(s_val["spec"]["color"], "blue");
    assert_eq!(s_val["status"]["phase"], "Active");

    // Cluster-scoped custom resource CRUD
    let pol =
        json!({ "metadata": { "name": "strict-egress" }, "spec": { "enforce": true } }).to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/example.com/v1/clusterpolicies",
        Some("application/json"),
        Some(&pol),
    )
    .await;
    assert_eq!(st, 201);
    let (st, pol_list) = http_req(
        addr,
        "GET",
        "/apis/example.com/v1/clusterpolicies",
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pl_val: Value = serde_json::from_str(&pol_list).unwrap();
    assert_eq!(pl_val["kind"], "ClusterPolicyList");
    assert_eq!(pl_val["items"].as_array().unwrap().len(), 1);

    // Delete CRD -> custom resource route becomes 404
    let (st, _) = http_req(
        addr,
        "DELETE",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.example.com",
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = http_req(
        addr,
        "GET",
        "/apis/example.com/v1alpha1/namespaces/default/widgets",
        None,
        None,
    )
    .await;
    assert_eq!(st, 404);

    let _ = tx.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn openapi_v2_covers_builtins_and_dynamic_crds() {
    let (_dir, addr, tx, handle) = start_shim().await;

    let (st, body) = http_req(addr, "GET", "/openapi/v2", None, None).await;
    assert_eq!(st, 200);
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["swagger"], "2.0");
    let defs = doc["definitions"].as_object().unwrap();
    let paths = doc["paths"].as_object().unwrap();
    assert!(defs.contains_key("io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"));
    assert!(defs.contains_key("io.k8s.api.core.v1.Pod"));
    assert!(defs.contains_key("io.k8s.api.apps.v1.StatefulSet"));
    assert!(defs.contains_key("io.k8s.api.batch.v1.CronJob"));
    assert!(defs.contains_key(
        "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.CustomResourceDefinition"
    ));
    assert!(paths.contains_key("/api/v1/namespaces/{namespace}/pods"));
    assert!(paths.contains_key("/apis/apps/v1/namespaces/{namespace}/deployments/{name}/status"));
    assert!(paths.contains_key("/apis/batch/v1/namespaces/{namespace}/jobs"));

    // Register dynamic CRD and verify it appears in /openapi/v2
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "databases.db.example.io" },
        "spec": {
            "group": "db.example.io",
            "scope": "Namespaced",
            "names": { "plural": "databases", "kind": "Database" },
            "versions": [{
                "name": "v1beta1",
                "served": true,
                "storage": true,
                "subresources": { "status": {} },
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {
                                "type": "object",
                                "properties": {
                                    "engine": { "type": "string" }
                                }
                            }
                        }
                    }
                }
            }]
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        Some("application/json"),
        Some(&crd),
    )
    .await;
    assert_eq!(st, 201);

    let (st, body2) = http_req(addr, "GET", "/openapi/v2", None, None).await;
    assert_eq!(st, 200);
    let doc2: Value = serde_json::from_str(&body2).unwrap();
    let def = &doc2["definitions"]["io.example.db.v1beta1.Database"];
    assert_eq!(
        def["x-kubernetes-group-version-kind"][0]["kind"],
        "Database"
    );
    assert_eq!(
        def["properties"]["spec"]["properties"]["engine"]["type"],
        "string"
    );
    assert!(
        doc2["paths"]
            .get("/apis/db.example.io/v1beta1/namespaces/{namespace}/databases")
            .is_some()
    );
    assert!(
        doc2["paths"]
            .get("/apis/db.example.io/v1beta1/namespaces/{namespace}/databases/{name}/status")
            .is_some()
    );

    let _ = tx.send(());
    let _ = handle.await;
}

async fn serve_k8s_http_on_listener<F>(
    listener: tokio::net::TcpListener,
    store: std::sync::Arc<tachyk_store::Store>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    let config = tachyk_compat::http_shim::HttpShimConfig {
        auth: None,
        ..tachyk_compat::http_shim::HttpShimConfig::default()
    };
    tachyk_compat::http_shim::serve_k8s_http_on_listener_with_config(
        listener, store, config, shutdown,
    )
    .await
}
