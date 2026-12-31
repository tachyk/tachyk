//! Kubernetes CVE regression test suite.
//!
//! Each test exercises a specific Kubernetes vulnerability class against the
//! live `tachyk-compat` HTTP shim or admission/patch/protobuf machinery to ensure
//! regressions are caught permanently in CI.

use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use tachyk_compat::admission::apply_json_patch;
use tachyk_compat::http_shim::{
    HttpAuthConfig, HttpShimConfig, serve_k8s_http_on_listener_with_config,
};
use tachyk_net::EndpointRegistry;
use tachyk_security::RbacEngine;
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn http_req_raw(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    content_type: Option<&str>,
    body: &[u8],
) -> (u16, String, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        let ct = content_type.unwrap_or(if method == "PATCH" {
            "application/merge-patch+json"
        } else {
            "application/json"
        });
        req.push_str(&format!(
            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    let val = serde_json::from_str(body_str).unwrap_or_else(|_| json!({ "raw": body_str }));
    (status, text, val)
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
    let (st, _, val) = http_req_raw(addr, method, path, &[], None, &payload).await;
    (st, val)
}

async fn spawn_shim(
    auth: Option<HttpAuthConfig>,
) -> (
    tempfile::TempDir,
    std::net::SocketAddr,
    Arc<Store>,
    tokio::task::JoinHandle<()>,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let cfg = HttpShimConfig {
        endpoint_registry: EndpointRegistry::new(),
        auth,
        ..HttpShimConfig::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
    (dir, addr, store, handle)
}

fn build_auth_config() -> HttpAuthConfig {
    let mut bearer_tokens = HashMap::new();
    bearer_tokens.insert("admin-tok-test".to_string(), "admin".to_string());
    bearer_tokens.insert("reader-tok-test".to_string(), "reader".to_string());
    bearer_tokens.insert("nobody-tok-test".to_string(), "nobody-user".to_string());
    HttpAuthConfig {
        rbac: RbacEngine::with_default_roles(),
        trust_remote_user: false,
        bearer_tokens,
        oidc: None,
    }
}

#[tokio::test]
async fn cve_2019_11247_cluster_scoped_resource_rejected_on_namespaced_path() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    // Built-in cluster-scoped resource (nodes) via namespaced path must 404.
    let (st, _) = http_json(addr, "GET", "/api/v1/namespaces/default/nodes", None).await;
    assert_eq!(st, 404);

    // Cluster-scoped CRD via namespaced path must 404.
    let (st, _) = http_json(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        Some(&json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "clusterwidgets.example.com" },
            "spec": {
                "group": "example.com",
                "scope": "Cluster",
                "names": {
                    "plural": "clusterwidgets",
                    "singular": "clusterwidget",
                    "kind": "ClusterWidget"
                },
                "versions": [{ "name": "v1", "served": true, "storage": true }]
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_json(
        addr,
        "GET",
        "/apis/example.com/v1/namespaces/default/clusterwidgets",
        None,
    )
    .await;
    assert_eq!(st, 404);

    // Cluster-scoped path still works.
    let (st, _) = http_json(addr, "GET", "/apis/example.com/v1/clusterwidgets", None).await;
    assert_eq!(st, 200);

    handle.abort();
}

#[tokio::test]
async fn cve_2022_3162_unauthorized_custom_resource_read_rejected() {
    let auth = build_auth_config();
    let (_dir, addr, _store, handle) = spawn_shim(Some(auth)).await;

    let admin_tok = "admin-tok-test";
    let unpriv_tok = "nobody-tok-test";

    let crd = serde_json::to_vec(&json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "secretsboxes.sec.example.com" },
        "spec": {
            "group": "sec.example.com",
            "scope": "Namespaced",
            "names": {
                "plural": "secretsboxes",
                "singular": "secretsbox",
                "kind": "SecretsBox"
            },
            "versions": [{ "name": "v1", "served": true, "storage": true }]
        }
    }))
    .unwrap();
    let (st, _, _) = http_req_raw(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        &[("Authorization", &format!("Bearer {admin_tok}"))],
        Some("application/json"),
        &crd,
    )
    .await;
    assert_eq!(st, 201);

    let (st, _, _) = http_req_raw(
        addr,
        "GET",
        "/apis/sec.example.com/v1/namespaces/default/secretsboxes",
        &[("Authorization", &format!("Bearer {unpriv_tok}"))],
        None,
        &[],
    )
    .await;
    assert_eq!(st, 403);

    handle.abort();
}

#[test]
fn cve_2019_1002100_json_patch_operation_count_and_depth_bounded() {
    let mut target = json!({ "a": 1 });
    let huge_ops: Vec<Value> = (0..10_005)
        .map(|i| json!({ "op": "replace", "path": "/a", "value": i }))
        .collect();
    let err = apply_json_patch(&mut target, &huge_ops).unwrap_err();
    assert!(err.contains("maximum operation count"), "got: {err}");

    let deep_path = "/a".repeat(70);
    let deep_ops = vec![json!({ "op": "add", "path": deep_path, "value": 1 })];
    let err = apply_json_patch(&mut target, &deep_ops).unwrap_err();
    assert!(err.contains("maximum depth"), "got: {err}");
}

#[tokio::test]
async fn cve_2019_11253_yaml_billion_laughs_and_oversized_body_rejected() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    // Classic YAML alias expansion bomb sent to Server-Side Apply endpoint.
    let bomb = b"a: &a [lol, lol, lol, lol, lol, lol, lol, lol, lol]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]\nd: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]\ne: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]\nf: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e]\n";
    let (st, _, _) = http_req_raw(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/bomb?fieldManager=test",
        &[],
        Some("application/apply-patch+yaml"),
        bomb,
    )
    .await;
    assert_eq!(st, 400);

    handle.abort();
}

#[tokio::test]
async fn cve_2019_11254_malicious_yaml_apply_rejected() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let malformed = b"apiVersion: v1\nkind: ConfigMap\nmetadata: [unterminated\n";
    let (st, _, _) = http_req_raw(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/configmaps/bad?fieldManager=test",
        &[],
        Some("application/apply-patch+yaml"),
        malformed,
    )
    .await;
    assert_eq!(st, 400);

    handle.abort();
}

#[tokio::test]
async fn cve_2020_8552_oversized_request_body_rejected_streaming() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    // 17 MiB exceeds the 16 MiB MAX_REQUEST_BODY_BYTES streaming limit.
    let huge = vec![b' '; 17 * 1024 * 1024];
    let (st, _, _) = http_req_raw(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &[],
        Some("application/json"),
        &huge,
    )
    .await;
    assert_eq!(st, 413);

    handle.abort();
}

#[tokio::test]
async fn cve_2020_8554_service_external_ips_denied_by_default() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/services",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "mitm-svc" },
            "spec": {
                "externalIPs": ["198.51.100.42"],
                "ports": [{ "port": 80 }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "body: {body}");

    handle.abort();
}

#[tokio::test]
async fn cve_2021_25737_endpointslice_loopback_and_link_local_rejected() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    for bad_ip in ["127.0.0.1", "169.254.169.254", "0.0.0.0", "::1", "fe80::1"] {
        let addr_type = if bad_ip.contains(':') { "IPv6" } else { "IPv4" };
        let (st, body) = http_json(
            addr,
            "POST",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices",
            Some(&json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": { "name": format!("bad-slice-{}", bad_ip.replace(['.', ':'], "-")) },
                "addressType": addr_type,
                "endpoints": [{ "addresses": [bad_ip] }]
            })),
        )
        .await;
        assert_eq!(st, 422, "expected 422 for {bad_ip}, got {body}");
    }

    handle.abort();
}

#[tokio::test]
async fn cve_2021_25740_endpoints_loopback_and_imds_rejected() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    for bad_ip in ["127.0.0.1", "169.254.169.254", "0.0.0.0"] {
        let (st, body) = http_json(
            addr,
            "POST",
            "/api/v1/namespaces/default/endpoints",
            Some(&json!({
                "apiVersion": "v1",
                "kind": "Endpoints",
                "metadata": { "name": format!("bad-ep-{}", bad_ip.replace('.', "-")) },
                "subsets": [{ "addresses": [{ "ip": bad_ip }] }]
            })),
        )
        .await;
        assert_eq!(st, 422, "expected 422 for {bad_ip}, got {body}");
    }

    handle.abort();
}

#[tokio::test]
async fn cve_2023_2431_seccomp_localhost_empty_and_restricted_enforced() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let (st, _) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "seccomp-restricted",
                "labels": { "pod-security.kubernetes.io/enforce": "restricted" }
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Localhost with empty localhostProfile must be rejected (CVE-2023-2431).
    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/seccomp-restricted/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "empty-localhost-seccomp" },
            "spec": {
                "securityContext": {
                    "runAsNonRoot": true,
                    "seccompProfile": { "type": "Localhost", "localhostProfile": "" }
                },
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "securityContext": {
                        "allowPrivilegeEscalation": false,
                        "capabilities": { "drop": ["ALL"] }
                    }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "body: {body}");

    // Missing seccompProfile in restricted namespace is defaulted to RuntimeDefault.
    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/seccomp-restricted/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "missing-seccomp" },
            "spec": {
                "securityContext": { "runAsNonRoot": true },
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "securityContext": {
                        "allowPrivilegeEscalation": false,
                        "capabilities": { "drop": ["ALL"] }
                    }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 201, "body: {body}");
    assert_eq!(
        body["spec"]["securityContext"]["seccompProfile"]["type"],
        "RuntimeDefault"
    );

    // Explicit Unconfined seccomp in a restricted namespace must still be rejected.
    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/seccomp-restricted/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "unconfined-seccomp" },
            "spec": {
                "securityContext": {
                    "runAsNonRoot": true,
                    "seccompProfile": { "type": "Unconfined" }
                },
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "securityContext": {
                        "allowPrivilegeEscalation": false,
                        "capabilities": { "drop": ["ALL"] }
                    }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "body: {body}");

    handle.abort();
}

#[tokio::test]
async fn cve_2023_2727_ephemeral_containers_enforces_pod_security_admission() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let (st, _) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "eph-restricted",
                "labels": { "pod-security.kubernetes.io/enforce": "restricted" }
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/eph-restricted/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "target-pod" },
            "spec": {
                "securityContext": {
                    "runAsNonRoot": true,
                    "seccompProfile": { "type": "RuntimeDefault" }
                },
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "securityContext": {
                        "allowPrivilegeEscalation": false,
                        "capabilities": { "drop": ["ALL"] }
                    }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Attaching a privileged ephemeral container must be rejected by PSA.
    let (st, body) = http_json(
        addr,
        "PATCH",
        "/api/v1/namespaces/eph-restricted/pods/target-pod/ephemeralcontainers",
        Some(&json!({
            "spec": {
                "ephemeralContainers": [{
                    "name": "priv-debug",
                    "image": "busybox",
                    "securityContext": { "privileged": true }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "body: {body}");

    handle.abort();
}

#[tokio::test]
async fn cve_2023_2728_ephemeral_containers_enforces_mountable_secrets() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let (st, _) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/serviceaccounts",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {
                "name": "locked-sa",
                "annotations": { "kubernetes.io/enforce-mountable-secrets": "true" }
            },
            "secrets": [{ "name": "allowed-secret" }]
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "sa-pod" },
            "spec": {
                "serviceAccountName": "locked-sa",
                "containers": [{ "name": "app", "image": "busybox" }]
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Ephemeral container referencing forbidden secret via envFrom must be rejected.
    let (st, body) = http_json(
        addr,
        "PATCH",
        "/api/v1/namespaces/default/pods/sa-pod/ephemeralcontainers",
        Some(&json!({
            "spec": {
                "ephemeralContainers": [{
                    "name": "steal",
                    "image": "busybox",
                    "envFrom": [{ "secretRef": { "name": "forbidden-secret" } }]
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "body: {body}");

    handle.abort();
}

#[tokio::test]
async fn cve_2024_3177_service_account_mountable_secrets_enforced_across_env_and_pull_secrets() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let (st, _) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/serviceaccounts",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {
                "name": "strict-sa",
                "annotations": { "kubernetes.io/enforce-mountable-secrets": "true" }
            },
            "secrets": [{ "name": "ok-secret" }]
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Bypass attempt via envFrom.secretRef
    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "envfrom-bypass" },
            "spec": {
                "serviceAccountName": "strict-sa",
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "envFrom": [{ "secretRef": { "name": "other-secret" } }]
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "body: {body}");

    // Bypass attempt via imagePullSecrets
    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "pull-bypass" },
            "spec": {
                "serviceAccountName": "strict-sa",
                "imagePullSecrets": [{ "name": "other-pull-secret" }],
                "containers": [{ "name": "app", "image": "busybox" }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "body: {body}");

    // Allowed secret succeeds
    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "allowed-pod" },
            "spec": {
                "serviceAccountName": "strict-sa",
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "envFrom": [{ "secretRef": { "name": "ok-secret" } }]
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 201, "body: {body}");

    handle.abort();
}

#[tokio::test]
async fn cve_2024_10220_git_repo_volume_rejected() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "gitrepo-pod" },
            "spec": {
                "volumes": [{
                    "name": "repo",
                    "gitRepo": { "repository": "https://example.com/repo.git", "directory": "." }
                }],
                "containers": [{ "name": "app", "image": "busybox" }]
            }
        })),
    )
    .await;
    assert_eq!(st, 422, "body: {body}");

    handle.abort();
}

#[tokio::test]
async fn cve_2025_1767_git_repo_local_repo_access_rejected() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "gitrepo-local-pod" },
            "spec": {
                "volumes": [{
                    "name": "repo",
                    "gitRepo": { "repository": "file:///var/lib/tachyk", "directory": "." }
                }],
                "containers": [{ "name": "app", "image": "busybox" }]
            }
        })),
    )
    .await;
    assert_eq!(st, 422, "body: {body}");

    handle.abort();
}

#[tokio::test]
async fn cve_2025_5187_node_owner_references_rejected() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/nodes",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {
                "name": "rogue-node",
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": "trigger",
                    "uid": "11111111-1111-1111-1111-111111111111"
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 422, "body: {body}");

    handle.abort();
}

#[tokio::test]
async fn cve_2026_126533_crafted_owner_reference_path_traversal_rejected() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "crafted-owner",
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "name": "../../kube-system/token",
                    "uid": "22222222-2222-2222-2222-222222222222"
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 422, "body: {body}");

    handle.abort();
}

#[tokio::test]
async fn cve_2019_11250_bearer_token_not_leaked_in_error_responses() {
    let auth = build_auth_config();
    let (_dir, addr, _store, handle) = spawn_shim(Some(auth)).await;

    let sentinel_token = "super-secret-bearer-token-99887766";
    let (st, raw, _) = http_req_raw(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods",
        &[("Authorization", &format!("Bearer {sentinel_token}"))],
        None,
        &[],
    )
    .await;
    assert_eq!(st, 401);
    assert!(!raw.contains(sentinel_token));

    handle.abort();
}

#[tokio::test]
async fn cve_2021_3121_malformed_protobuf_rejected_without_panic() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    // Truncated / malformed k8s protobuf magic header + garbage varints.
    let bad_proto = b"k8s\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f";
    let (st, _, _) = http_req_raw(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &[],
        Some("application/vnd.kubernetes.protobuf"),
        bad_proto,
    )
    .await;
    assert_eq!(st, 400);

    handle.abort();
}

#[tokio::test]
async fn cve_2018_1002105_unauthenticated_upgrade_request_rejected() {
    let auth = build_auth_config();
    let (_dir, addr, _store, handle) = spawn_shim(Some(auth)).await;

    let (st, _, _) = http_req_raw(
        addr,
        "GET",
        "/api/v1/namespaces/default/pods/demo/exec?command=id",
        &[
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("Sec-WebSocket-Version", "13"),
        ],
        None,
        &[],
    )
    .await;
    assert_eq!(st, 401);

    handle.abort();
}

#[tokio::test]
async fn cve_2017_1000056_pod_security_baseline_rejects_privileged_and_host_ns() {
    let (_dir, addr, _store, handle) = spawn_shim(None).await;

    let (st, _) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "baseline-ns",
                "labels": { "pod-security.kubernetes.io/enforce": "baseline" }
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, body) = http_json(
        addr,
        "POST",
        "/api/v1/namespaces/baseline-ns/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "priv-pod" },
            "spec": {
                "hostNetwork": true,
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "securityContext": { "privileged": true }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "body: {body}");

    handle.abort();
}

#[tokio::test]
async fn impersonation_header_requires_authentication_and_rbac() {
    let auth = build_auth_config();
    let (_dir, addr, _store, handle) = spawn_shim(Some(auth)).await;

    // 1. Unauthenticated request with Impersonate-User: admin MUST return 401!
    let (st, _, body) = http_req_raw(
        addr,
        "GET",
        "/api/v1/namespaces/default/secrets",
        &[
            ("Impersonate-User", "admin"),
            ("Impersonate-Group", "system:masters"),
        ],
        None,
        &[],
    )
    .await;
    assert_eq!(st, 401, "unauthenticated impersonation must fail: {body}");

    // 2. Non-admin authenticated user attempting to impersonate admin MUST return 403!
    let reader_tok = "reader-tok-test";
    let (st, _, body) = http_req_raw(
        addr,
        "GET",
        "/api/v1/namespaces/default/secrets",
        &[
            ("Authorization", &format!("Bearer {reader_tok}")),
            ("Impersonate-User", "admin"),
        ],
        None,
        &[],
    )
    .await;
    assert_eq!(st, 403, "unauthorized impersonation must fail: {body}");

    // 3. Authenticated admin impersonating a non-admin user is allowed to impersonate,
    //    and then evaluated under the impersonated user's RBAC (403 on write for reader).
    let admin_tok = "admin-tok-test";
    let (st, _, _) = http_req_raw(
        addr,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        &[
            ("Authorization", &format!("Bearer {admin_tok}")),
            ("Impersonate-User", "reader"),
        ],
        Some("application/json"),
        br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm1"}}"#,
    )
    .await;
    assert_eq!(st, 403);

    handle.abort();
}

#[tokio::test]
async fn cve_2026_2270_statefulset_controller_revision_cross_namespace_blocked() {
    let (_dir, addr, store, handle) = spawn_shim(None).await;

    for ns in ["tenant-a", "tenant-b"] {
        let (st, _) = http_json(
            addr,
            "POST",
            "/api/v1/namespaces",
            Some(&json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": { "name": ns }
            })),
        )
        .await;
        assert_eq!(st, 201);
    }

    // Create StatefulSet in tenant-a whose template attempts to set metadata.namespace = tenant-b.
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
                    "spec": {
                        "containers": [{ "name": "c", "image": "busybox" }]
                    }
                }
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Verify no pod was created in tenant-b.
    assert!(
        store.list_prefix(b"k8s/v1/pods/tenant-b/").is_empty(),
        "StatefulSet must never create pods in another namespace"
    );

    handle.abort();
}
