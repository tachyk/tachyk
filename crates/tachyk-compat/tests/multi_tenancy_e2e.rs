use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_on_listener_with_config};
use tachyk_net::{
    EndpointIdentity, EndpointRegistry, PolicyDirection, PolicyProtocol, PolicyVerdict,
    build_dns_query, extract_a_records, handle_dns_packet_for_client,
};
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn http_req(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if !payload.is_empty() {
        let ct = if method == "PATCH" {
            "application/merge-patch+json"
        } else {
            "application/json"
        };
        req.push_str(&format!(
            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        stream.write_all(&payload).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    let val = serde_json::from_str(body_str).unwrap_or_else(|_| json!({ "raw": body_str }));
    (status, val)
}

async fn spawn_shim(
    multi_tenancy_isolation: bool,
) -> (
    tempfile::TempDir,
    std::net::SocketAddr,
    Arc<EndpointRegistry>,
    tokio::task::JoinHandle<()>,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let registry = EndpointRegistry::new();
    let cfg = HttpShimConfig {
        endpoint_registry: Arc::clone(&registry),
        multi_tenancy_isolation,
        auth: None,
        ..HttpShimConfig::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ =
            serve_k8s_http_on_listener_with_config(listener, store, cfg, std::future::pending())
                .await;
    });
    (dir, addr, registry, handle)
}

#[tokio::test]
async fn limit_range_defaults_and_bounds_before_resource_quota() {
    let (_dir, addr, _reg, handle) = spawn_shim(false).await;

    // Create namespace
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "quota-ns" }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Create LimitRange covering Container (defaults + min/max + maxLimitRequestRatio), Pod (max), and PVC
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/limitranges",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "LimitRange",
            "metadata": { "name": "tenant-lr" },
            "spec": {
                "limits": [
                    {
                        "type": "Container",
                        "default": { "cpu": "500m", "memory": "256Mi" },
                        "defaultRequest": { "cpu": "250m", "memory": "128Mi" },
                        "min": { "cpu": "50m", "memory": "32Mi" },
                        "max": { "cpu": "1", "memory": "512Mi" },
                        "maxLimitRequestRatio": { "cpu": "4", "memory": "4" }
                    },
                    {
                        "type": "Pod",
                        "max": { "cpu": "1200m", "memory": "640Mi" }
                    },
                    {
                        "type": "PersistentVolumeClaim",
                        "defaultRequest": { "storage": "1Gi" },
                        "min": { "storage": "512Mi" },
                        "max": { "storage": "5Gi" }
                    }
                ]
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Create ResourceQuota
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/resourcequotas",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": { "name": "tenant-rq" },
            "spec": {
                "hard": {
                    "pods": "2",
                    "requests.cpu": "600m",
                    "requests.memory": "300Mi",
                    "limits.cpu": "1",
                    "limits.memory": "512Mi",
                    "count/services": "1",
                    "count/secrets": "2",
                    "count/configmaps": "2",
                    "persistentvolumeclaims": "2",
                    "requests.storage": "3Gi"
                }
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // 1. Pod without resources gets LimitRange defaults (250m/500m, 128Mi/256Mi) BEFORE ResourceQuota
    let (st, pod1) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p1" },
            "spec": { "containers": [{ "name": "app", "image": "busybox" }] }
        })),
    )
    .await;
    assert_eq!(st, 201, "pod1 failed: {pod1}");
    assert_eq!(
        pod1["spec"]["containers"][0]["resources"]["requests"]["cpu"],
        "250m"
    );
    assert_eq!(
        pod1["spec"]["containers"][0]["resources"]["limits"]["cpu"],
        "500m"
    );
    assert_eq!(
        pod1["spec"]["containers"][0]["resources"]["requests"]["memory"],
        "128Mi"
    );
    assert_eq!(
        pod1["spec"]["containers"][0]["resources"]["limits"]["memory"],
        "256Mi"
    );

    // Verify ResourceQuota.status.used reflects defaulted pod resources
    let (st, rq) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/quota-ns/resourcequotas/tenant-rq",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(rq["status"]["used"]["pods"], "1");
    assert_eq!(rq["status"]["used"]["requests.cpu"], "250m");
    assert_eq!(rq["status"]["used"]["limits.cpu"], "500m");
    assert_eq!(rq["status"]["used"]["requests.memory"], "128Mi");
    assert_eq!(rq["status"]["used"]["limits.memory"], "256Mi");

    // 2. LimitRange rejects container below min
    let (st, err) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "too-small" },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "resources": { "requests": { "cpu": "10m", "memory": "64Mi" } }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "expected 403 for min violation: {err}");
    assert!(
        err["message"]
            .as_str()
            .unwrap_or("")
            .contains("minimum cpu")
    );

    // 3. LimitRange rejects container violating maxLimitRequestRatio (limit 500m / req 100m = 5 > 4)
    let (st, err) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "bad-ratio" },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "resources": {
                        "requests": { "cpu": "100m", "memory": "64Mi" },
                        "limits": { "cpu": "500m", "memory": "128Mi" }
                    }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "expected 403 for ratio violation: {err}");
    assert!(
        err["message"]
            .as_str()
            .unwrap_or("")
            .contains("max limit to request ratio")
    );

    // 4. LimitRange rejects Pod exceeding Pod-level max (two 700m containers = 1400m > 1200m)
    let (st, err) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "pod-too-big" },
            "spec": {
                "containers": [
                    { "name": "c1", "image": "busybox", "resources": { "requests": { "cpu": "700m", "memory": "64Mi" }, "limits": { "cpu": "700m", "memory": "64Mi" } } },
                    { "name": "c2", "image": "busybox", "resources": { "requests": { "cpu": "700m", "memory": "64Mi" }, "limits": { "cpu": "700m", "memory": "64Mi" } } }
                ]
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "expected 403 for pod max violation: {err}");
    assert!(
        err["message"]
            .as_str()
            .unwrap_or("")
            .contains("usage per Pod")
    );

    // 5. Second defaulted Pod fits (500m/1000m CPU, 256Mi/512Mi Mem); third Pod overflows quota -> 403
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p2" },
            "spec": { "containers": [{ "name": "app", "image": "busybox" }] }
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, err) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p3" },
            "spec": { "containers": [{ "name": "app", "image": "busybox" }] }
        })),
    )
    .await;
    assert_eq!(st, 403, "expected 403 for quota overflow: {err}");
    let msg = err["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("exceeded quota: tenant-rq"),
        "unexpected msg: {msg}"
    );

    // 6. Delete p2 -> quota freed -> p3 now succeeds
    let (st, _) = http_req(addr, "DELETE", "/api/v1/namespaces/quota-ns/pods/p2", None).await;
    assert_eq!(st, 200);
    let (st, rq_after_del) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/quota-ns/resourcequotas/tenant-rq",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(rq_after_del["status"]["used"]["pods"], "1");

    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p3" },
            "spec": { "containers": [{ "name": "app", "image": "busybox" }] }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // 7. PVC LimitRange default + min/max + ResourceQuota requests.storage on create & update
    let (st, err) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/persistentvolumeclaims",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": { "name": "tiny-pvc" },
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "resources": { "requests": { "storage": "128Mi" } }
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "expected 403 for PVC min storage: {err}");

    // PVC without storage gets default 1Gi from LimitRange
    let (st, pvc1) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/persistentvolumeclaims",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": { "name": "pvc1" },
            "spec": { "accessModes": ["ReadWriteOnce"] }
        })),
    )
    .await;
    assert_eq!(st, 201, "pvc1 failed: {pvc1}");
    assert_eq!(pvc1["spec"]["resources"]["requests"]["storage"], "1Gi");

    // Second PVC requesting 3Gi exceeds 3Gi hard quota (1Gi + 3Gi = 4Gi > 3Gi) -> 403
    let (st, err) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/persistentvolumeclaims",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": { "name": "pvc2-too-big" },
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "resources": { "requests": { "storage": "3Gi" } }
            }
        })),
    )
    .await;
    assert_eq!(st, 403, "expected 403 for PVC storage quota: {err}");
    assert!(
        err["message"]
            .as_str()
            .unwrap_or("")
            .contains("exceeded quota: tenant-rq")
    );

    // Expanding pvc1 via PATCH from 1Gi to 4Gi exceeds 3Gi hard quota -> 403
    let (st, err) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/quota-ns/persistentvolumeclaims/pvc1",
        Some(&json!({
            "spec": { "resources": { "requests": { "storage": "4Gi" } } }
        })),
    )
    .await;
    assert_eq!(st, 403, "expected 403 for PVC PATCH storage quota: {err}");
    assert!(
        err["message"]
            .as_str()
            .unwrap_or("")
            .contains("exceeded quota: tenant-rq")
    );

    // 8. Service count quota (hard = 1)
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/services",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "svc1" },
            "spec": { "ports": [{ "port": 80 }] }
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, err) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/quota-ns/services",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "svc2" },
            "spec": { "ports": [{ "port": 8080 }] }
        })),
    )
    .await;
    assert_eq!(st, 403, "expected 403 for service count quota: {err}");
    assert!(
        err["message"]
            .as_str()
            .unwrap_or("")
            .contains("exceeded quota: tenant-rq")
    );

    handle.abort();
}

#[tokio::test]
async fn pod_security_standards_baseline_and_restricted_admission() {
    let (_dir, addr, _reg, handle) = spawn_shim(false).await;

    // Baseline namespace
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "pss-baseline",
                "labels": { "pod-security.kubernetes.io/enforce": "baseline" }
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Reject privileged container
    let (st, err) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/pss-baseline/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "priv" },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "securityContext": { "privileged": true }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403);
    assert!(
        err["message"]
            .as_str()
            .unwrap_or("")
            .contains("violates PodSecurity \"baseline:latest\"")
    );

    // Reject hostNetwork / hostPID / hostIPC / hostPath
    for (name, bad_spec) in [
        (
            "host-net",
            json!({ "hostNetwork": true, "containers": [{ "name": "a", "image": "busybox" }] }),
        ),
        (
            "host-pid",
            json!({ "hostPID": true, "containers": [{ "name": "a", "image": "busybox" }] }),
        ),
        (
            "host-ipc",
            json!({ "hostIPC": true, "containers": [{ "name": "a", "image": "busybox" }] }),
        ),
        (
            "host-path",
            json!({
                "volumes": [{ "name": "v", "hostPath": { "path": "/etc" } }],
                "containers": [{ "name": "a", "image": "busybox" }]
            }),
        ),
    ] {
        let (st, err) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/pss-baseline/pods",
            Some(&json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": { "name": name },
                "spec": bad_spec
            })),
        )
        .await;
        assert_eq!(st, 403, "expected 403 for {name}: {err}");
    }

    // Compliant baseline Pod succeeds
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/pss-baseline/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "ok-baseline" },
            "spec": { "containers": [{ "name": "app", "image": "busybox" }] }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Restricted namespace
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "pss-restricted",
                "labels": { "pod-security.kubernetes.io/enforce": "restricted" }
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Plain Pod rejected in restricted namespace
    let (st, err) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/pss-restricted/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "plain" },
            "spec": { "containers": [{ "name": "app", "image": "busybox" }] }
        })),
    )
    .await;
    assert_eq!(st, 403);
    assert!(
        err["message"]
            .as_str()
            .unwrap_or("")
            .contains("violates PodSecurity \"restricted:latest\"")
    );

    // Fully compliant restricted Pod succeeds
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/pss-restricted/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "ok-restricted" },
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

    handle.abort();
}

#[tokio::test]
async fn hard_namespace_isolation_blocks_cross_ns_dns_and_traffic_until_network_policy_allows() {
    let (_dir, addr, registry, handle) = spawn_shim(true).await;

    for ns in ["tenant-a", "tenant-b"] {
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces",
            Some(&json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": ns,
                    "labels": {
                        "kubernetes.io/metadata.name": ns,
                        "tachyk.dev/tenant-isolation": "strict"
                    }
                }
            })),
        )
        .await;
        assert_eq!(st, 201);
    }

    // Register pods in tenant-a (10.244.1.10) and tenant-b (10.244.2.20) in registry
    registry.upsert_k8s_pod_json(
        "k8s/v1/pods/tenant-a/client".to_string(),
        serde_json::to_vec(&json!({
            "metadata": { "name": "client", "namespace": "tenant-a", "labels": { "app": "client" } },
            "status": { "phase": "Running", "podIP": "10.244.1.10", "conditions": [{ "type": "Ready", "status": "True" }] }
        }))
        .unwrap()
        .as_slice(),
    );
    registry.upsert_k8s_pod_json(
        "k8s/v1/pods/tenant-b/server".to_string(),
        serde_json::to_vec(&json!({
            "metadata": { "name": "server", "namespace": "tenant-b", "labels": { "app": "api" } },
            "status": { "phase": "Running", "podIP": "10.244.2.20", "conditions": [{ "type": "Ready", "status": "True" }] }
        }))
        .unwrap()
        .as_slice(),
    );

    // Create Service api in tenant-b
    let (st, svc) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/tenant-b/services",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "api" },
            "spec": {
                "selector": { "app": "api" },
                "ports": [{ "port": 80, "targetPort": 8080 }]
            }
        })),
    )
    .await;
    assert_eq!(st, 201);
    let cluster_ip: Ipv4Addr = svc["spec"]["clusterIP"].as_str().unwrap().parse().unwrap();

    let snap = registry.snapshot();
    let query = build_dns_query(0x1234, "api.tenant-b.svc.cluster.local", 1);

    // Same-namespace DNS lookup from tenant-b pod -> succeeds with ClusterIP
    let mut out_same = Vec::new();
    handle_dns_packet_for_client(
        &query,
        Some(IpAddr::V4(Ipv4Addr::new(10, 244, 2, 20))),
        &snap,
        &mut out_same,
    );
    assert_eq!(extract_a_records(&out_same), vec![cluster_ip]);

    // Cross-namespace DNS lookup from tenant-a pod -> blocked (NXDOMAIN, 0 A records)
    let mut out_cross = Vec::new();
    handle_dns_packet_for_client(
        &query,
        Some(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10))),
        &snap,
        &mut out_cross,
    );
    assert_eq!(
        out_cross[3] & 0x0F,
        3,
        "expected NXDOMAIN for cross-namespace DNS"
    );
    assert!(extract_a_records(&out_cross).is_empty());

    // NetworkPolicyEngine denies cross-namespace traffic by default under multi-tenancy isolation
    let src_id = EndpointIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10)),
        namespace: Some("tenant-a".to_string()),
        pod_labels: BTreeMap::from([("app".to_string(), "client".to_string())]),
        namespace_labels: BTreeMap::from([(
            "kubernetes.io/metadata.name".to_string(),
            "tenant-a".to_string(),
        )]),
    };
    let dst_id = EndpointIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(10, 244, 2, 20)),
        namespace: Some("tenant-b".to_string()),
        pod_labels: BTreeMap::from([("app".to_string(), "api".to_string())]),
        namespace_labels: BTreeMap::from([(
            "kubernetes.io/metadata.name".to_string(),
            "tenant-b".to_string(),
        )]),
    };
    assert_eq!(
        snap.policy_engine.evaluate(
            PolicyDirection::Ingress,
            &src_id,
            &dst_id,
            PolicyProtocol::Tcp,
            8080
        ),
        PolicyVerdict::Deny
    );

    // Create explicit NetworkPolicy in tenant-b permitting ingress from tenant-a
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/networking.k8s.io/v1/namespaces/tenant-b/networkpolicies",
        Some(&json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": { "name": "allow-from-tenant-a" },
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress"],
                "ingress": [{
                    "from": [{
                        "namespaceSelector": {
                            "matchLabels": { "kubernetes.io/metadata.name": "tenant-a" }
                        }
                    }]
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    let snap2 = registry.snapshot();
    // Cross-namespace DNS lookup now succeeds
    let mut out_allowed = Vec::new();
    handle_dns_packet_for_client(
        &query,
        Some(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10))),
        &snap2,
        &mut out_allowed,
    );
    assert_eq!(extract_a_records(&out_allowed), vec![cluster_ip]);

    // NetworkPolicyEngine now allows ingress from tenant-a to tenant-b
    assert_eq!(
        snap2.policy_engine.evaluate(
            PolicyDirection::Ingress,
            &src_id,
            &dst_id,
            PolicyProtocol::Tcp,
            8080
        ),
        PolicyVerdict::Allow
    );

    // Under cluster-wide --multi-tenancy-isolation, privileged pods are also rejected by default
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/tenant-a/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "priv-blocked" },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "securityContext": { "privileged": true }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 403);

    handle.abort();
}

#[tokio::test]
async fn per_namespace_strict_isolation_and_pod_termination_frees_quota() {
    let (_dir, addr, registry, handle) = spawn_shim(false).await;

    // Create strict namespace via annotation and open namespaces without isolation
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "strict-ns",
                "annotations": { "tachyk.dev/tenant-isolation": "strict" }
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    for ns in ["open-a", "open-b"] {
        let (st, _) = http_req(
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

    registry.upsert_k8s_pod_json(
        "k8s/v1/pods/open-a/caller".to_string(),
        serde_json::to_vec(&json!({
            "metadata": { "name": "caller", "namespace": "open-a" },
            "status": { "phase": "Running", "podIP": "10.244.3.10", "conditions": [{ "type": "Ready", "status": "True" }] }
        }))
        .unwrap()
        .as_slice(),
    );

    let (st, svc_open) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/open-b/services",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "svc" },
            "spec": { "ports": [{ "port": 80 }] }
        })),
    )
    .await;
    assert_eq!(st, 201);
    let open_ip: Ipv4Addr = svc_open["spec"]["clusterIP"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/strict-ns/services",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "secret-svc" },
            "spec": { "ports": [{ "port": 80 }] }
        })),
    )
    .await;
    assert_eq!(st, 201);

    let snap = registry.snapshot();
    // Non-strict open-a can resolve open-b service
    let q_open = build_dns_query(0x3333, "svc.open-b.svc.cluster.local", 1);
    let mut out_open = Vec::new();
    handle_dns_packet_for_client(
        &q_open,
        Some(IpAddr::V4(Ipv4Addr::new(10, 244, 3, 10))),
        &snap,
        &mut out_open,
    );
    assert_eq!(extract_a_records(&out_open), vec![open_ip]);

    // Non-strict open-a CANNOT resolve strict-ns service (NXDOMAIN)
    let q_strict = build_dns_query(0x3334, "secret-svc.strict-ns.svc.cluster.local", 1);
    let mut out_strict = Vec::new();
    handle_dns_packet_for_client(
        &q_strict,
        Some(IpAddr::V4(Ipv4Addr::new(10, 244, 3, 10))),
        &snap,
        &mut out_strict,
    );
    assert_eq!(out_strict[3] & 0x0F, 3);

    // Pod termination (status.phase = Succeeded) frees ResourceQuota.status.used
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/open-a/resourcequotas",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": { "name": "q-term" },
            "spec": { "hard": { "pods": "1", "requests.cpu": "200m" } }
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/open-a/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "job-pod" },
            "spec": {
                "containers": [{
                    "name": "worker",
                    "image": "busybox",
                    "resources": { "requests": { "cpu": "200m" } }
                }]
            }
        })),
    )
    .await;
    assert_eq!(st, 201);

    // Transition pod status to Succeeded -> frees quota
    let (st, _) = http_req(
        addr,
        "PATCH",
        "/api/v1/namespaces/open-a/pods/job-pod/status",
        Some(&json!({ "status": { "phase": "Succeeded" } })),
    )
    .await;
    assert_eq!(st, 200);

    let (st, rq) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/open-a/resourcequotas/q-term",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(rq["status"]["used"]["pods"], "0");
    assert_eq!(rq["status"]["used"]["requests.cpu"], "0");

    handle.abort();
}
