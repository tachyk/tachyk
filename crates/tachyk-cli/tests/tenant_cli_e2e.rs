use serde_json::{Value, json};
use std::sync::Arc;
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_on_listener_with_config};
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;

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
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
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

#[tokio::test]
async fn tenant_create_scaffolds_isolated_namespace_and_enforces_policies() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(
            listener,
            store,
            HttpShimConfig {
                auth: None,
                ..HttpShimConfig::default()
            },
            std::future::pending(),
        )
        .await;
    });

    let bin = env!("CARGO_BIN_EXE_tachyk");

    // 1. Dry-run emits all 6 manifests without contacting the server
    let dry = Command::new(bin)
        .args([
            "tenant",
            "create",
            "acme-dry",
            "--cpu",
            "2",
            "--memory",
            "1Gi",
            "--pods",
            "4",
            "--dry-run",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        dry.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["items"].as_array().unwrap().len(), 6);

    // 2. Live atomic tenant creation against the HTTP shim
    let url = format!("http://{addr}");
    let out = Command::new(bin)
        .args([
            "tenant",
            "create",
            "acme",
            "--cpu",
            "2",
            "--memory",
            "1Gi",
            "--pods",
            "2",
            "--k8s-url",
            &url,
            "--json",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "tenant create failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["tenant"], "acme");
    assert_eq!(summary["isolation"], "strict");
    assert_eq!(summary["podSecurity"], "restricted");
    assert_eq!(summary["resources"].as_array().unwrap().len(), 6);

    // 3. Verify all 6 objects exist via GET
    for path in [
        "/api/v1/namespaces/acme",
        "/api/v1/namespaces/acme/resourcequotas/acme-quota",
        "/api/v1/namespaces/acme/limitranges/acme-limits",
        "/apis/networking.k8s.io/v1/namespaces/acme/networkpolicies/default-deny-cross-namespace",
        "/apis/rbac.authorization.k8s.io/v1/namespaces/acme/roles/acme-tenant-admin",
        "/apis/rbac.authorization.k8s.io/v1/namespaces/acme/rolebindings/acme-tenant-admin",
    ] {
        let (st, obj) = http_req(addr, "GET", path, None).await;
        assert_eq!(st, 200, "missing {path}: {obj}");
    }

    // 4. Privileged pod in acme is rejected (403 Forbidden, restricted PSS)
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/acme/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "bad-pod" },
            "spec": { "containers": [{ "name": "app", "image": "busybox" }] }
        })),
    )
    .await;
    assert_eq!(st, 403);

    // 5. Compliant restricted pod gets LimitRange defaults and updates ResourceQuota.status.used
    let (st, pod) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/acme/pods",
        Some(&json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "good-pod" },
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
    assert_eq!(st, 201, "good-pod failed: {pod}");
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["requests"]["cpu"],
        "100m"
    );
    assert_eq!(
        pod["spec"]["containers"][0]["resources"]["limits"]["cpu"],
        "500m"
    );

    let (st, rq) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/acme/resourcequotas/acme-quota",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(rq["status"]["used"]["pods"], "1");
    assert_eq!(rq["status"]["used"]["requests.cpu"], "100m");

    handle.abort();
}
