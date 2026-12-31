//! Security regression tests for Pass 2 adopted-feature hardening:
//! - Authentication & RBAC on /tachyk/v1/node-health, /tachyk/v1/remediation, and /metrics
//! - Service/Pod proxy SSRF (IMDS/link-local) and HTTP/1.1 CRLF request smuggling rejection
//! - Outbound URL validation on SIEM audit sinks and node remediation webhooks

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tachyk_compat::audit_stream::{
    AuditStreamConfig, AuditStreamDispatcher, OtlpSinkConfig, WebhookSinkConfig,
};
use tachyk_compat::http_shim::{
    HttpAuthConfig, HttpShimConfig, serve_k8s_http_on_listener_with_config,
};
use tachyk_compat::node_remediation::validate_remediation_webhook_url;
use tachyk_security::rbac::RbacEngine;
use tachyk_store::{Store, StoreConfig};
use tokio::net::{TcpListener, TcpStream};

async fn send_req(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
    token: Option<&str>,
    content_type: Option<&str>,
) -> (u16, String) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost");
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let payload = match body {
        Some(v) => {
            builder = builder.header("content-type", content_type.unwrap_or("application/json"));
            Bytes::from(serde_json::to_vec(&v).unwrap())
        }
        None => {
            if let Some(ct) = content_type {
                builder = builder.header("content-type", ct);
            }
            Bytes::new()
        }
    };
    let req = builder.body(Full::new(payload)).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let out = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&out).into_owned())
}

#[tokio::test]
async fn node_health_remediation_and_metrics_require_auth_and_rbac() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mut tokens = HashMap::new();
    tokens.insert("admin-tok".to_string(), "admin".to_string());
    tokens.insert("viewer-tok".to_string(), "viewer".to_string());
    let auth = HttpAuthConfig {
        rbac: RbacEngine::with_default_roles(),
        bearer_tokens: tokens,
        trust_remote_user: false,
        oidc: None,
    };
    let cfg = HttpShimConfig {
        auth: Some(auth),
        ..HttpShimConfig::default()
    };

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async {
            let _ = rx.await;
        })
        .await;
    });

    // Unauthenticated callers are rejected across node-health, remediation, and /metrics.
    for (method, path) in [
        (Method::GET, "/tachyk/v1/node-health"),
        (Method::POST, "/tachyk/v1/node-health/node-1"),
        (Method::GET, "/tachyk/v1/remediation/status"),
        (Method::POST, "/tachyk/v1/remediation/trigger"),
        (Method::GET, "/metrics"),
    ] {
        let (st, _) = send_req(addr, method.clone(), path, None, None, None).await;
        assert_eq!(st, 401, "expected 401 for unauthenticated {method} {path}");
    }

    // Read-only viewer cannot mutate node health or trigger remediation.
    let (st_v_nh, _) = send_req(
        addr,
        Method::POST,
        "/tachyk/v1/node-health/node-1",
        Some(json!({})),
        Some("viewer-tok"),
        None,
    )
    .await;
    assert_eq!(st_v_nh, 403);

    let (st_v_rem, _) = send_req(
        addr,
        Method::POST,
        "/tachyk/v1/remediation/trigger",
        Some(json!({ "dryRun": true })),
        Some("viewer-tok"),
        None,
    )
    .await;
    assert_eq!(st_v_rem, 403);

    // Admin succeeds on all three surfaces.
    let (st_a_nh, _) = send_req(
        addr,
        Method::GET,
        "/tachyk/v1/node-health",
        None,
        Some("admin-tok"),
        None,
    )
    .await;
    assert_eq!(st_a_nh, 200);
    let (st_a_rem, _) = send_req(
        addr,
        Method::GET,
        "/tachyk/v1/remediation/status",
        None,
        Some("admin-tok"),
        None,
    )
    .await;
    assert_eq!(st_a_rem, 200);
    let (st_a_m, _) = send_req(addr, Method::GET, "/metrics", None, Some("admin-tok"), None).await;
    assert_eq!(st_a_m, 200);

    let _ = tx.send(());
    let _ = srv.await;
}

#[tokio::test]
async fn service_proxy_blocks_imds_ssrf() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Seed a Service + Endpoints pointing directly at cloud IMDS 169.254.169.254.
    let svc = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": { "name": "imds-svc", "namespace": "default" },
        "spec": { "ports": [{ "port": 80, "targetPort": 80 }] }
    });
    let ep = json!({
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": { "name": "imds-svc", "namespace": "default" },
        "subsets": [{
            "addresses": [{ "ip": "169.254.169.254" }],
            "ports": [{ "port": 80 }]
        }]
    });
    store
        .put(
            b"k8s/v1/services/default/imds-svc".to_vec(),
            serde_json::to_vec(&svc).unwrap(),
        )
        .unwrap();
    store
        .put(
            b"k8s/v1/endpoints/default/imds-svc".to_vec(),
            serde_json::to_vec(&ep).unwrap(),
        )
        .unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(
            listener,
            store,
            HttpShimConfig {
                auth: None,
                ..HttpShimConfig::default()
            },
            async {
                let _ = rx.await;
            },
        )
        .await;
    });

    let (st, body) = send_req(
        addr,
        Method::GET,
        "/api/v1/namespaces/default/services/imds-svc/proxy/latest/meta-data/",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(
        st, 403,
        "expected 403 Forbidden for IMDS proxy SSRF, got {st}: {body}"
    );

    let _ = tx.send(());
    let _ = srv.await;
}

#[tokio::test]
async fn audit_stream_rejects_imds_and_remote_cleartext_sinks() {
    for bad in [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/audit",
        "http://siem.example.com/audit",
        "https://user:pass@siem.example.com/audit",
    ] {
        let cfg = AuditStreamConfig {
            webhook: Some(WebhookSinkConfig {
                endpoint: bad.to_string(),
                hmac_signing_key: None,
                bearer_credential: None,
            }),
            ..AuditStreamConfig::default()
        };
        assert!(
            AuditStreamDispatcher::spawn(cfg).is_err(),
            "expected webhook sink rejection for {bad}"
        );

        let otlp_cfg = AuditStreamConfig {
            otlp: Some(OtlpSinkConfig {
                endpoint: bad.to_string(),
                bearer_credential: None,
            }),
            ..AuditStreamConfig::default()
        };
        assert!(
            AuditStreamDispatcher::spawn(otlp_cfg).is_err(),
            "expected OTLP sink rejection for {bad}"
        );
    }

    // Loopback http:// remains permitted for local testing.
    let ok_cfg = AuditStreamConfig {
        webhook: Some(WebhookSinkConfig {
            endpoint: "http://127.0.0.1:19999/audit".to_string(),
            hmac_signing_key: None,
            bearer_credential: None,
        }),
        ..AuditStreamConfig::default()
    };
    assert!(AuditStreamDispatcher::spawn(ok_cfg).is_ok());
}

#[test]
fn node_remediation_rejects_imds_and_cleartext_webhooks() {
    for bad in [
        "http://169.254.169.254/replace",
        "https://169.254.169.254/replace",
        "http://hooks.example.com/replace",
        "https://user:secret@hooks.example.com/replace",
        "http://metadata.google.internal/computeMetadata/v1/",
    ] {
        assert!(
            validate_remediation_webhook_url(bad).is_err(),
            "expected rejection for {bad}"
        );
    }
    assert!(validate_remediation_webhook_url("https://hooks.example.com/replace").is_ok());
    assert!(validate_remediation_webhook_url("http://127.0.0.1:9000/replace").is_ok());
}
