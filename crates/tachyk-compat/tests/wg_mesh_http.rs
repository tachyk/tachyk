use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tachyk_compat::http_shim::{
    HttpAuthConfig, HttpShimConfig, serve_k8s_http_on_listener_with_config,
};
use tachyk_net::wg_mesh::{WgKeyPair, WgMeshRegistry, WgPeerSetResponse};
use tachyk_security::RbacEngine;
use tachyk_store::{Store, StoreConfig};
use tokio::net::{TcpListener, TcpStream};

async fn send_http(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Value>,
    bearer: Option<&str>,
) -> (u16, String) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let bytes = body
        .map(|v| Bytes::from(serde_json::to_vec(&v).unwrap()))
        .unwrap_or_default();
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string())
        .header("content-type", "application/json");
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = builder.body(Full::new(bytes)).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let out = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&out).into_owned())
}

#[tokio::test]
async fn wg_mesh_http_api_is_disabled_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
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

    let (st, _body) = send_http(addr, Method::GET, "/tachyk/v1/wg-mesh/peers", None, None).await;
    assert_eq!(st, 404);

    let (st_m, metrics) = send_http(addr, Method::GET, "/metrics", None, None).await;
    assert_eq!(st_m, 200);
    assert!(metrics.contains("tachyk_wg_mesh_enabled 0"));

    let _ = tx.send(());
    let _ = srv.await;
}

#[tokio::test]
async fn wg_mesh_http_registration_discovery_rotation_and_rbac() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let relay_ep: SocketAddr = "203.0.113.5:51821".parse().unwrap();
    let registry = WgMeshRegistry::new(Some(relay_ep));
    let mut tokens = HashMap::new();
    tokens.insert("admin-tok".to_string(), "admin".to_string());
    let cfg = HttpShimConfig {
        auth: Some(HttpAuthConfig {
            rbac: RbacEngine::with_default_roles(),
            trust_remote_user: false,
            bearer_tokens: tokens,
            oidc: None,
        }),
        wg_mesh: Some(registry),
        ..HttpShimConfig::default()
    };

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async {
            let _ = rx.await;
        })
        .await;
    });

    // Unauthenticated request must be rejected with 401.
    let (st_unauth, _) = send_http(addr, Method::GET, "/tachyk/v1/wg-mesh/peers", None, None).await;
    assert_eq!(st_unauth, 401);

    let kp_a = WgKeyPair::generate().unwrap();
    let kp_b = WgKeyPair::generate().unwrap();

    // Register node-a and node-b with admin token.
    let (st1, body1) = send_http(
        addr,
        Method::POST,
        "/tachyk/v1/wg-mesh/peers",
        Some(json!({
            "node_name": "node-a",
            "public_key": kp_a.public_key_base64(),
            "endpoint": "10.0.1.1:51820",
            "pod_cidr": "10.244.1.0/24",
            "nat_behind": false
        })),
        Some("admin-tok"),
    )
    .await;
    assert_eq!(st1, 200, "body1={body1}");
    let resp1: WgPeerSetResponse = serde_json::from_str(&body1).unwrap();
    assert_eq!(resp1.peers.len(), 1);
    assert_eq!(resp1.relay_endpoint, Some(relay_ep));

    let (st2, _) = send_http(
        addr,
        Method::POST,
        "/tachyk/v1/wg-mesh/peers",
        Some(json!({
            "node_name": "node-b",
            "public_key": kp_b.public_key_base64(),
            "endpoint": "10.0.1.2:51820",
            "pod_cidr": "10.244.2.0/24",
            "nat_behind": true
        })),
        Some("admin-tok"),
    )
    .await;
    assert_eq!(st2, 200);

    // Exclude self when discovering peers.
    let (st_list, body_list) = send_http(
        addr,
        Method::GET,
        "/tachyk/v1/wg-mesh/peers?exclude=node-a",
        None,
        Some("admin-tok"),
    )
    .await;
    assert_eq!(st_list, 200);
    let list: WgPeerSetResponse = serde_json::from_str(&body_list).unwrap();
    assert_eq!(list.peers.len(), 1);
    assert_eq!(list.peers[0].node_name, "node-b");

    // Wrong public key on endpoint update must return 403.
    let (st_bad, _) = send_http(
        addr,
        Method::PATCH,
        "/tachyk/v1/wg-mesh/peers/node-a/endpoint",
        Some(json!({
            "node_name": "node-a",
            "public_key": kp_b.public_key_base64(),
            "endpoint": "198.51.100.9:51820"
        })),
        Some("admin-tok"),
    )
    .await;
    assert_eq!(st_bad, 403);

    // Valid endpoint rotation succeeds.
    let (st_upd, body_upd) = send_http(
        addr,
        Method::PATCH,
        "/tachyk/v1/wg-mesh/peers/node-a/endpoint",
        Some(json!({
            "node_name": "node-a",
            "public_key": kp_a.public_key_base64(),
            "endpoint": "198.51.100.9:51820"
        })),
        Some("admin-tok"),
    )
    .await;
    assert_eq!(st_upd, 200, "body_upd={body_upd}");
    let upd: WgPeerSetResponse = serde_json::from_str(&body_upd).unwrap();
    let peer_a = upd.peers.iter().find(|p| p.node_name == "node-a").unwrap();
    assert_eq!(peer_a.endpoint, "198.51.100.9:51820".parse().unwrap());

    // Prometheus metrics require authentication when API auth is enabled.
    let (st_m_unauth, _) = send_http(addr, Method::GET, "/metrics", None, None).await;
    assert_eq!(st_m_unauth, 401);
    let (st_m, metrics) = send_http(addr, Method::GET, "/metrics", None, Some("admin-tok")).await;
    assert_eq!(st_m, 200);
    assert!(metrics.contains("tachyk_wg_mesh_enabled 1"));
    assert!(metrics.contains("tachyk_wg_mesh_peers 2"));
    assert!(metrics.contains("tachyk_wg_mesh_key_exchanges_total 2"));
    assert!(metrics.contains("tachyk_wg_mesh_endpoint_updates_total 1"));

    // Delete peer node-b.
    let (st_del, _) = send_http(
        addr,
        Method::DELETE,
        "/tachyk/v1/wg-mesh/peers/node-b",
        None,
        Some("admin-tok"),
    )
    .await;
    assert_eq!(st_del, 200);

    let _ = tx.send(());
    let _ = srv.await;
}
