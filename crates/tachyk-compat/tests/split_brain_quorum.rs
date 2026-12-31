use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tachyk_store::{Store, StoreConfig, StoreError, WriteReceipt, WriteReplicator};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

struct QuorumToggleReplicator {
    store: Arc<Store>,
    quorum: Arc<AtomicBool>,
}

impl WriteReplicator for QuorumToggleReplicator {
    fn put(&self, key: Bytes, value: Bytes) -> Result<WriteReceipt, StoreError> {
        if !self.quorum.load(Ordering::SeqCst) {
            return Err(StoreError::Replication("no quorum".to_string()));
        }
        self.store.put_local(key, value)
    }

    fn delete(&self, key: &[u8]) -> Result<Option<WriteReceipt>, StoreError> {
        if !self.quorum.load(Ordering::SeqCst) {
            return Err(StoreError::Replication("no quorum".to_string()));
        }
        self.store.delete_local(key)
    }
}

async fn http_json(
    addr: std::net::SocketAddr,
    method: Method,
    path: &str,
    content_type: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string())
        .header("content-type", content_type)
        .body(Full::new(Bytes::from(bytes)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn k8s_http_shim_rejects_mutations_with_503_when_quorum_lost() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let quorum = Arc::new(AtomicBool::new(true));
    assert!(
        store
            .set_replicator(Arc::new(QuorumToggleReplicator {
                store: Arc::clone(&store),
                quorum: Arc::clone(&quorum),
            }))
            .is_ok()
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener(listener, Arc::clone(&store), async {
            let _ = rx.await;
        })
        .await;
    });

    // 1. With quorum healthy, POST creates the baseline ConfigMap.
    let baseline = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "cm-baseline" },
        "data": { "v": "1" }
    });
    let (st, _) = http_json(
        addr,
        Method::POST,
        "/api/v1/namespaces/default/configmaps",
        "application/json",
        Some(baseline),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 2. Partition / lose Raft quorum.
    quorum.store(false, Ordering::SeqCst);

    // POST on isolated minority must return 503 ServiceUnavailable and never persist.
    let illegal = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "zdl-split-brain-illegal" },
        "data": { "illegal": "true" }
    });
    let (st, body) = http_json(
        addr,
        Method::POST,
        "/api/v1/namespaces/default/configmaps",
        "application/json",
        Some(illegal),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["reason"], "ServiceUnavailable");

    let (st, _) = http_json(
        addr,
        Method::GET,
        "/api/v1/namespaces/default/configmaps/zdl-split-brain-illegal",
        "application/json",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // PUT on isolated minority must return 503 and leave baseline unchanged.
    let updated = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "cm-baseline" },
        "data": { "v": "2-illegal" }
    });
    let (st, body) = http_json(
        addr,
        Method::PUT,
        "/api/v1/namespaces/default/configmaps/cm-baseline",
        "application/json",
        Some(updated),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["reason"], "ServiceUnavailable");

    // PATCH on isolated minority must return 503 and leave baseline unchanged.
    let (st, body) = http_json(
        addr,
        Method::PATCH,
        "/api/v1/namespaces/default/configmaps/cm-baseline",
        "application/merge-patch+json",
        Some(json!({ "data": { "v": "3-illegal" } })),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["reason"], "ServiceUnavailable");

    // DELETE on isolated minority must return 503 and keep baseline intact.
    let (st, body) = http_json(
        addr,
        Method::DELETE,
        "/api/v1/namespaces/default/configmaps/cm-baseline",
        "application/json",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["reason"], "ServiceUnavailable");

    // Verify baseline is completely unmodified.
    let (st, got) = http_json(
        addr,
        Method::GET,
        "/api/v1/namespaces/default/configmaps/cm-baseline",
        "application/json",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got["data"]["v"], "1");

    // 3. Restore quorum and confirm writes succeed again.
    quorum.store(true, Ordering::SeqCst);
    let recovered = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "cm-after-heal" },
        "data": { "ok": "true" }
    });
    let (st, _) = http_json(
        addr,
        Method::POST,
        "/api/v1/namespaces/default/configmaps",
        "application/json",
        Some(recovered),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let _ = tx.send(());
    let _ = srv.await;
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
