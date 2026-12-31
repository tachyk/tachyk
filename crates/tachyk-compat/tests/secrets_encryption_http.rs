use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use tachyk_security::{
    CipherSuite, DEFAULT_SECRETS_PREFIX, LocalKekProvider, SecretKeyBytes, SecretsEncryptor,
};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::net::TcpStream;

fn dir_contains_bytes(dir: &Path, needle: &[u8]) -> bool {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let data = fs::read(&path).unwrap();
            if data.windows(needle.len()).any(|w| w == needle) {
                return true;
            }
        }
    }
    false
}

async fn http_req(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).to_string();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    (status, body_part.to_string())
}

#[tokio::test]
async fn k8s_http_secret_roundtrip_has_zero_plaintext_on_disk() {
    let dir = TempDir::new().unwrap();
    let provider = Arc::new(
        LocalKekProvider::new(
            "key-v1",
            SecretKeyBytes::new([0x9A; 32]),
            CipherSuite::Aes256Gcm,
        )
        .unwrap(),
    );
    let encryptor = Arc::new(
        SecretsEncryptor::new(
            vec![provider],
            CipherSuite::Aes256Gcm,
            vec![DEFAULT_SECRETS_PREFIX.to_string()],
            false,
        )
        .unwrap(),
    );

    let store = Arc::new(
        Store::open(
            dir.path(),
            StoreConfig {
                secrets_encryptor: Some(encryptor),
                ..StoreConfig::default()
            },
        )
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let store_bg = Arc::clone(&store);
    let handle = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener(listener, store_bg, async {
            let _ = rx.await;
        })
        .await;
    });

    // POST Secret via Kubernetes HTTP API
    let secret_body = r#"{"apiVersion":"v1","kind":"Secret","metadata":{"name":"app-creds"},"type":"Opaque","data":{"api_key":"U1VQRVJfU0VDUkVUX0FQSV9LRVlfNDI="}}"#;
    let (status, created) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/secrets",
        Some(secret_body),
    )
    .await;
    assert_eq!(status, 201, "POST secret failed: {created}");
    assert!(created.contains("U1VQRVJfU0VDUkVUX0FQSV9LRVlfNDI="));

    store.flush().unwrap();

    // Verify ZERO plaintext bytes exist anywhere on disk in WAL/store.
    assert!(
        !dir_contains_bytes(dir.path(), b"U1VQRVJfU0VDUkVUX0FQSV9LRVlfNDI="),
        "WAL/store on disk must not contain plaintext Secret data"
    );
    assert!(
        !dir_contains_bytes(dir.path(), b"api_key"),
        "WAL/store on disk must not contain plaintext Secret field keys"
    );

    // Verify GET returns identical Secret via Kubernetes API.
    let (status, fetched) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/secrets/app-creds",
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(fetched.contains("U1VQRVJfU0VDUkVUX0FQSV9LRVlfNDI="));

    // Verify LIST returns identical Secret via Kubernetes API.
    let (status, listed) = http_req(addr, "GET", "/api/v1/namespaces/default/secrets", None).await;
    assert_eq!(status, 200);
    assert!(listed.contains("U1VQRVJfU0VDUkVUX0FQSV9LRVlfNDI="));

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
