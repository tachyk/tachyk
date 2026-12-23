use serde_json::json;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use tachyk_store::Store;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>tachyk — Cluster Dashboard</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; background: #0b1120; color: #e2e8f0; }
    h1 { margin: 0 0 12px; font-size: 1.5rem; color: #38bdf8; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }
    .k { font-size: 0.78rem; color: #94a3b8; text-transform: uppercase; }
    .v { font-size: 1.4rem; font-weight: 700; margin-top: 4px; }
    pre { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; overflow: auto; }
  </style>
</head>
<body>
  <h1>tachyk Live Cluster Dashboard</h1>
  <div class="grid" id="metrics"></div>
  <pre id="cluster">Loading...</pre>
  <script>
    async function refresh() {
      const [m, c] = await Promise.all([
        fetch('/api/metrics').then(r => r.json()),
        fetch('/api/cluster').then(r => r.json()),
      ]);
      document.getElementById('metrics').innerHTML = [
        ['Live Keys', m.live_keys],
        ['Revision', m.revision],
        ['Durable Rev', m.durable_revision],
        ['WAL Bytes', m.wal_bytes],
        ['Nodes', c.counts.nodes],
        ['Pods', c.counts.pods],
        ['Services', c.counts.services],
      ].map(([k, v]) => '<div class="card"><div class="k">' + k + '</div><div class="v">' + v + '</div></div>').join('');
      document.getElementById('cluster').textContent = JSON.stringify(c, null, 2);
    }
    refresh();
    setInterval(refresh, 2000);
  </script>
</body>
</html>
"#;

/// Starts the embedded live web dashboard HTTP server.
pub async fn serve_dashboard<F>(
    bind_addr: SocketAddr,
    store: Arc<Store>,
    cluster_mode: String,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let listener = TcpListener::bind(bind_addr).await?;
    serve_dashboard_on_listener(listener, store, cluster_mode, shutdown).await
}

pub async fn serve_dashboard_on_listener<F>(
    listener: TcpListener,
    store: Arc<Store>,
    cluster_mode: String,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            res = listener.accept() => {
                if let Ok((stream, _)) = res {
                    let st = Arc::clone(&store);
                    let cm = cluster_mode.clone();
                    tokio::spawn(async move {
                        let _ = handle_dash_conn(stream, st, cm).await;
                    });
                }
            }
        }
    }
    Ok(())
}

async fn write_resp(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {code} {reason}
Content-Type: {content_type}
Content-Length: {}
Connection: close

",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn handle_dash_conn(
    stream: TcpStream,
    store: Arc<Store>,
    cluster_mode: String,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Ok(());
    }
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/");
    let mut stream = reader.into_inner();

    match path {
        "/" | "/index.html" => {
            write_resp(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                DASHBOARD_HTML.as_bytes(),
            )
            .await
        }
        "/api/metrics" => {
            let st = store.status();
            let body = serde_json::to_vec(&json!({
                "live_keys": st.live_keys,
                "revision": st.revision,
                "durable_revision": st.durable_revision,
                "wal_bytes": st.wal_bytes,
                "wal_backend": format!("{}", store.wal_runtime().backend)
            }))
            .unwrap_or_default();
            write_resp(&mut stream, 200, "OK", "application/json", &body).await
        }
        "/api/cluster" => {
            let nodes = store.list_prefix(b"nodes/");
            let pods = store.list_prefix(b"pods/");
            let services = store.list_prefix(b"services/");
            let deployments = store.list_prefix(b"deployments/");
            let body = serde_json::to_vec(&json!({
                "mode": cluster_mode,
                "counts": {
                    "nodes": nodes.len(),
                    "pods": pods.len(),
                    "services": services.len(),
                    "deployments": deployments.len()
                },
                "node_keys": nodes.iter().map(|e| String::from_utf8_lossy(&e.key).into_owned()).collect::<Vec<_>>(),
                "pod_keys": pods.iter().take(100).map(|e| String::from_utf8_lossy(&e.key).into_owned()).collect::<Vec<_>>()
            }))
            .unwrap_or_default();
            write_resp(&mut stream, 200, "OK", "application/json", &body).await
        }
        _ => write_resp(&mut stream, 404, "Not Found", "text/plain", b"not found").await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tachyk_store::StoreConfig;
    use tempfile::TempDir;
    use tokio::io::AsyncReadExt;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn dashboard_serves_html_metrics_and_cluster_json() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        store.put(b"nodes/n1".to_vec(), b"ready".to_vec()).unwrap();
        store
            .put(b"pods/default/p1".to_vec(), b"run".to_vec())
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ =
                serve_dashboard_on_listener(listener, store, "single-node".to_string(), async {
                    let _ = rx.await;
                })
                .await;
        });

        for (path, needle) in [
            ("/", "tachyk Live Cluster Dashboard"),
            ("/api/metrics", r#""live_keys":2"#),
            ("/api/cluster", r#""nodes":1"#),
        ] {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(
                format!(
                    "GET {path} HTTP/1.1
Host: localhost

"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(
                resp.contains("200 OK"),
                "unexpected response for {path}: {resp}"
            );
            assert!(resp.contains(needle), "missing '{needle}' in {resp}");
        }

        let _ = tx.send(());
        let _ = srv.await;
    }
}
