use bytes::Bytes;
use std::sync::Arc;
use tachyk_api::protocol::{FRAME_HEADER_LEN, MAX_FRAME_LEN, Opcode, read_frame};
use tachyk_api::{Client, Endpoint, Server};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// Verifies concurrent multi-client load over both TCP and UDS.
#[tokio::test]
async fn api_hardening_concurrent_multi_client_tcp_and_uds() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());

    let tcp_srv = Server::bind(&Endpoint::parse("127.0.0.1:0").unwrap(), Arc::clone(&store))
        .await
        .unwrap();
    let tcp_ep = tcp_srv.local_endpoint().unwrap();

    let uds_path = dir.path().join("concurrent.sock");
    let uds_srv = Server::bind(&Endpoint::Unix(uds_path), Arc::clone(&store))
        .await
        .unwrap();
    let uds_ep = uds_srv.local_endpoint().unwrap();

    let (tx1, rx1) = oneshot::channel::<()>();
    let (tx2, rx2) = oneshot::channel::<()>();
    let h1 = tokio::spawn(async move {
        tcp_srv
            .serve(async {
                let _ = rx1.await;
            })
            .await
            .unwrap();
    });
    let h2 = tokio::spawn(async move {
        uds_srv
            .serve(async {
                let _ = rx2.await;
            })
            .await
            .unwrap();
    });

    let mut tasks = Vec::new();
    for cid in 0..8usize {
        let ep = if cid % 2 == 0 {
            tcp_ep.clone()
        } else {
            uds_ep.clone()
        };
        tasks.push(tokio::spawn(async move {
            let mut cli = Client::connect(&ep).await.unwrap();
            for i in 0..100usize {
                let k = format!("c{cid}/k{i:03}");
                let v = format!("v{cid}-{i}");
                cli.put(k.as_bytes(), v.as_bytes(), i % 10 == 0)
                    .await
                    .unwrap();
                let got = cli.get(k.as_bytes()).await.unwrap().unwrap();
                assert_eq!(got.value, Bytes::from(v));
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    let mut check = Client::connect(&uds_ep).await.unwrap();
    let st = check.status().await.unwrap();
    assert_eq!(st.live_keys, 800);

    let _ = tx1.send(());
    let _ = tx2.send(());
    h1.await.unwrap();
    h2.await.unwrap();
}

/// Verifies abrupt client disconnects mid-frame and mid-watch, plus oversized/malformed frames.
#[tokio::test]
async fn api_hardening_malformed_oversized_and_abrupt_disconnects() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let server = Server::bind(&Endpoint::parse("127.0.0.1:0").unwrap(), store)
        .await
        .unwrap();
    let ep = server.local_endpoint().unwrap();
    let Endpoint::Tcp(addr) = ep else {
        panic!("expected tcp");
    };

    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        server
            .serve(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    // 1. Abrupt disconnect mid-header (only 5 bytes sent)
    {
        let mut raw = TcpStream::connect(addr).await.unwrap();
        raw.write_all(&[0x10, 0x00, 0x00, 0x00, 0x02])
            .await
            .unwrap();
        drop(raw);
    }

    // 2. Oversized frame (> MAX_FRAME_LEN) must be rejected with Opcode::Error, not OOM/crash
    {
        let mut raw = TcpStream::connect(addr).await.unwrap();
        let huge_len = (MAX_FRAME_LEN as u32) + 1024;
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        hdr[0..4].copy_from_slice(&huge_len.to_le_bytes());
        hdr[4] = Opcode::Put as u8;
        raw.write_all(&hdr).await.unwrap();
        let resp = read_frame(&mut raw).await.unwrap();
        assert_eq!(resp.opcode, Opcode::Error);
    }

    // 3. Invalid opcode must be rejected with Opcode::Error
    {
        let mut raw = TcpStream::connect(addr).await.unwrap();
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        hdr[4] = 0x77; // invalid opcode
        raw.write_all(&hdr).await.unwrap();
        let resp = read_frame(&mut raw).await.unwrap();
        assert_eq!(resp.opcode, Opcode::Error);
    }

    // 4. Abrupt disconnect mid-watch
    {
        let wcli = Client::connect(&ep).await.unwrap();
        let _watch = wcli.watch(b"x/").await.unwrap();
        drop(_watch);
    }

    // 5. Server must remain 100% healthy for subsequent clients
    let mut healthy = Client::connect(&ep).await.unwrap();
    healthy.ping().await.unwrap();
    healthy.put(b"x/after", b"alive", true).await.unwrap();
    assert_eq!(
        healthy.get(b"x/after").await.unwrap().unwrap().value,
        Bytes::from_static(b"alive")
    );

    let _ = tx.send(());
    srv.await.unwrap();
}

/// Verifies SO_REUSEPORT multi-listener TCP binding on an explicit port and portable
/// kernel capability probing without panics.
#[tokio::test]
async fn api_hardening_reuseport_multi_listener_and_kernel_probe() {
    let caps = tachyk_api::probe_and_apply_process_tuning(false);
    assert!(caps.cpu_count >= 1);

    // Pick a free ephemeral port first, release it, then bind with explicit port to exercise SO_REUSEPORT multi-listener
    let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let explicit_addr = probe_listener.local_addr().unwrap();
    drop(probe_listener);

    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let server = Server::bind(&Endpoint::Tcp(explicit_addr), store)
        .await
        .unwrap();
    let ep = server.local_endpoint().unwrap();

    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        server
            .serve(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    let mut tasks = Vec::new();
    for cid in 0..6usize {
        let ep_c = ep.clone();
        tasks.push(tokio::spawn(async move {
            let mut cli = Client::connect(&ep_c).await.unwrap();
            for i in 0..50usize {
                let k = format!("rp/c{cid}/k{i:03}");
                cli.put(k.as_bytes(), b"ok", i % 10 == 0).await.unwrap();
                let got = cli.get(k.as_bytes()).await.unwrap().unwrap();
                assert_eq!(got.value, Bytes::from_static(b"ok"));
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    let _ = tx.send(());
    srv.await.unwrap();
}
