use std::sync::Arc;
use std::time::Duration;
use tachyk_api::{
    Client, Endpoint, IoUringNetConfig, IoUringNetMode, IoUringNetReactor, Server,
    io_uring_net_metrics, probe_io_uring_net,
};
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_on_listener_with_config};
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn api_server_watch_fanout_over_io_uring_net() {
    let probe = probe_io_uring_net();
    if !probe.supported {
        eprintln!("skipping live io_uring_net API test: {}", probe.reason);
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let (reactor, _) = IoUringNetReactor::start(
        IoUringNetMode::On,
        IoUringNetConfig {
            ring_entries: 512,
            buf_ring_entries: 128,
            buf_size: 4096,
            shards: 1,
            high_water_bytes: 128 * 1024,
            low_water_bytes: 32 * 1024,
        },
    );
    let reactor = reactor.expect("reactor should start on supported Linux kernel");

    let ep = Endpoint::parse("127.0.0.1:0").unwrap();
    let server = Server::bind(&ep, Arc::clone(&store))
        .await
        .unwrap()
        .with_io_uring_net(Some(Arc::clone(&reactor)));
    let bound = server.local_endpoint().unwrap();

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let _ = server
            .serve(async {
                let _ = stop_rx.await;
            })
            .await;
    });

    let before = io_uring_net_metrics();

    // Open 32 concurrent binary watch clients over TCP -> io_uring receive reactor.
    const WATCHERS: usize = 32;
    let mut watcher_tasks = Vec::with_capacity(WATCHERS);
    for _ in 0..WATCHERS {
        let ep_clone = bound.clone();
        watcher_tasks.push(tokio::spawn(async move {
            let client = Client::connect(&ep_clone).await.unwrap();
            let mut stream = client.watch(b"/bench/").await.unwrap();
            let ev = tokio::time::timeout(Duration::from_secs(5), stream.recv())
                .await
                .expect("watch event timeout")
                .expect("watch stream error");
            assert_eq!(ev.key.as_ref(), b"/bench/key-1");
            assert_eq!(ev.value.as_deref(), Some(&b"hello-uring"[..]));
        }));
    }

    // Give watchers a moment to register.
    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut writer = Client::connect(&bound).await.unwrap();
    writer
        .put(b"/bench/key-1", b"hello-uring", false)
        .await
        .unwrap();
    let got = writer.get(b"/bench/key-1").await.unwrap().unwrap();
    assert_eq!(got.value.as_ref(), b"hello-uring");

    for t in watcher_tasks {
        t.await.unwrap();
    }

    let after = io_uring_net_metrics();
    assert!(after.active);
    assert!(
        after.connections_total > before.connections_total + (WATCHERS as u64),
        "expected io_uring_net connections_total to advance"
    );
    assert!(
        after.recv_cqes_total > before.recv_cqes_total,
        "expected io_uring_net recv_cqes_total to advance"
    );
    assert!(
        after.buf_recycled_total > before.buf_recycled_total,
        "expected io_uring_net buf_recycled_total to advance"
    );

    let _ = stop_tx.send(());
    let _ = srv_task.await;
    reactor.shutdown();
}

#[tokio::test]
async fn k8s_http_shim_serves_requests_and_exposes_io_uring_net_metrics() {
    let probe = probe_io_uring_net();
    if !probe.supported {
        eprintln!(
            "skipping live io_uring_net HTTP shim test: {}",
            probe.reason
        );
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let (reactor, _) = IoUringNetReactor::start(
        IoUringNetMode::On,
        IoUringNetConfig {
            ring_entries: 256,
            buf_ring_entries: 64,
            buf_size: 4096,
            shards: 1,
            high_water_bytes: 128 * 1024,
            low_water_bytes: 32 * 1024,
        },
    );
    let reactor = reactor.expect("reactor start");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = HttpShimConfig {
        io_uring_net: Some(Arc::clone(&reactor)),
        auth: None,
        ..HttpShimConfig::default()
    };

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let shim_task = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async {
            let _ = stop_rx.await;
        })
        .await;
    });

    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();

    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "unexpected status: {}",
        &resp[..resp.len().min(120)]
    );
    assert!(resp.contains("tachyk_io_uring_net_active 1"));
    assert!(resp.contains("tachyk_io_uring_net_connections_total "));
    assert!(resp.contains("tachyk_io_uring_net_recv_cqes_total "));
    assert!(resp.contains("tachyk_io_uring_net_buf_recycled_total "));

    let _ = stop_tx.send(());
    let _ = shim_task.await;
    reactor.shutdown();
}

/// Pure-Rust A/B benchmark driver for live dedicated-CPU server measurement.
/// Connects to a running `tachyk serve` binary (`TACHYK_BENCH_ADDR`) so server CPU,
/// syscalls/s, and VmRSS are measured cleanly in isolation.
///
/// Env vars:
/// - `TACHYK_BENCH_ADDR`: TCP endpoint of `tachyk serve` (e.g. `127.0.0.1:7443`)
/// - `TACHYK_BENCH_WATCHERS`: number of concurrent watch clients (default: 1000)
/// - `TACHYK_BENCH_EVENTS`: number of PUT updates broadcast to all watchers (default: 100)
/// - `TACHYK_BENCH_PING_CLIENTS`: concurrent clients sending continuous PING/GET requests (default: 200)
#[ignore]
#[tokio::test(flavor = "multi_thread")]
async fn io_uring_net_watch_fanout_ab_driver() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Instant;

    let addr = std::env::var("TACHYK_BENCH_ADDR").unwrap_or_else(|_| "127.0.0.1:7443".to_string());
    let watchers: usize = std::env::var("TACHYK_BENCH_WATCHERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);
    let events: usize = std::env::var("TACHYK_BENCH_EVENTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let ping_clients: usize = std::env::var("TACHYK_BENCH_PING_CLIENTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);

    let ep = Endpoint::parse(&addr).expect("valid TACHYK_BENCH_ADDR");
    let connected = Arc::new(AtomicU64::new(0));
    let delivered = Arc::new(AtomicU64::new(0));
    let stop_pings = Arc::new(AtomicBool::new(false));
    let ping_ops = Arc::new(AtomicU64::new(0));

    // Shared start instant for event timestamps encoded in value payload (8-byte LE nanos).
    let epoch = Instant::now();
    let lat_samples = Arc::new(tokio::sync::Mutex::new(Vec::<u64>::with_capacity(
        watchers.min(256) * events,
    )));

    let mut watch_handles = Vec::with_capacity(watchers);
    for idx in 0..watchers {
        let ep_c = ep.clone();
        let conn_c = Arc::clone(&connected);
        let deliv_c = Arc::clone(&delivered);
        let lat_c = Arc::clone(&lat_samples);
        let sample_this = idx < 256;
        watch_handles.push(tokio::spawn(async move {
            let client = Client::connect(&ep_c).await.expect("watcher connect");
            let mut stream = client.watch(b"/ab/").await.expect("watcher subscribe");
            conn_c.fetch_add(1, Ordering::Relaxed);
            let mut local_lats = if sample_this {
                Vec::with_capacity(events)
            } else {
                Vec::new()
            };
            for _ in 0..events {
                let ev = tokio::time::timeout(Duration::from_secs(30), stream.recv())
                    .await
                    .expect("watch recv timeout")
                    .expect("watch recv err");
                let now_ns = epoch.elapsed().as_nanos() as u64;
                if sample_this
                    && let Some(val) = ev.value.as_ref()
                    && val.len() >= 8
                {
                    let sent_ns = u64::from_le_bytes(val[..8].try_into().unwrap());
                    local_lats.push(now_ns.saturating_sub(sent_ns) / 1000); // microseconds
                }
                deliv_c.fetch_add(1, Ordering::Relaxed);
            }
            if sample_this {
                lat_c.lock().await.extend_from_slice(&local_lats);
            }
        }));
    }

    // Wait for all watchers to subscribe.
    let wait_start = Instant::now();
    while (connected.load(Ordering::Relaxed) as usize) < watchers {
        assert!(
            wait_start.elapsed() < Duration::from_secs(60),
            "timed out waiting for watchers ({}/{})",
            connected.load(Ordering::Relaxed),
            watchers
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Spawn concurrent receive-heavy PING/GET clients to exercise the server receive path
    // concurrently with watch fan-out.
    let mut ping_handles = Vec::with_capacity(ping_clients);
    for _ in 0..ping_clients {
        let ep_c = ep.clone();
        let stop_c = Arc::clone(&stop_pings);
        let ops_c = Arc::clone(&ping_ops);
        ping_handles.push(tokio::spawn(async move {
            let mut client = Client::connect(&ep_c).await.expect("ping client connect");
            while !stop_c.load(Ordering::Relaxed) {
                if client.ping().await.is_ok() {
                    ops_c.fetch_add(1, Ordering::Relaxed);
                } else {
                    break;
                }
            }
        }));
    }

    let bench_start = Instant::now();
    let mut writer = Client::connect(&ep).await.expect("writer connect");
    for i in 0..events {
        let mut val = vec![0u8; 64];
        let ts = epoch.elapsed().as_nanos() as u64;
        val[..8].copy_from_slice(&ts.to_le_bytes());
        let key = format!("/ab/ev-{i:06}");
        writer.put(key.as_bytes(), &val, false).await.expect("put");
        // Small spacing so fan-out waves don't collapse into one batch.
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    for h in watch_handles {
        h.await.expect("watcher task");
    }
    let elapsed = bench_start.elapsed();
    stop_pings.store(true, Ordering::Relaxed);
    for h in ping_handles {
        let _ = h.await;
    }

    let mut lats = lat_samples.lock().await;
    lats.sort_unstable();
    let pct = |p: f64| -> u64 {
        if lats.is_empty() {
            return 0;
        }
        let idx = ((lats.len() as f64) * p).min((lats.len() - 1) as f64) as usize;
        lats[idx]
    };

    let total_events = delivered.load(Ordering::Relaxed);
    let total_pings = ping_ops.load(Ordering::Relaxed);
    let secs = elapsed.as_secs_f64();
    println!(
        "BENCH_RESULT watchers={watchers} events={events} ping_clients={ping_clients} delivered={total_events} elapsed_s={secs:.3} events_per_sec={:.1} pings={total_pings} pings_per_sec={:.1} p50_us={} p95_us={} p99_us={}",
        (total_events as f64) / secs,
        (total_pings as f64) / secs,
        pct(0.50),
        pct(0.95),
        pct(0.99),
    );
}
