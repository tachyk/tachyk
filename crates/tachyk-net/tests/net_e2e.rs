use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::{Client, Endpoint, Server};
use tachyk_net::{
    DNS_TYPE_A, DNS_TYPE_SRV, DnsServer, EndpointRegistry, L4ProxyServer, LbPolicy,
    NetCapabilities, Service, build_dns_query, run_registry_sync,
};
use tachyk_scheduler::{Pod, PodPhase, now_ns};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;

async fn start_api_server(
    watch_capacity: usize,
) -> (
    TempDir,
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(
        Store::open(
            dir.path(),
            StoreConfig {
                watch_capacity,
                keep_history: false,
                ..StoreConfig::default()
            },
        )
        .unwrap(),
    );
    let sock = dir.path().join("net-api.sock");
    let ep = Endpoint::Unix(sock);
    let server = Server::bind(&ep, store).await.unwrap();
    let bound = server.local_endpoint().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let h = tokio::spawn(async move {
        server
            .serve(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (dir, bound, tx, h)
}

async fn wait_for_endpoint_count(
    reg: &EndpointRegistry,
    ns: &str,
    name: &str,
    want: usize,
    timeout: Duration,
) {
    let mut gen_rx = reg.subscribe_generation();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let count = reg
            .snapshot()
            .get_service(ns, name)
            .map_or(0, |s| s.endpoints.len());
        if count == want {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {ns}/{name} endpoints={want} (got {count})"
        );
        let _ = tokio::time::timeout(Duration::from_millis(50), gen_rx.changed()).await;
    }
}

#[test]
fn net_capability_probe_runs_cleanly_without_panicking() {
    let caps = NetCapabilities::probe();
    assert!(!caps.active_dataplane.is_empty());
}

#[tokio::test]
async fn net_e2e_selector_matching_and_pod_lifecycle_convergence() {
    let (_dir, ep, stop_srv, srv_h) = start_api_server(4096).await;
    let reg = EndpointRegistry::new();
    let (stop_sync, rx_sync) = oneshot::channel::<()>();
    let sync_h = tokio::spawn(run_registry_sync(ep.clone(), Arc::clone(&reg), async {
        let _ = rx_sync.await;
    }));

    let mut cli = Client::connect(&ep).await.unwrap();
    let mut sel = BTreeMap::new();
    sel.insert("app".to_string(), "api".to_string());
    let svc = Service {
        namespace: "default".to_string(),
        name: "api".to_string(),
        cluster_ip: Ipv4Addr::new(10, 96, 1, 1),
        port: 80,
        target_port: 8080,
        selector: sel.clone(),
        lb_policy: LbPolicy::RoundRobin,
    };
    cli.put(svc.key().as_bytes(), &svc.encode(), false)
        .await
        .unwrap();

    // 1. Pending pod -> MUST NOT appear in endpoints
    let mut pod = Pod {
        namespace: "default".to_string(),
        name: "api-1".to_string(),
        phase: PodPhase::Pending,
        created_at_ns: now_ns(),
        labels: sel,
        pod_ip: Some("10.244.0.10".to_string()),
        pod_port: Some(8080),
        ..Pod::default()
    };
    cli.put(pod.key().as_bytes(), &pod.encode(), false)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        reg.snapshot()
            .get_service("default", "api")
            .unwrap()
            .endpoints
            .len(),
        0
    );

    // 2. Transition -> Running: must converge immediately
    pod.phase = PodPhase::Running;
    cli.put(pod.key().as_bytes(), &pod.encode(), false)
        .await
        .unwrap();
    wait_for_endpoint_count(&reg, "default", "api", 1, Duration::from_secs(2)).await;

    // 3. Transition -> Failed: must be removed immediately
    pod.phase = PodPhase::Failed;
    cli.put(pod.key().as_bytes(), &pod.encode(), false)
        .await
        .unwrap();
    wait_for_endpoint_count(&reg, "default", "api", 0, Duration::from_secs(2)).await;

    // 4. Back to Running then Deleted -> removed cleanly
    pod.phase = PodPhase::Running;
    cli.put(pod.key().as_bytes(), &pod.encode(), false)
        .await
        .unwrap();
    wait_for_endpoint_count(&reg, "default", "api", 1, Duration::from_secs(2)).await;
    cli.delete(pod.key().as_bytes(), false).await.unwrap();
    wait_for_endpoint_count(&reg, "default", "api", 0, Duration::from_secs(2)).await;

    let _ = stop_sync.send(());
    sync_h.await.unwrap();
    let _ = stop_srv.send(());
    srv_h.await.unwrap();
}

#[tokio::test]
async fn net_e2e_dns_a_srv_nxdomain_malformed_and_concurrent_burst() {
    let reg = EndpointRegistry::new();
    let mut sel = BTreeMap::new();
    sel.insert("app".to_string(), "db".to_string());
    let svc = Service {
        namespace: "prod".to_string(),
        name: "db".to_string(),
        cluster_ip: Ipv4Addr::new(10, 96, 5, 9),
        port: 5432,
        target_port: 5432,
        selector: sel.clone(),
        lb_policy: LbPolicy::RoundRobin,
    };
    reg.upsert_service(svc.key(), svc);

    // Headless service -> resolves directly to Running pod IPs
    let headless = Service {
        namespace: "default".to_string(),
        name: "cache".to_string(),
        cluster_ip: Ipv4Addr::UNSPECIFIED,
        port: 6379,
        target_port: 6379,
        selector: sel.clone(),
        lb_policy: LbPolicy::RoundRobin,
    };
    reg.upsert_service(headless.key(), headless);
    let pod = Pod {
        namespace: "default".to_string(),
        name: "cache-0".to_string(),
        phase: PodPhase::Running,
        labels: sel,
        pod_ip: Some("10.244.9.9".to_string()),
        pod_port: Some(6379),
        ..Pod::default()
    };
    reg.upsert_pod(pod.key(), pod);

    let dns = DnsServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&reg)).unwrap();
    let dns_addr = dns.local_addr();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let dns_h = tokio::spawn(async move {
        dns.serve(async {
            let _ = stop_rx.await;
        })
        .await
        .unwrap();
    });

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(dns_addr).await.unwrap();
    let mut rx = [0u8; 512];

    // 1. A record for ClusterIP service (FQDN)
    let q_a = build_dns_query(0x1111, "db.prod.svc.tachyk.local", DNS_TYPE_A);
    sock.send(&q_a).await.unwrap();
    let n = sock.recv(&mut rx).await.unwrap();
    assert_eq!(rx[3] & 0x0F, 0); // NOERROR
    assert_eq!(u16::from_be_bytes([rx[6], rx[7]]), 1); // 1 answer
    assert_eq!(&rx[n - 4..n], &[10, 96, 5, 9]);

    // 2. A record for Headless service (short name in default ns)
    let q_hl = build_dns_query(0x1112, "cache", DNS_TYPE_A);
    sock.send(&q_hl).await.unwrap();
    let n = sock.recv(&mut rx).await.unwrap();
    assert_eq!(rx[3] & 0x0F, 0);
    assert_eq!(&rx[n - 4..n], &[10, 244, 9, 9]);

    // 3. SRV record -> port 5432
    let q_srv = build_dns_query(0x2222, "db.prod.svc.tachyk.local", DNS_TYPE_SRV);
    sock.send(&q_srv).await.unwrap();
    let n = sock.recv(&mut rx).await.unwrap();
    assert_eq!(rx[3] & 0x0F, 0);
    assert_eq!(u16::from_be_bytes([rx[6], rx[7]]), 1);
    assert!(n > 20);

    // 4. NXDOMAIN for unknown service
    let q_nx = build_dns_query(0x3333, "missing.default.svc.tachyk.local", DNS_TYPE_A);
    sock.send(&q_nx).await.unwrap();
    let _ = sock.recv(&mut rx).await.unwrap();
    assert_eq!(rx[3] & 0x0F, 3); // NXDOMAIN

    // 5. Malformed/truncated packets -> must not panic and must keep serving valid queries
    sock.send(&[0u8; 4]).await.unwrap(); // < 12 bytes ignored
    let mut bad = [0u8; 16];
    bad[5] = 1; // qdcount=1
    bad[12] = 0xC0; // invalid pointer in QNAME -> FORMERR
    sock.send(&bad).await.unwrap();
    let _ = sock.recv(&mut rx).await.unwrap();
    assert_eq!(rx[3] & 0x0F, 1); // FORMERR

    // 6. Concurrent burst across 8 tasks
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let q = q_a.clone();
        tasks.push(tokio::spawn(async move {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.connect(dns_addr).await.unwrap();
            let mut b = [0u8; 512];
            for _ in 0..200 {
                s.send(&q).await.unwrap();
                let sz = s.recv(&mut b).await.unwrap();
                assert_eq!(&b[sz - 4..sz], &[10, 96, 5, 9]);
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    let _ = stop_tx.send(());
    dns_h.await.unwrap();
}

#[tokio::test]
async fn net_e2e_l4_proxy_round_robin_least_conn_and_backend_crash_failover() {
    let reg = EndpointRegistry::new();
    let mut sel = BTreeMap::new();
    sel.insert("app".to_string(), "echo".to_string());

    // Start 3 real TCP backends that identify themselves ("be-0", "be-1", "be-2")
    let mut stops = Vec::new();
    let mut handles = Vec::new();
    for i in 0..3usize {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = oneshot::channel::<()>();
        let tag = format!("be-{i}");
        handles.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut rx => break,
                    res = listener.accept() => {
                        if let Ok((mut s, _)) = res {
                            let t = tag.clone();
                            tokio::spawn(async move {
                                let mut buf = [0u8; 16];
                                if s.read(&mut buf).await.unwrap_or(0) > 0 {
                                    let _ = s.write_all(t.as_bytes()).await;
                                }
                            });
                        }
                    }
                }
            }
        }));
        stops.push(Some(tx));

        let pod = Pod {
            namespace: "default".to_string(),
            name: format!("echo-{i}"),
            phase: PodPhase::Running,
            labels: sel.clone(),
            pod_ip: Some(addr.ip().to_string()),
            pod_port: Some(addr.port()),
            ..Pod::default()
        };
        reg.upsert_pod(pod.key(), pod);
    }

    let svc = Service {
        namespace: "default".to_string(),
        name: "echo".to_string(),
        cluster_ip: Ipv4Addr::new(10, 96, 2, 2),
        port: 8080,
        target_port: 8080,
        selector: sel.clone(),
        lb_policy: LbPolicy::RoundRobin,
    };
    reg.upsert_service(svc.key(), svc.clone());

    let proxy = L4ProxyServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&reg),
        Some(("default".to_string(), "echo".to_string())),
    )
    .unwrap();
    let proxy_addr = proxy.local_addr();
    let (stop_px, rx_px) = oneshot::channel::<()>();
    let px_h = tokio::spawn(async move {
        proxy
            .serve(async {
                let _ = rx_px.await;
            })
            .await
            .unwrap();
    });

    // 1. Round-Robin distributes evenly across all 3 backends
    let mut hits: HashMap<String, usize> = HashMap::new();
    for _ in 0..9 {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        let mut out = [0u8; 4];
        s.read_exact(&mut out).await.unwrap();
        *hits
            .entry(String::from_utf8_lossy(&out).into_owned())
            .or_insert(0) += 1;
    }
    assert_eq!(hits.get("be-0"), Some(&3));
    assert_eq!(hits.get("be-1"), Some(&3));
    assert_eq!(hits.get("be-2"), Some(&3));

    // 2. Switch to LeastConn & crash backend #0 -> automatic connect failover to be-1 / be-2!
    let mut svc_lc = svc;
    svc_lc.lb_policy = LbPolicy::LeastConn;
    reg.upsert_service(svc_lc.key(), svc_lc);

    if let Some(tx) = stops[0].take() {
        let _ = tx.send(());
    }
    let _ = handles.remove(0).await;

    for _ in 0..10 {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        let mut out = [0u8; 4];
        s.read_exact(&mut out).await.unwrap();
        let tag = String::from_utf8_lossy(&out);
        assert!(tag == "be-1" || tag == "be-2", "unexpected backend {tag}");
    }

    let _ = stop_px.send(());
    px_h.await.unwrap();
    for tx in stops.into_iter().flatten() {
        let _ = tx.send(());
    }
    for h in handles {
        let _ = h.await;
    }
}

#[tokio::test]
async fn net_hardening_watch_lag_resync_recovery() {
    // Tiny watch_capacity = 4 forces WatchError::Lagged under burst traffic
    let (_dir, ep, stop_srv, srv_h) = start_api_server(4).await;
    let reg = EndpointRegistry::new();
    let (stop_sync, rx_sync) = oneshot::channel::<()>();
    let sync_h = tokio::spawn(run_registry_sync(ep.clone(), Arc::clone(&reg), async {
        let _ = rx_sync.await;
    }));

    let mut cli = Client::connect(&ep).await.unwrap();
    let mut sel = BTreeMap::new();
    sel.insert("app".to_string(), "lag".to_string());
    let svc = Service {
        namespace: "default".to_string(),
        name: "lag".to_string(),
        cluster_ip: Ipv4Addr::new(10, 96, 8, 8),
        port: 80,
        target_port: 8080,
        selector: sel.clone(),
        lb_policy: LbPolicy::RoundRobin,
    };
    cli.put(svc.key().as_bytes(), &svc.encode(), false)
        .await
        .unwrap();

    // Flood unrelated keys to overflow watch channel
    for i in 0..50usize {
        cli.put(format!("noise/{i}").as_bytes(), b"x", false)
            .await
            .unwrap();
    }

    let pod = Pod {
        namespace: "default".to_string(),
        name: "lag-0".to_string(),
        phase: PodPhase::Running,
        labels: sel,
        pod_ip: Some("10.244.7.7".to_string()),
        pod_port: Some(8080),
        ..Pod::default()
    };
    cli.put(pod.key().as_bytes(), &pod.encode(), false)
        .await
        .unwrap();

    wait_for_endpoint_count(&reg, "default", "lag", 1, Duration::from_secs(3)).await;

    let _ = stop_sync.send(());
    sync_h.await.unwrap();
    let _ = stop_srv.send(());
    srv_h.await.unwrap();
}
