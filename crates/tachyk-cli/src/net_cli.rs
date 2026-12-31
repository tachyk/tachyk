use clap::Subcommand;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tachyk_api::{Client, Endpoint};
use tachyk_net::{
    DNS_TYPE_A, DnsServer, EndpointRegistry, L4ProxyServer, LbPolicy, NetCapabilities,
    SERVICES_PREFIX, Service, ServiceProxyConfig, ServiceProxyReconciler, build_dns_query,
    discover_upstream_dns_all, run_registry_sync, service_key,
};
use tachyk_scheduler::{PODS_PREFIX, Pod, PodPhase, now_ns, pod_key};
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;

#[derive(Subcommand, Debug)]
pub enum SvcCmd {
    /// Create or update a Service under services/<namespace>/<name>.
    Create {
        name: String,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value = "10.96.0.10")]
        cluster_ip: Ipv4Addr,
        #[arg(long, default_value_t = 80)]
        port: u16,
        #[arg(long, default_value_t = 8080)]
        target_port: u16,
        /// Label selectors K=V (repeatable).
        #[arg(long = "selector")]
        selectors: Vec<String>,
        /// Load-balancing policy: round-robin | least-conn.
        #[arg(long, default_value = "round-robin")]
        lb_policy: String,
    },
    /// Get a Service definition.
    Get {
        name: String,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
    /// List all Services.
    List {
        #[arg(long, default_value = "")]
        namespace: String,
    },
    /// Delete a Service.
    Delete {
        name: String,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
    /// Show currently matched Running Pod endpoints for a Service.
    Endpoints {
        name: String,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
}

fn parse_kv(items: &[String]) -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
    let mut map = BTreeMap::new();
    for s in items {
        let Some((k, v)) = s.split_once('=') else {
            return Err(format!("expected key=value, got '{s}'").into());
        };
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

async fn kv_put(
    data_dir: &Path,
    addr: Option<&str>,
    key: &str,
    val: &[u8],
) -> Result<u64, Box<dyn std::error::Error>> {
    if let Some(a) = addr {
        let ep = Endpoint::parse(a)?;
        let mut cli = Client::connect(&ep).await?;
        let (rev, _) = cli.put(key.as_bytes(), val, false).await?;
        Ok(rev)
    } else {
        let store = Store::open(data_dir, StoreConfig::default())?;
        let w = store.put(
            bytes::Bytes::copy_from_slice(key.as_bytes()),
            bytes::Bytes::copy_from_slice(val),
        )?;
        Ok(w.revision)
    }
}

async fn kv_get(
    data_dir: &Path,
    addr: Option<&str>,
    key: &str,
) -> Result<Option<bytes::Bytes>, Box<dyn std::error::Error>> {
    if let Some(a) = addr {
        let ep = Endpoint::parse(a)?;
        let mut cli = Client::connect(&ep).await?;
        Ok(cli.get(key.as_bytes()).await?.map(|e| e.value))
    } else {
        let store = Store::open(data_dir, StoreConfig::default())?;
        Ok(store.get(key.as_bytes()).map(|e| e.value))
    }
}

async fn kv_list(
    data_dir: &Path,
    addr: Option<&str>,
    prefix: &[u8],
) -> Result<Vec<(String, bytes::Bytes)>, Box<dyn std::error::Error>> {
    if let Some(a) = addr {
        let ep = Endpoint::parse(a)?;
        let mut cli = Client::connect(&ep).await?;
        let entries = cli.list_prefix(prefix).await?;
        Ok(entries
            .into_iter()
            .map(|e| (String::from_utf8_lossy(&e.key).into_owned(), e.value))
            .collect())
    } else {
        let store = Store::open(data_dir, StoreConfig::default())?;
        let entries = store.list_prefix(prefix);
        Ok(entries
            .into_iter()
            .map(|e| (String::from_utf8_lossy(&e.key).into_owned(), e.value))
            .collect())
    }
}

async fn kv_delete(
    data_dir: &Path,
    addr: Option<&str>,
    key: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    if let Some(a) = addr {
        let ep = Endpoint::parse(a)?;
        let mut cli = Client::connect(&ep).await?;
        Ok(cli.delete(key.as_bytes(), false).await?.is_some())
    } else {
        let store = Store::open(data_dir, StoreConfig::default())?;
        Ok(store.delete(key.as_bytes())?.is_some())
    }
}

pub async fn run_svc_cmd(
    data_dir: &Path,
    addr: Option<&str>,
    cmd: SvcCmd,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        SvcCmd::Create {
            name,
            namespace,
            cluster_ip,
            port,
            target_port,
            selectors,
            lb_policy,
        } => {
            let lb: LbPolicy = lb_policy.parse()?;
            let svc = Service {
                namespace: namespace.clone(),
                name: name.clone(),
                cluster_ip,
                port,
                target_port,
                selector: parse_kv(&selectors)?,
                lb_policy: lb,
            };
            let rev = kv_put(data_dir, addr, &svc.key(), &svc.encode()).await?;
            println!(
                "SVC_CREATED {namespace}/{name} cluster_ip={cluster_ip} port={port}->{target_port} lb={lb} rev={rev}"
            );
        }
        SvcCmd::Get { name, namespace } => {
            let key = service_key(&namespace, &name);
            let Some(raw) = kv_get(data_dir, addr, &key).await? else {
                println!("NOT_FOUND {namespace}/{name}");
                return Ok(());
            };
            let svc = Service::decode(&raw)?;
            println!(
                "{}/{}	cluster_ip={}	port={}->{}	lb={}	selector={:?}",
                svc.namespace,
                svc.name,
                svc.cluster_ip,
                svc.port,
                svc.target_port,
                svc.lb_policy,
                svc.selector
            );
        }
        SvcCmd::List { namespace } => {
            let prefix = if namespace.is_empty() {
                SERVICES_PREFIX.to_vec()
            } else {
                format!("services/{namespace}/").into_bytes()
            };
            for (_, val) in kv_list(data_dir, addr, &prefix).await? {
                if let Ok(svc) = Service::decode(&val) {
                    println!(
                        "{}/{}	cluster_ip={}	port={}->{}	lb={}",
                        svc.namespace,
                        svc.name,
                        svc.cluster_ip,
                        svc.port,
                        svc.target_port,
                        svc.lb_policy
                    );
                }
            }
        }
        SvcCmd::Delete { name, namespace } => {
            let key = service_key(&namespace, &name);
            if kv_delete(data_dir, addr, &key).await? {
                println!("SVC_DELETED {namespace}/{name}");
            } else {
                println!("NOT_FOUND {namespace}/{name}");
            }
        }
        SvcCmd::Endpoints { name, namespace } => {
            let key = service_key(&namespace, &name);
            let Some(raw) = kv_get(data_dir, addr, &key).await? else {
                println!("NOT_FOUND {namespace}/{name}");
                return Ok(());
            };
            let svc = Service::decode(&raw)?;
            let mut count = 0usize;
            for (k, val) in kv_list(data_dir, addr, PODS_PREFIX).await? {
                if let Ok(pod) = Pod::decode(&val)
                    && pod.namespace == svc.namespace
                    && pod.phase == PodPhase::Running
                    && svc.matches_labels(&pod.labels)
                    && let Some(ip) = &pod.pod_ip
                {
                    let port = pod.pod_port.unwrap_or(svc.target_port);
                    println!("{k}	{ip}:{port}");
                    count += 1;
                }
            }
            if count == 0 {
                println!("NO_ENDPOINTS {namespace}/{name}");
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_net_daemon(
    addr: String,
    dns_bind: SocketAddr,
    dns_upstreams: Vec<SocketAddr>,
    dns_cache_size: usize,
    proxy_bind: Option<SocketAddr>,
    proxy_service: Option<String>,
    enable_sockmap: bool,
    enable_ebpf_lb: bool,
    enable_ebpf_policy: bool,
    enable_xdp_nodeport: bool,
    xdp_iface: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = tachyk_api::probe_and_apply_process_tuning(false);
    let caps = NetCapabilities::probe();
    let endpoint = Endpoint::parse(&addr)?;
    let target_svc = proxy_service.map(|s| match s.split_once('/') {
        Some((ns, name)) => (ns.to_string(), name.to_string()),
        None => ("default".to_string(), s),
    });

    let registry = EndpointRegistry::new();
    let upstream_dns = if dns_upstreams.is_empty() {
        discover_upstream_dns_all()
    } else {
        dns_upstreams
    };
    let dns = DnsServer::bind_with_config(
        dns_bind,
        Arc::clone(&registry),
        upstream_dns.clone(),
        dns_cache_size,
    )?;
    let dns_local = dns.local_addr();
    let sockmap_dp = if enable_sockmap {
        Some(Arc::new(tachyk_net::SockmapDataplane::new(1024)))
    } else {
        None
    };
    let effective_proxy_bind = proxy_bind.or_else(|| {
        target_svc
            .as_ref()
            .map(|_| SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)))
    });
    let proxy = match effective_proxy_bind {
        Some(bind_addr) => Some(L4ProxyServer::bind_with_sockmap(
            bind_addr,
            Arc::clone(&registry),
            target_svc,
            sockmap_dp.clone(),
        )?),
        None => None,
    };
    let ebpf_policy_enforcer = if enable_ebpf_policy {
        Some(Arc::new(tachyk_net::EbpfNetworkPolicyEnforcer::new(4096)))
    } else {
        None
    };
    let svc_proxy = ServiceProxyReconciler::new(
        Arc::clone(&registry),
        ServiceProxyConfig {
            cluster_dns_ip: Some(Ipv4Addr::new(10, 96, 0, 10)),
            dns_target: Some(dns_local),
            masquerade_mark: 0x4000,
            enable_ebpf_lb,
            enable_xdp_nodeport,
            xdp_iface: xdp_iface.clone(),
        },
    );

    let sockmap_mode = sockmap_dp.as_ref().map_or("disabled", |s| match s.mode() {
        tachyk_net::SockmapMode::EbpfSockhash => "ebpf-sockhash",
        tachyk_net::SockmapMode::UserspaceFallback => "splice-fallback",
    });
    let ebpf_policy_mode = ebpf_policy_enforcer
        .as_ref()
        .map_or("disabled", |p| p.hook().as_str());
    println!(
        "tachyk net started: api={addr} dns={} (workers={}, tcp={}, upstream={:?}) proxy={} dataplane={} service_dataplane={} sockmap={sockmap_mode} ebpf_lb={enable_ebpf_lb} ebpf_policy={ebpf_policy_mode} xdp_nodeport={enable_xdp_nodeport} xdp_iface={:?} (cap_bpf={} cap_net_admin={} bpf_syscall={} reuseport_udp={} reuseport_tcp={} quickack={} splice={} rtnetlink={} nftables={})",
        dns_local,
        dns.worker_count(),
        dns.has_tcp(),
        upstream_dns,
        proxy
            .as_ref()
            .map(|p| p.local_addr().to_string())
            .unwrap_or_else(|| "disabled".to_string()),
        caps.active_dataplane,
        caps.service_dataplane,
        xdp_iface,
        caps.cap_bpf,
        caps.cap_net_admin,
        caps.bpf_syscall_ok,
        caps.reuseport_udp,
        caps.reuseport_tcp,
        caps.quickack,
        caps.splice_available,
        caps.rtnetlink_available,
        caps.nftables_netlink_available,
    );

    let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
    let mut rx_sync = stop_tx.subscribe();
    let mut rx_dns = stop_tx.subscribe();
    let mut rx_proxy = stop_tx.subscribe();
    let mut rx_svc_proxy = stop_tx.subscribe();

    let reg_sync = Arc::clone(&registry);
    let sync_task = tokio::spawn(async move {
        run_registry_sync(endpoint, reg_sync, async move {
            let _ = rx_sync.recv().await;
        })
        .await;
    });

    let dns_task = tokio::spawn(async move {
        let _ = dns
            .serve(async move {
                let _ = rx_dns.recv().await;
            })
            .await;
    });

    let proxy_task = tokio::spawn(async move {
        if let Some(proxy) = proxy {
            let _ = proxy
                .serve(async move {
                    let _ = rx_proxy.recv().await;
                })
                .await;
        } else {
            let _ = rx_proxy.recv().await;
        }
    });

    let svc_proxy_task = tokio::spawn(async move {
        svc_proxy
            .run(async move {
                let _ = rx_svc_proxy.recv().await;
            })
            .await;
    });

    let _ = tokio::signal::ctrl_c().await;
    let _ = stop_tx.send(());
    let _ = tokio::join!(sync_task, dns_task, proxy_task, svc_proxy_task);
    Ok(())
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[allow(clippy::too_many_arguments)]
pub async fn run_bench_net(
    addr: String,
    dns_addr: SocketAddr,
    proxy_addr: SocketAddr,
    dns_ops: usize,
    threads: usize,
    convergence_ops: usize,
    rpc_ops: usize,
    stream_mib: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = Endpoint::parse(&addr)?;
    let mut cli = Client::connect(&endpoint).await?;

    // 1. Register a ClusterIP service + headless service for DNS & proxy benchmarks
    let mut sel = BTreeMap::new();
    sel.insert("app".to_string(), "bench-web".to_string());
    let svc = Service {
        namespace: "default".to_string(),
        name: "web".to_string(),
        cluster_ip: Ipv4Addr::new(10, 96, 0, 42),
        port: proxy_addr.port(),
        target_port: 0,
        selector: sel.clone(),
        lb_policy: LbPolicy::RoundRobin,
    };
    cli.put(svc.key().as_bytes(), &svc.encode(), false).await?;

    let mut conv_sel = BTreeMap::new();
    conv_sel.insert("app".to_string(), "conv".to_string());
    let conv_svc = Service {
        namespace: "default".to_string(),
        name: "conv".to_string(),
        cluster_ip: Ipv4Addr::UNSPECIFIED, // headless -> returns Pod A records!
        port: 8080,
        target_port: 8080,
        selector: conv_sel.clone(),
        lb_policy: LbPolicy::RoundRobin,
    };
    cli.put(conv_svc.key().as_bytes(), &conv_svc.encode(), false)
        .await?;

    // Start 2 local TCP echo backends for L4 proxy RPC & streaming tests
    let (be_stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
    let mut be_handles = Vec::new();
    for i in 0..2usize {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let baddr = listener.local_addr()?;
        let mut rx = be_stop_tx.subscribe();
        be_handles.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = rx.recv() => break,
                    res = listener.accept() => {
                        if let Ok((mut s, _)) = res {
                            let _ = s.set_nodelay(true);
                            tokio::spawn(async move {
                                let mut buf = [0u8; 64 * 1024];
                                loop {
                                    match s.read(&mut buf).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if s.write_all(&buf[..n]).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            }
        }));

        let pod = Pod {
            namespace: "default".to_string(),
            name: format!("web-{i}"),
            cpu_millis: 100,
            mem_mib: 64,
            phase: PodPhase::Running,
            node_name: Some("local".to_string()),
            created_at_ns: now_ns(),
            labels: sel.clone(),
            pod_ip: Some(baddr.ip().to_string()),
            pod_port: Some(baddr.port()),
            ..Pod::default()
        };
        cli.put(pod.key().as_bytes(), &pod.encode(), false).await?;
    }

    // Wait briefly for tachyk net Watch to converge initial services & backends
    tokio::time::sleep(Duration::from_millis(80)).await;

    // --- BENCH 1: In-Memory DNS 1T & MT ---
    let query = build_dns_query(0x1234, "web.default.svc.tachyk.local", DNS_TYPE_A);
    for (label, workers) in [("dns_udp_1t", 1usize), ("dns_udp_mt", threads)] {
        let per = (dns_ops / workers).max(1);
        let t_all = Instant::now();
        let mut tasks = Vec::with_capacity(workers);
        for _ in 0..workers {
            let q = query.clone();
            tasks.push(tokio::spawn(async move {
                let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                sock.connect(dns_addr).await.unwrap();
                let mut rx = [0u8; 512];
                let mut lats = Vec::with_capacity(per);
                for _ in 0..per {
                    let t0 = Instant::now();
                    sock.send(&q).await.unwrap();
                    let n = sock.recv(&mut rx).await.unwrap();
                    debug_assert!(n >= 12);
                    lats.push(t0.elapsed().as_secs_f64() * 1e6);
                }
                lats
            }));
        }
        let mut all_lats = Vec::with_capacity(per * workers);
        for t in tasks {
            all_lats.extend(t.await?);
        }
        let elapsed = t_all.elapsed().as_secs_f64();
        all_lats.sort_by(|a, b| a.total_cmp(b));
        let total = all_lats.len();
        println!(
            "{label} | ops={total} threads={workers} | throughput={:.0} qps | p50={:.2} µs | p95={:.2} µs | p99={:.2} µs | total={:.3}s",
            total as f64 / elapsed.max(1e-9),
            percentile(&all_lats, 0.50),
            percentile(&all_lats, 0.95),
            percentile(&all_lats, 0.99),
            elapsed
        );
    }

    // --- BENCH 2: Service Endpoint Convergence (Put Running Pod -> Watch -> DNS A visible) ---
    let conv_q = build_dns_query(0x4242, "conv.default.svc.tachyk.local", DNS_TYPE_A);
    let dns_sock = UdpSocket::bind("127.0.0.1:0").await?;
    dns_sock.connect(dns_addr).await?;
    let mut conv_lats = Vec::with_capacity(convergence_ops);
    let mut rx_buf = [0u8; 512];
    let t_conv_all = Instant::now();
    for i in 0..convergence_ops {
        let octet3 = ((i / 250) % 250 + 1) as u8;
        let octet4 = ((i % 250) + 1) as u8;
        let ip = Ipv4Addr::new(10, 244, octet3, octet4);
        let pod = Pod {
            namespace: "default".to_string(),
            name: "conv-pod".to_string(),
            cpu_millis: 10,
            mem_mib: 16,
            phase: PodPhase::Running,
            node_name: Some("local".to_string()),
            created_at_ns: now_ns(),
            labels: conv_sel.clone(),
            pod_ip: Some(ip.to_string()),
            pod_port: Some(8080),
            ..Pod::default()
        };
        let key = pod_key("default", "conv-pod");
        let t0 = Instant::now();
        cli.put(key.as_bytes(), &pod.encode(), false).await?;
        let target_octets = ip.octets();
        loop {
            dns_sock.send(&conv_q).await?;
            let n = dns_sock.recv(&mut rx_buf).await?;
            if n >= 4 && rx_buf[n - 4..n] == target_octets {
                conv_lats.push(t0.elapsed().as_secs_f64() * 1e6);
                break;
            }
            tokio::task::yield_now().await;
        }
    }
    let conv_elapsed = t_conv_all.elapsed().as_secs_f64();
    conv_lats.sort_by(|a, b| a.total_cmp(b));
    println!(
        "endpoint_convergence | ops={convergence_ops} | throughput={:.0} updates/s | p50={:.2} µs | p95={:.2} µs | p99={:.2} µs | total={:.3}s",
        convergence_ops as f64 / conv_elapsed.max(1e-9),
        percentile(&conv_lats, 0.50),
        percentile(&conv_lats, 0.95),
        percentile(&conv_lats, 0.99),
        conv_elapsed
    );

    // --- BENCH 3: L4 Proxy RPC (64-byte request/response over persistent & multi-thread connections) ---
    for (label, workers) in [("l4_proxy_rpc_1t", 1usize), ("l4_proxy_rpc_mt", threads)] {
        let per = (rpc_ops / workers).max(1);
        let t_all = Instant::now();
        let mut tasks = Vec::with_capacity(workers);
        for _ in 0..workers {
            tasks.push(tokio::spawn(async move {
                let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
                let _ = stream.set_nodelay(true);
                let payload = [0xABu8; 64];
                let mut recv = [0u8; 64];
                let mut lats = Vec::with_capacity(per);
                for _ in 0..per {
                    let t0 = Instant::now();
                    stream.write_all(&payload).await.unwrap();
                    stream.read_exact(&mut recv).await.unwrap();
                    lats.push(t0.elapsed().as_secs_f64() * 1e6);
                }
                lats
            }));
        }
        let mut all_lats = Vec::with_capacity(per * workers);
        for t in tasks {
            all_lats.extend(t.await?);
        }
        let elapsed = t_all.elapsed().as_secs_f64();
        all_lats.sort_by(|a, b| a.total_cmp(b));
        let total = all_lats.len();
        println!(
            "{label} | ops={total} threads={workers} | throughput={:.0} req/s | p50={:.2} µs | p95={:.2} µs | p99={:.2} µs | total={:.3}s",
            total as f64 / elapsed.max(1e-9),
            percentile(&all_lats, 0.50),
            percentile(&all_lats, 0.95),
            percentile(&all_lats, 0.99),
            elapsed
        );
    }

    // --- BENCH 4: L4 Proxy Streaming Throughput (MiB/s) ---
    let total_bytes = stream_mib * 1024 * 1024;
    let stream = TcpStream::connect(proxy_addr).await?;
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = stream.into_split();
    let (done_tx, done_rx) = oneshot::channel::<usize>();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        while got < total_bytes {
            let n = rd.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        let _ = done_tx.send(got);
    });
    let chunk = vec![0x5Au8; 64 * 1024];
    let t_stream = Instant::now();
    let mut sent = 0usize;
    while sent < total_bytes {
        let to_send = (total_bytes - sent).min(chunk.len());
        wr.write_all(&chunk[..to_send]).await?;
        sent += to_send;
    }
    let got = done_rx.await?;
    let _ = reader.await;
    let stream_sec = t_stream.elapsed().as_secs_f64();
    let mib_per_s = (got as f64 / (1024.0 * 1024.0)) / stream_sec.max(1e-9);
    println!(
        "l4_proxy_stream | mib={stream_mib} | throughput={mib_per_s:.1} MiB/s | total={stream_sec:.3}s"
    );

    let _ = be_stop_tx.send(());
    for h in be_handles {
        let _ = h.await;
    }
    Ok(())
}
