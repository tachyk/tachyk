//! Dedicated-CPU A/B benchmark harness for the XDP NodePort fast path vs.
//! the existing iptables and nf_tables ServiceProxyReconciler dataplanes.

use serde_json::json;
use std::env;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tachyk_net::{
    EndpointRegistry, NftNetlinkClient, ServiceProxyConfig, XdpNodePortConfig, XdpNodePortFastPath,
    render_iptables_restore, render_nftables_batch,
};

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn rfc1071_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_ne_bytes(*c));
    }
    if let Some(&b) = remainder.first() {
        sum += u32::from(u16::from_ne_bytes([b, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_sample_tcp_frame(dst_port: u16) -> Vec<u8> {
    let payload = b"GET /healthz HTTP/1.1\r\n";
    let total_len = (20 + 20 + payload.len()) as u16;
    let mut frame = vec![0u8; 14 + total_len as usize];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&total_len.to_be_bytes());
    frame[22] = 64;
    frame[23] = 6;
    frame[26..30].copy_from_slice(&[10, 200, 0, 1]);
    frame[30..34].copy_from_slice(&[10, 200, 0, 2]);
    let ip_c = rfc1071_checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_c.to_ne_bytes());
    frame[34..36].copy_from_slice(&54321u16.to_be_bytes());
    frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
    frame[46] = 0x50;
    frame[47] = 0x02;
    frame[54..].copy_from_slice(payload);
    frame
}

fn build_registry(
    backend_ip: Ipv4Addr,
    backend_tcp: u16,
    backend_udp: u16,
    np_tcp: u16,
    np_udp: u16,
) -> Arc<EndpointRegistry> {
    let reg = EndpointRegistry::new();
    reg.upsert_k8s_service_json(
        "k8s/v1/services/default/bench".to_string(),
        serde_json::to_vec(&json!({
            "metadata": { "name": "bench", "namespace": "default" },
            "spec": {
                "type": "NodePort",
                "clusterIP": "10.96.50.50",
                "ports": [
                    { "name": "tcp", "protocol": "TCP", "port": 80, "targetPort": backend_tcp, "nodePort": np_tcp },
                    { "name": "udp", "protocol": "UDP", "port": 81, "targetPort": backend_udp, "nodePort": np_udp }
                ]
            }
        }))
        .unwrap()
        .as_slice(),
    );
    reg.upsert_k8s_endpoint_slice_json(
        "k8s/discovery.k8s.io/v1/endpointslices/default/bench-1".to_string(),
        serde_json::to_vec(&json!({
            "metadata": {
                "name": "bench-1",
                "namespace": "default",
                "labels": { "kubernetes.io/service-name": "bench" }
            },
            "ports": [
                { "name": "tcp", "port": backend_tcp, "protocol": "TCP" },
                { "name": "udp", "port": backend_udp, "protocol": "UDP" }
            ],
            "endpoints": [
                { "addresses": [backend_ip.to_string()], "conditions": { "ready": true } }
            ]
        }))
        .unwrap()
        .as_slice(),
    );
    reg
}

fn run_microbench(iface: &str, repeat: u32) {
    #[cfg(target_os = "linux")]
    {
        let xdp = XdpNodePortFastPath::new(XdpNodePortConfig {
            interface: Some(iface.to_string()),
            ..Default::default()
        });
        assert!(
            xdp.mode().is_active(),
            "XDP not active on {iface}: {:?}",
            xdp.fallback_reason()
        );
        let reg = build_registry(Ipv4Addr::new(10, 244, 99, 10), 18080, 18081, 31080, 31081);
        xdp.sync_snapshot(&reg.snapshot());

        let dnat_pkt = build_sample_tcp_frame(31080);
        let pass_pkt = build_sample_tcp_frame(22);

        let (_, dnat_ns, _) = xdp.test_run_packet_repeat(&dnat_pkt, repeat).unwrap();
        let (_, pass_ns, _) = xdp.test_run_packet_repeat(&pass_pkt, repeat).unwrap();
        let dnat_mpps = if dnat_ns > 0 {
            1000.0 / f64::from(dnat_ns)
        } else {
            0.0
        };
        let pass_mpps = if pass_ns > 0 {
            1000.0 / f64::from(pass_ns)
        } else {
            0.0
        };
        let stats = xdp.refresh_stats();
        println!(
            "{}",
            json!({
                "mode": xdp.mode().as_str(),
                "iface": iface,
                "repeat": repeat,
                "dnat_ns_per_pkt": dnat_ns,
                "dnat_single_core_mpps": (dnat_mpps * 100.0).round() / 100.0,
                "pass_ns_per_pkt": pass_ns,
                "pass_single_core_mpps": (pass_mpps * 100.0).round() / 100.0,
                "packets_dnat": stats.packets_dnat,
                "packets_pass": stats.packets_pass,
            })
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (iface, repeat);
        eprintln!("microbench requires Linux");
    }
}

fn run_server(iface: &str, dataplane: &str, duration_secs: u64) {
    let backend_ip = Ipv4Addr::new(10, 244, 99, 10);
    let backend_tcp = 18080u16;
    let backend_udp = 18081u16;
    let np_tcp = 31080u16;
    let np_udp = 31081u16;

    let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n");
    let _ = std::fs::write(
        format!("/proc/sys/net/ipv4/conf/{iface}/route_localnet"),
        b"1\n",
    );
    let _ = Command::new("ip")
        .args(["addr", "replace", &format!("{backend_ip}/32"), "dev", "lo"])
        .status();

    let reg = build_registry(backend_ip, backend_tcp, backend_udp, np_tcp, np_udp);
    let snap = reg.snapshot();

    // Clean any previous iptables/nftables rules before setting up the chosen dataplane.
    let _ = Command::new("iptables").args(["-t", "nat", "-F"]).status();
    let _ = Command::new("nft")
        .args(["delete", "table", "ip", "tachyk_nat"])
        .status();

    let xdp_guard = match dataplane {
        "xdp" => {
            let xdp = XdpNodePortFastPath::new(XdpNodePortConfig {
                interface: Some(iface.to_string()),
                ..Default::default()
            });
            assert!(
                xdp.mode().is_active(),
                "XDP attach failed on {iface}: {:?}",
                xdp.fallback_reason()
            );
            xdp.sync_snapshot(&snap);
            println!(
                "SERVER_READY dataplane=xdp mode={} iface={iface}",
                xdp.mode().as_str()
            );
            Some(xdp)
        }
        "iptables" => {
            let cfg = ServiceProxyConfig {
                cluster_dns_ip: None,
                dns_target: None,
                masquerade_mark: 0x4000,
                enable_ebpf_lb: false,
                enable_xdp_nodeport: false,
                xdp_iface: None,
            };
            let script = render_iptables_restore(&snap, &cfg);
            let mut child = Command::new("iptables-restore")
                .arg("--noflush")
                .stdin(Stdio::piped())
                .spawn()
                .expect("iptables-restore");
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            assert!(child.wait().unwrap().success(), "iptables-restore failed");
            let _ = Command::new("iptables")
                .args(["-t", "nat", "-A", "PREROUTING", "-j", "TACHYK-SERVICES"])
                .status();
            let _ = Command::new("iptables")
                .args(["-t", "nat", "-A", "POSTROUTING", "-j", "TACHYK-POSTROUTING"])
                .status();
            println!("SERVER_READY dataplane=iptables iface={iface}");
            None
        }
        "nftables" => {
            let cfg = ServiceProxyConfig {
                cluster_dns_ip: None,
                dns_target: None,
                masquerade_mark: 0x4000,
                enable_ebpf_lb: false,
                enable_xdp_nodeport: false,
                xdp_iface: None,
            };
            let batch = render_nftables_batch(&snap, &cfg);
            let mut client = NftNetlinkClient::open().expect("nft netlink");
            client.commit_batch(&batch).expect("nft send_batch");
            println!("SERVER_READY dataplane=nftables iface={iface}");
            None
        }
        other => panic!("unknown dataplane: {other}"),
    };

    let stop = Arc::new(AtomicBool::new(false));
    // Start 4 UDP echo workers using SO_REUSEPORT-style or single fast socket? Single socket on 1 thread can do 400k+ pps; let's bind 1 TCP listener + 1 UDP socket.
    let tcp_listener = TcpListener::bind(SocketAddr::from((backend_ip, backend_tcp))).unwrap();
    tcp_listener.set_nonblocking(true).unwrap();
    let stop_tcp = Arc::clone(&stop);
    let tcp_handle = std::thread::spawn(move || {
        while !stop_tcp.load(Ordering::Relaxed) {
            match tcp_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nodelay(true);
                    std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut buf = [0u8; 256];
                        while let Ok(n) = stream.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_micros(200));
                }
                Err(_) => break,
            }
        }
    });

    let udp_sock = UdpSocket::bind(SocketAddr::from((backend_ip, backend_udp))).unwrap();
    udp_sock
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let stop_udp = Arc::clone(&stop);
    let udp_handled = Arc::new(AtomicU64::new(0));
    let udp_handled_c = Arc::clone(&udp_handled);
    let udp_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !stop_udp.load(Ordering::Relaxed) {
            if let Ok((n, peer)) = udp_sock.recv_from(&mut buf) {
                let _ = udp_sock.send_to(&buf[..n], peer);
                udp_handled_c.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    std::thread::sleep(Duration::from_secs(duration_secs));
    stop.store(true, Ordering::Relaxed);
    let _ = tcp_handle.join();
    let _ = udp_handle.join();

    if let Some(ref xdp) = xdp_guard {
        let s = xdp.refresh_stats();
        println!(
            "SERVER_STATS {}",
            json!({
                "dataplane": "xdp",
                "mode": xdp.mode().as_str(),
                "udp_echoed": udp_handled.load(Ordering::Relaxed),
                "packets_dnat": s.packets_dnat,
                "packets_pass": s.packets_pass,
                "rev_nat_packets": s.rev_nat_packets,
                "bytes_dnat": s.bytes_dnat,
            })
        );
    } else {
        println!(
            "SERVER_STATS {}",
            json!({
                "dataplane": dataplane,
                "udp_echoed": udp_handled.load(Ordering::Relaxed),
            })
        );
    }
    let _ = Command::new("iptables").args(["-t", "nat", "-F"]).status();
    let _ = Command::new("nft")
        .args(["delete", "table", "ip", "tachyk_nat"])
        .status();
}

fn percentile_us(sorted: &[u64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() as f64) * pct / 100.0).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    (sorted[idx] as f64) / 1000.0
}

fn run_client(target: &str, threads: usize, udp_iters: usize, tcp_iters: usize) {
    let tcp_addr: SocketAddr = format!("{target}:31080").parse().unwrap();
    let udp_addr: SocketAddr = format!("{target}:31081").parse().unwrap();

    // 1. UDP NodePort RTT + PPS benchmark across `threads` concurrent workers.
    let udp_t0 = Instant::now();
    let udp_handles: Vec<_> = (0..threads)
        .map(|tid| {
            std::thread::spawn(move || {
                let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
                sock.set_read_timeout(Some(Duration::from_millis(500)))
                    .unwrap();
                let payload =
                    format!("tachyk-xdp-udp-bench-worker-{tid:02}-payload-64bytes-padding!!");
                let mut buf = [0u8; 256];
                let mut lats = Vec::with_capacity(udp_iters);
                let mut ok = 0u64;
                let mut lost = 0u64;
                for _ in 0..udp_iters {
                    let s = Instant::now();
                    if sock.send_to(payload.as_bytes(), udp_addr).is_ok()
                        && let Ok((n, _)) = sock.recv_from(&mut buf)
                        && n == payload.len()
                    {
                        lats.push(s.elapsed().as_nanos() as u64);
                        ok += 1;
                    } else {
                        lost += 1;
                    }
                }
                (ok, lost, lats)
            })
        })
        .collect();
    let mut udp_lats = Vec::with_capacity(threads * udp_iters);
    let mut udp_ok = 0u64;
    let mut udp_lost = 0u64;
    for h in udp_handles {
        let (ok, lost, l) = h.join().unwrap();
        udp_ok += ok;
        udp_lost += lost;
        udp_lats.extend(l);
    }
    let udp_elapsed = udp_t0.elapsed().as_secs_f64();
    udp_lats.sort_unstable();

    // 2. TCP NodePort RPC RTT + RPS benchmark (persistent connections, 1 per worker).
    let tcp_t0 = Instant::now();
    let tcp_handles: Vec<_> = (0..threads)
        .map(|tid| {
            std::thread::spawn(move || {
                let mut stream =
                    TcpStream::connect_timeout(&tcp_addr, Duration::from_secs(5)).unwrap();
                stream.set_nodelay(true).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let payload =
                    format!("tachyk-xdp-tcp-bench-worker-{tid:02}-payload-64bytes-padding!!");
                let mut buf = vec![0u8; payload.len()];
                let mut lats = Vec::with_capacity(tcp_iters);
                for _ in 0..tcp_iters {
                    let s = Instant::now();
                    stream.write_all(payload.as_bytes()).unwrap();
                    stream.read_exact(&mut buf).unwrap();
                    lats.push(s.elapsed().as_nanos() as u64);
                }
                lats
            })
        })
        .collect();
    let mut tcp_lats = Vec::with_capacity(threads * tcp_iters);
    for h in tcp_handles {
        tcp_lats.extend(h.join().unwrap());
    }
    let tcp_elapsed = tcp_t0.elapsed().as_secs_f64();
    tcp_lats.sort_unstable();

    println!(
        "{}",
        json!({
            "target": target,
            "threads": threads,
            "udp_ok": udp_ok,
            "udp_lost": udp_lost,
            "udp_rtt_pps": (udp_ok as f64 / udp_elapsed).round(),
            "udp_p50_us": (percentile_us(&udp_lats, 50.0) * 10.0).round() / 10.0,
            "udp_p95_us": (percentile_us(&udp_lats, 95.0) * 10.0).round() / 10.0,
            "udp_p99_us": (percentile_us(&udp_lats, 99.0) * 10.0).round() / 10.0,
            "tcp_ops": tcp_lats.len(),
            "tcp_rps": (tcp_lats.len() as f64 / tcp_elapsed).round(),
            "tcp_p50_us": (percentile_us(&tcp_lats, 50.0) * 10.0).round() / 10.0,
            "tcp_p95_us": (percentile_us(&tcp_lats, 95.0) * 10.0).round() / 10.0,
            "tcp_p99_us": (percentile_us(&tcp_lats, 99.0) * 10.0).round() / 10.0,
        })
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = arg_val(&args, "--mode").expect("--mode <microbench|server|client>");
    match mode.as_str() {
        "microbench" => {
            let iface = arg_val(&args, "--iface").unwrap_or_else(|| "eth0".to_string());
            let repeat: u32 = arg_val(&args, "--repeat")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1_000_000);
            run_microbench(&iface, repeat);
        }
        "server" => {
            let iface = arg_val(&args, "--iface").unwrap_or_else(|| "eth0".to_string());
            let dataplane = arg_val(&args, "--dataplane").unwrap_or_else(|| "xdp".to_string());
            let duration: u64 = arg_val(&args, "--duration")
                .and_then(|v| v.parse().ok())
                .unwrap_or(20);
            run_server(&iface, &dataplane, duration);
        }
        "client" => {
            let target = arg_val(&args, "--target").expect("--target <ip>");
            let threads: usize = arg_val(&args, "--threads")
                .and_then(|v| v.parse().ok())
                .unwrap_or(4);
            let udp_iters: usize = arg_val(&args, "--udp-iters")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10_000);
            let tcp_iters: usize = arg_val(&args, "--tcp-iters")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10_000);
            run_client(&target, threads, udp_iters, tcp_iters);
        }
        other => panic!("unknown --mode: {other}"),
    }
}
