use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tachyk_net::{
    DNS_CLASS_IN, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_ANY, DNS_TYPE_CNAME, DNS_TYPE_NS,
    DNS_TYPE_OPT, DNS_TYPE_PTR, DNS_TYPE_SOA, DNS_TYPE_SRV, DNS_TYPE_TXT, DnsCache,
    DnsRuntimeConfig, DnsServer, EndpointRegistry, K8S_DNS_SPEC_VERSION, build_dns_query,
    build_dns_query_edns0, dns_metrics, encode_dns_name, extract_a_records, extract_aaaa_records,
    handle_dns_packet, parse_edns0,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const RCODE_NOERROR: u16 = 0;
const RCODE_SERVFAIL: u16 = 2;
const RCODE_NXDOMAIN: u16 = 3;
const FLAG_TC: u16 = 0x0200;

fn parse_header(pkt: &[u8]) -> (u16, u16, u16, u16, u16, u16) {
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
    let an = u16::from_be_bytes([pkt[6], pkt[7]]);
    let ns = u16::from_be_bytes([pkt[8], pkt[9]]);
    let ar = u16::from_be_bytes([pkt[10], pkt[11]]);
    (id, flags, qd, an, ns, ar)
}

async fn udp_query(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(query, server).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("UDP DNS response timeout")
        .unwrap();
    buf.truncate(n);
    buf
}

async fn tcp_query(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(server).await.unwrap();
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(query).await.unwrap();
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
        .await
        .expect("TCP DNS length timeout")
        .unwrap();
    let mut resp = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    stream.read_exact(&mut resp).await.unwrap();
    resp
}

fn build_mock_a_response(query: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let id = u16::from_be_bytes([query[0], query[1]]);
    // Copy question section
    let mut pos = 12usize;
    while pos < query.len() && query[pos] != 0 {
        pos += 1 + query[pos] as usize;
    }
    let q_end = (pos + 5).min(query.len());
    let mut resp = Vec::with_capacity(64);
    resp.extend_from_slice(&id.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
    resp.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    resp.extend_from_slice(&1u16.to_be_bytes()); // ancount
    resp.extend_from_slice(&0u16.to_be_bytes()); // nscount
    resp.extend_from_slice(&0u16.to_be_bytes()); // arcount
    resp.extend_from_slice(&query[12..q_end]);
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    resp.extend_from_slice(&ttl.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());
    resp
}

fn build_mock_servfail(query: &[u8]) -> Vec<u8> {
    let id = u16::from_be_bytes([query[0], query[1]]);
    let mut resp = Vec::with_capacity(12);
    resp.extend_from_slice(&id.to_be_bytes());
    resp.extend_from_slice(&(0x8180u16 | RCODE_SERVFAIL).to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp
}

fn build_mock_nxdomain_with_soa(query: &[u8], soa_min_ttl: u32) -> Vec<u8> {
    let id = u16::from_be_bytes([query[0], query[1]]);
    let mut pos = 12usize;
    while pos < query.len() && query[pos] != 0 {
        pos += 1 + query[pos] as usize;
    }
    let q_end = (pos + 5).min(query.len());
    let mut resp = Vec::with_capacity(128);
    resp.extend_from_slice(&id.to_be_bytes());
    resp.extend_from_slice(&(0x8180u16 | RCODE_NXDOMAIN).to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    resp.extend_from_slice(&0u16.to_be_bytes()); // ancount
    resp.extend_from_slice(&1u16.to_be_bytes()); // nscount
    resp.extend_from_slice(&0u16.to_be_bytes()); // arcount
    resp.extend_from_slice(&query[12..q_end]);

    // Authority SOA record with minimum = soa_min_ttl
    encode_dns_name("example.test", &mut resp);
    resp.extend_from_slice(&DNS_TYPE_SOA.to_be_bytes());
    resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    resp.extend_from_slice(&soa_min_ttl.to_be_bytes());
    let mut rdata = Vec::new();
    encode_dns_name("ns1.example.test", &mut rdata);
    encode_dns_name("admin.example.test", &mut rdata);
    rdata.extend_from_slice(&1u32.to_be_bytes());
    rdata.extend_from_slice(&3600u32.to_be_bytes());
    rdata.extend_from_slice(&600u32.to_be_bytes());
    rdata.extend_from_slice(&86400u32.to_be_bytes());
    rdata.extend_from_slice(&soa_min_ttl.to_be_bytes());
    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    resp.extend_from_slice(&rdata);
    resp
}

async fn spawn_mock_udp_upstream<F>(
    handler: F,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    tokio::sync::oneshot::Sender<()>,
)
where
    F: Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
{
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = sock.recv_from(&mut buf) => {
                    if let Ok((n, peer)) = res {
                        hits_c.fetch_add(1, Ordering::Relaxed);
                        let resp = handler(&buf[..n]);
                        let _ = sock.send_to(&resp, peer).await;
                    }
                }
            }
        }
    });
    (addr, hits, stop_tx)
}

#[test]
fn conformance_k8s_dns_1_1_0_version_soa_ns_and_negative_authority() {
    let reg = EndpointRegistry::new();
    let snap = reg.snapshot();
    let mut out = Vec::new();

    // 1. dns-version.cluster.local TXT -> "1.1.0"
    let q_ver = build_dns_query(0xA001, "dns-version.cluster.local", DNS_TYPE_TXT);
    assert!(handle_dns_packet(&q_ver, &snap, &mut out));
    let (id, flags, _qd, an, ns, _ar) = parse_header(&out);
    assert_eq!(id, 0xA001);
    assert_eq!(flags & 0x000F, RCODE_NOERROR);
    assert_eq!(an, 1);
    assert_eq!(ns, 0);
    assert!(
        String::from_utf8_lossy(&out).contains(K8S_DNS_SPEC_VERSION),
        "dns-version.cluster.local must return 1.1.0"
    );

    // 2. dns-version.cluster.local A -> NOERROR + 0 answers + SOA authority (RFC 4074 / RFC 2308)
    let q_ver_a = build_dns_query(0xA002, "dns-version.cluster.local", DNS_TYPE_A);
    assert!(handle_dns_packet(&q_ver_a, &snap, &mut out));
    let (_id, flags, _qd, an, ns, _ar) = parse_header(&out);
    assert_eq!(flags & 0x000F, RCODE_NOERROR);
    assert_eq!(an, 0);
    assert_eq!(ns, 1, "NODATA in cluster.local must carry SOA authority");

    // 3. cluster.local SOA & NS
    let q_soa = build_dns_query(0xA003, "cluster.local", DNS_TYPE_SOA);
    assert!(handle_dns_packet(&q_soa, &snap, &mut out));
    let (_id, flags, _qd, an, _ns, _ar) = parse_header(&out);
    assert_eq!(flags & 0x000F, RCODE_NOERROR);
    assert_eq!(an, 1);
    let wire_soa = String::from_utf8_lossy(&out);
    assert!(wire_soa.contains("ns") && wire_soa.contains("hostmaster"));

    let q_ns = build_dns_query(0xA004, "cluster.local", DNS_TYPE_NS);
    assert!(handle_dns_packet(&q_ns, &snap, &mut out));
    let (_id, flags, _qd, an, _ns, _ar) = parse_header(&out);
    assert_eq!(flags & 0x000F, RCODE_NOERROR);
    assert_eq!(an, 1);

    // 4. ns.dns.cluster.local A -> default 10.96.0.10
    let q_ns_a = build_dns_query(0xA005, "ns.dns.cluster.local", DNS_TYPE_A);
    assert!(handle_dns_packet(&q_ns_a, &snap, &mut out));
    assert_eq!(extract_a_records(&out), vec![Ipv4Addr::new(10, 96, 0, 10)]);

    // 5. NXDOMAIN inside cluster.local includes SOA authority
    let q_nx = build_dns_query(0xA006, "nonexistent.default.svc.cluster.local", DNS_TYPE_A);
    assert!(handle_dns_packet(&q_nx, &snap, &mut out));
    let (_id, flags, _qd, an, ns, _ar) = parse_header(&out);
    assert_eq!(flags & 0x000F, RCODE_NXDOMAIN);
    assert_eq!(an, 0);
    assert_eq!(ns, 1, "NXDOMAIN in cluster.local must carry SOA authority");
}

#[test]
fn conformance_edns0_opt_negotiation_and_badvers() {
    let reg = EndpointRegistry::new();
    let snap = reg.snapshot();
    let mut out = Vec::new();

    // EDNS0 version 0 with DO=1 -> OPT RR returned with DO=1
    let q_edns = build_dns_query_edns0(
        0xB001,
        "dns-version.cluster.local",
        DNS_TYPE_TXT,
        1232,
        0,
        true,
    );
    assert!(handle_dns_packet(&q_edns, &snap, &mut out));
    let (_id, flags, _qd, an, _ns, ar) = parse_header(&out);
    assert_eq!(flags & 0x000F, RCODE_NOERROR);
    assert_eq!(an, 1);
    assert_eq!(
        ar, 1,
        "EDNS0 query must receive OPT RR in Additional section"
    );
    let resp_opt = parse_edns0(&out).expect("OPT RR must be parseable");
    assert_eq!(resp_opt.version, 0);
    assert!(resp_opt.do_bit);

    // EDNS version 1 -> BADVERS (header RCODE=0, OPT extended RCODE=1 => 16)
    let q_v1 = build_dns_query_edns0(
        0xB002,
        "dns-version.cluster.local",
        DNS_TYPE_TXT,
        1232,
        1,
        false,
    );
    assert!(handle_dns_packet(&q_v1, &snap, &mut out));
    let (_id, flags, _qd, an, _ns, ar) = parse_header(&out);
    assert_eq!(flags & 0x000F, 0);
    assert_eq!(an, 0);
    assert_eq!(ar, 1);
    // Find OPT RR at the tail (11 bytes): [0, 0, 41, payload_hi, payload_lo, ext_rcode, version, ...]
    let opt_start = out.len() - 11;
    assert_eq!(out[opt_start], 0);
    assert_eq!(
        u16::from_be_bytes([out[opt_start + 1], out[opt_start + 2]]),
        DNS_TYPE_OPT
    );
    assert_eq!(out[opt_start + 5], 1, "BADVERS extended RCODE must be 1");
    assert_eq!(out[opt_start + 6], 0, "server EDNS version must be 0");
}

#[tokio::test]
async fn conformance_udp_truncation_tc1_and_tcp_fallback_for_large_headless_service() {
    let reg = EndpointRegistry::new();
    reg.upsert_k8s_service_json(
        "k8s/v1/services/default/big-headless".to_string(),
        &serde_json::to_vec(&json!({
            "metadata": { "name": "big-headless", "namespace": "default" },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "None",
                "ports": [{ "name": "http", "protocol": "TCP", "port": 80 }]
            }
        }))
        .unwrap(),
    );

    let mut endpoints = Vec::new();
    for i in 1..=60u8 {
        endpoints.push(json!({
            "addresses": [format!("10.244.1.{i}")],
            "conditions": { "ready": true },
            "hostname": format!("worker-{i:02}")
        }));
    }
    reg.upsert_k8s_endpoint_slice_json(
        "k8s/discovery.k8s.io/v1/endpointslices/default/big-headless-slice".to_string(),
        &serde_json::to_vec(&json!({
            "metadata": {
                "name": "big-headless-slice",
                "namespace": "default",
                "labels": { "kubernetes.io/service-name": "big-headless" }
            },
            "ports": [{ "name": "http", "protocol": "TCP", "port": 8080 }],
            "endpoints": endpoints
        }))
        .unwrap(),
    );

    let dns = DnsServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&reg)).unwrap();
    let addr = dns.local_addr();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = dns
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    let before_trunc = dns_metrics().truncated_total;

    // 1. Plain UDP (512-byte limit) -> TC=1 and len <= 512
    let q_plain = build_dns_query(0xC001, "big-headless.default.svc.cluster.local", DNS_TYPE_A);
    let resp_udp = udp_query(addr, &q_plain).await;
    let (_id, flags, _qd, an_udp, _ns, _ar) = parse_header(&resp_udp);
    assert!(
        resp_udp.len() <= 512,
        "plain UDP response must fit in 512 bytes"
    );
    assert_ne!(
        flags & FLAG_TC,
        0,
        "oversized plain UDP response must set TC=1"
    );
    assert!(an_udp > 0 && an_udp < 60);
    assert!(dns_metrics().truncated_total > before_trunc);

    // 2. EDNS0 UDP with 4096-byte payload -> all 60 A records fit with TC=0 + OPT RR
    let q_edns_big = build_dns_query_edns0(
        0xC002,
        "big-headless.default.svc.cluster.local",
        DNS_TYPE_A,
        4096,
        0,
        false,
    );
    let resp_edns = udp_query(addr, &q_edns_big).await;
    let (_id, flags_e, _qd, an_e, _ns, ar_e) = parse_header(&resp_edns);
    assert_eq!(
        flags_e & FLAG_TC,
        0,
        "4096-byte EDNS0 UDP must not truncate 60 A records"
    );
    assert_eq!(an_e, 60);
    assert_eq!(ar_e, 1);
    assert_eq!(extract_a_records(&resp_edns).len(), 60);

    // 3. TCP fallback -> all 60 A records with TC=0
    let resp_tcp = tcp_query(addr, &q_plain).await;
    let (_id, flags_t, _qd, an_t, _ns, _ar) = parse_header(&resp_tcp);
    assert_eq!(flags_t & FLAG_TC, 0);
    assert_eq!(an_t, 60);
    assert_eq!(extract_a_records(&resp_tcp).len(), 60);

    let _ = stop_tx.send(());
    let _ = srv.await;
}

#[test]
fn conformance_dual_stack_a_aaaa_pod_ip_srv_and_ip6_arpa_ptr() {
    let reg = EndpointRegistry::new();
    let svc_v6: Ipv6Addr = "fd00:10:96::42".parse().unwrap();
    let pod_v6: Ipv6Addr = "fd00:10:244::7".parse().unwrap();

    // Dual-stack ClusterIP service
    reg.upsert_k8s_service_json(
        "k8s/v1/services/prod/api".to_string(),
        &serde_json::to_vec(&json!({
            "metadata": { "name": "api", "namespace": "prod" },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "10.96.10.42",
                "clusterIPs": ["10.96.10.42", "fd00:10:96::42"],
                "ports": [{ "name": "https", "protocol": "TCP", "port": 443 }]
            }
        }))
        .unwrap(),
    );

    // IPv4-only ClusterIP service (for RFC 4074 NODATA on AAAA)
    reg.upsert_k8s_service_json(
        "k8s/v1/services/prod/v4only".to_string(),
        &serde_json::to_vec(&json!({
            "metadata": { "name": "v4only", "namespace": "prod" },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "10.96.10.99",
                "ports": [{ "name": "http", "protocol": "TCP", "port": 80 }]
            }
        }))
        .unwrap(),
    );

    // Dual-stack headless service + pod with hostname & subdomain
    reg.upsert_k8s_service_json(
        "k8s/v1/services/prod/db".to_string(),
        &serde_json::to_vec(&json!({
            "metadata": { "name": "db", "namespace": "prod" },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "None",
                "selector": { "app": "db" },
                "ports": [{ "name": "pg", "protocol": "TCP", "port": 5432 }]
            }
        }))
        .unwrap(),
    );
    reg.upsert_k8s_pod_json(
        "k8s/v1/pods/prod/db-0".to_string(),
        &serde_json::to_vec(&json!({
            "metadata": { "name": "db-0", "namespace": "prod", "labels": { "app": "db" } },
            "spec": { "hostname": "db-0", "subdomain": "db" },
            "status": {
                "phase": "Running",
                "podIP": "10.244.5.7",
                "podIPs": [{ "ip": "10.244.5.7" }, { "ip": "fd00:10:244::7" }],
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        }))
        .unwrap(),
    );

    let snap = reg.snapshot();
    let mut out = Vec::new();

    // ClusterIP dual-stack A + AAAA + ANY
    let q_a = build_dns_query(0xD001, "api.prod.svc.cluster.local", DNS_TYPE_A);
    assert!(handle_dns_packet(&q_a, &snap, &mut out));
    assert_eq!(extract_a_records(&out), vec![Ipv4Addr::new(10, 96, 10, 42)]);

    let q_aaaa = build_dns_query(0xD002, "api.prod.svc.cluster.local", DNS_TYPE_AAAA);
    assert!(handle_dns_packet(&q_aaaa, &snap, &mut out));
    assert_eq!(extract_aaaa_records(&out), vec![svc_v6]);

    let q_any = build_dns_query(0xD003, "api.prod.svc.cluster.local", DNS_TYPE_ANY);
    assert!(handle_dns_packet(&q_any, &snap, &mut out));
    assert_eq!(extract_a_records(&out), vec![Ipv4Addr::new(10, 96, 10, 42)]);
    assert_eq!(extract_aaaa_records(&out), vec![svc_v6]);

    // RFC 4074 NODATA: v4only queried for AAAA -> NOERROR, 0 answers, SOA authority
    let q_nodata = build_dns_query(0xD004, "v4only.prod.svc.cluster.local", DNS_TYPE_AAAA);
    assert!(handle_dns_packet(&q_nodata, &snap, &mut out));
    let (_id, flags, _qd, an, ns, _ar) = parse_header(&out);
    assert_eq!(flags & 0x000F, RCODE_NOERROR);
    assert_eq!(an, 0);
    assert_eq!(ns, 1);

    // Dual-stack headless + hostname.subdomain
    let q_hl_v6 = build_dns_query(0xD005, "db-0.db.prod.svc.cluster.local", DNS_TYPE_AAAA);
    assert!(handle_dns_packet(&q_hl_v6, &snap, &mut out));
    assert_eq!(extract_aaaa_records(&out), vec![pod_v6]);

    // Pod IP DNS for IPv6 (K8s DNS 1.1.0 dashed IPv6)
    let q_pod6 = build_dns_query(
        0xD006,
        "fd00-10-244--7.prod.pod.cluster.local",
        DNS_TYPE_AAAA,
    );
    assert!(handle_dns_packet(&q_pod6, &snap, &mut out));
    assert_eq!(extract_aaaa_records(&out), vec![pod_v6]);

    // Reverse ip6.arpa PTR for fd00:10:96::42
    // fd00:0010:0096:0000:0000:0000:0000:0042 reversed nibbles:
    let ptr_name = "2.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.9.0.0.0.1.0.0.0.0.d.f.ip6.arpa";
    let q_ptr6 = build_dns_query(0xD007, ptr_name, DNS_TYPE_PTR);
    assert!(handle_dns_packet(&q_ptr6, &snap, &mut out));
    let (_id, flags, _qd, an, _ns, _ar) = parse_header(&out);
    assert_eq!(flags & 0x000F, RCODE_NOERROR);
    assert_eq!(an, 1);
    let wire = String::from_utf8_lossy(&out);
    assert!(wire.contains("api") && wire.contains("prod"));

    // Headless SRV for _pg._tcp.db.prod.svc.cluster.local
    let q_srv = build_dns_query(0xD008, "_pg._tcp.db.prod.svc.cluster.local", DNS_TYPE_SRV);
    assert!(handle_dns_packet(&q_srv, &snap, &mut out));
    let (_id, flags, _qd, an, _ns, _ar) = parse_header(&out);
    assert_eq!(flags & 0x000F, RCODE_NOERROR);
    assert_eq!(an, 1);
    assert!(out.windows(2).any(|w| w == 5432u16.to_be_bytes()));
}

#[tokio::test]
async fn conformance_configmap_stub_domains_hosts_override_and_hot_reload() {
    let (up_corp, hits_corp, stop_corp) =
        spawn_mock_udp_upstream(|q| build_mock_a_response(q, Ipv4Addr::new(10, 50, 0, 1), 60))
            .await;
    let (up_sub, hits_sub, stop_sub) =
        spawn_mock_udp_upstream(|q| build_mock_a_response(q, Ipv4Addr::new(10, 50, 1, 1), 60))
            .await;
    let (up_default, hits_def, stop_def) =
        spawn_mock_udp_upstream(|q| build_mock_a_response(q, Ipv4Addr::new(198, 51, 100, 9), 60))
            .await;

    let reg = EndpointRegistry::new();
    // Initial ConfigMap (kube-system/tachyk-dns)
    let cm_v1 = serde_json::to_vec(&json!({
        "metadata": { "name": "tachyk-dns", "namespace": "kube-system" },
        "data": {
            "stubDomains": serde_json::to_string(&json!({
                "corp.internal": [up_corp.to_string()],
                "sub.corp.internal": [up_sub.to_string()]
            })).unwrap(),
            "upstreamNameservers": serde_json::to_string(&json!([up_default.to_string()])).unwrap(),
            "hosts": "10.99.0.10 static-db.internal
fd00::99 static-db.internal
"
        }
    }))
    .unwrap();
    reg.upsert_k8s_configmap_json(
        "k8s/v1/configmaps/kube-system/tachyk-dns".to_string(),
        &cm_v1,
    );

    let dns = DnsServer::bind_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&reg),
        vec![],
        1024,
    )
    .unwrap();
    let addr = dns.local_addr();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = dns
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    // 1. Static host override (A and AAAA) answered locally without upstream hits
    let r_host4 = udp_query(
        addr,
        &build_dns_query(0xE001, "static-db.internal", DNS_TYPE_A),
    )
    .await;
    assert_eq!(
        extract_a_records(&r_host4),
        vec![Ipv4Addr::new(10, 99, 0, 10)]
    );
    let r_host6 = udp_query(
        addr,
        &build_dns_query(0xE002, "static-db.internal", DNS_TYPE_AAAA),
    )
    .await;
    assert_eq!(
        extract_aaaa_records(&r_host6),
        vec!["fd00::99".parse::<Ipv6Addr>().unwrap()]
    );

    // 2. Longest-suffix stub domain match: sub.corp.internal -> up_sub, corp.internal -> up_corp
    let r_sub = udp_query(
        addr,
        &build_dns_query(0xE003, "api.sub.corp.internal", DNS_TYPE_A),
    )
    .await;
    assert_eq!(extract_a_records(&r_sub), vec![Ipv4Addr::new(10, 50, 1, 1)]);
    assert_eq!(hits_sub.load(Ordering::Relaxed), 1);

    let r_corp = udp_query(
        addr,
        &build_dns_query(0xE004, "git.corp.internal", DNS_TYPE_A),
    )
    .await;
    assert_eq!(
        extract_a_records(&r_corp),
        vec![Ipv4Addr::new(10, 50, 0, 1)]
    );
    assert_eq!(hits_corp.load(Ordering::Relaxed), 1);

    // 3. Other external domain -> ConfigMap upstreamNameservers (up_default)
    let r_ext = udp_query(
        addr,
        &build_dns_query(0xE005, "public.example.org", DNS_TYPE_A),
    )
    .await;
    assert_eq!(
        extract_a_records(&r_ext),
        vec![Ipv4Addr::new(198, 51, 100, 9)]
    );
    assert_eq!(hits_def.load(Ordering::Relaxed), 1);

    // 4. Hot-reload ConfigMap with updated host IP — takes effect immediately without restart
    let cm_v2 = serde_json::to_vec(&json!({
        "metadata": { "name": "tachyk-dns", "namespace": "kube-system" },
        "data": {
            "hosts": "10.99.0.20 static-db.internal
10.99.0.30 fresh-host.internal
"
        }
    }))
    .unwrap();
    reg.upsert_k8s_configmap_json(
        "k8s/v1/configmaps/kube-system/tachyk-dns".to_string(),
        &cm_v2,
    );

    let r_reloaded = udp_query(
        addr,
        &build_dns_query(0xE006, "static-db.internal", DNS_TYPE_A),
    )
    .await;
    assert_eq!(
        extract_a_records(&r_reloaded),
        vec![Ipv4Addr::new(10, 99, 0, 20)]
    );
    let r_fresh = udp_query(
        addr,
        &build_dns_query(0xE007, "fresh-host.internal", DNS_TYPE_A),
    )
    .await;
    assert_eq!(
        extract_a_records(&r_fresh),
        vec![Ipv4Addr::new(10, 99, 0, 30)]
    );

    let _ = stop_tx.send(());
    let _ = stop_corp.send(());
    let _ = stop_sub.send(());
    let _ = stop_def.send(());
    let _ = srv.await;
}

#[test]
fn conformance_coredns_corefile_parsing() {
    let cm = serde_json::to_vec(&json!({
        "metadata": { "name": "coredns", "namespace": "kube-system" },
        "data": {
            "Corefile": ".:53 {
    errors
    hosts {
        10.77.0.1 legacy.local
        fallthrough
    }
    forward . 1.1.1.1 8.8.8.8:5353
}
corp.local:53 {
    forward . 10.0.0.53
}
"
        }
    }))
    .unwrap();

    let cfg = DnsRuntimeConfig::from_configmap_json(&cm).expect("Corefile must parse");
    assert_eq!(
        cfg.lookup_host("legacy.local"),
        Some(&[IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1))][..])
    );
    assert_eq!(
        cfg.upstream_nameservers,
        vec![
            "1.1.1.1:53".parse::<SocketAddr>().unwrap(),
            "8.8.8.8:5353".parse::<SocketAddr>().unwrap(),
        ]
    );
    assert_eq!(
        cfg.match_stub_domain("svc.corp.local"),
        Some(&["10.0.0.53:53".parse::<SocketAddr>().unwrap()][..])
    );
}

#[tokio::test]
async fn conformance_multi_upstream_failover_and_ttl_positive_negative_cache() {
    // Primary returns SERVFAIL; secondary returns a 1s TTL A record (or 1s SOA NXDOMAIN for "missing.*")
    let (up_fail, hits_fail, stop_fail) = spawn_mock_udp_upstream(build_mock_servfail).await;
    let (up_ok, hits_ok, stop_ok) = spawn_mock_udp_upstream(|q| {
        if String::from_utf8_lossy(q).contains("missing") {
            build_mock_nxdomain_with_soa(q, 1)
        } else {
            build_mock_a_response(q, Ipv4Addr::new(203, 0, 113, 55), 1)
        }
    })
    .await;

    let reg = EndpointRegistry::new();
    let dns = DnsServer::bind_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&reg),
        vec![up_fail, up_ok],
        256,
    )
    .unwrap();
    let addr = dns.local_addr();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = dns
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    let m0 = dns_metrics();

    // 1. First query fails over from up_fail (SERVFAIL) -> up_ok (NOERROR, TTL=1s)
    let r1 = udp_query(
        addr,
        &build_dns_query(0xF001, "cached.example.test", DNS_TYPE_A),
    )
    .await;
    assert_eq!(extract_a_records(&r1), vec![Ipv4Addr::new(203, 0, 113, 55)]);
    assert_eq!(hits_fail.load(Ordering::Relaxed), 1);
    assert_eq!(hits_ok.load(Ordering::Relaxed), 1);
    assert!(dns_metrics().upstream_errors_total > m0.upstream_errors_total);

    // 2. Immediate second query with different ID -> served from cache (0 extra upstream hits!)
    let r2 = udp_query(
        addr,
        &build_dns_query(0xF002, "cached.example.test", DNS_TYPE_A),
    )
    .await;
    let (id2, _, _, _, _, _) = parse_header(&r2);
    assert_eq!(
        id2, 0xF002,
        "cached response must rewrite query transaction ID"
    );
    assert_eq!(extract_a_records(&r2), vec![Ipv4Addr::new(203, 0, 113, 55)]);
    assert_eq!(hits_ok.load(Ordering::Relaxed), 1, "must be a cache hit");
    assert!(dns_metrics().cache_hits_total > m0.cache_hits_total);

    // 3. Negative cache: NXDOMAIN with SOA minimum=1s is cached on repeat query
    let n1 = udp_query(
        addr,
        &build_dns_query(0xF003, "missing.example.test", DNS_TYPE_A),
    )
    .await;
    assert_eq!(parse_header(&n1).1 & 0x000F, RCODE_NXDOMAIN);
    assert_eq!(hits_ok.load(Ordering::Relaxed), 2);

    let n2 = udp_query(
        addr,
        &build_dns_query(0xF004, "missing.example.test", DNS_TYPE_A),
    )
    .await;
    assert_eq!(parse_header(&n2).0, 0xF004);
    assert_eq!(parse_header(&n2).1 & 0x000F, RCODE_NXDOMAIN);
    assert_eq!(
        hits_ok.load(Ordering::Relaxed),
        2,
        "NXDOMAIN must be served from negative cache"
    );

    // 4. Wait >1.1s for 1s TTL expiration -> must re-query upstream
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let r3 = udp_query(
        addr,
        &build_dns_query(0xF005, "cached.example.test", DNS_TYPE_A),
    )
    .await;
    assert_eq!(extract_a_records(&r3), vec![Ipv4Addr::new(203, 0, 113, 55)]);
    assert_eq!(
        hits_ok.load(Ordering::Relaxed),
        3,
        "expired entry must re-query upstream"
    );

    let _ = stop_tx.send(());
    let _ = stop_fail.send(());
    let _ = stop_ok.send(());
    let _ = srv.await;
}

#[tokio::test]
async fn conformance_external_name_chases_external_upstream_target() {
    let (up_addr, _hits, stop_up) =
        spawn_mock_udp_upstream(|q| build_mock_a_response(q, Ipv4Addr::new(192, 0, 2, 88), 60))
            .await;

    let reg = EndpointRegistry::new();
    reg.upsert_external_name(
        "default".to_string(),
        "partner-api".to_string(),
        "api.partner.example.net".to_string(),
    );

    let dns = DnsServer::bind_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&reg),
        vec![up_addr],
        64,
    )
    .unwrap();
    let addr = dns.local_addr();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = dns
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    // CNAME query returns only CNAME
    let r_cn = udp_query(
        addr,
        &build_dns_query(
            0xF101,
            "partner-api.default.svc.cluster.local",
            DNS_TYPE_CNAME,
        ),
    )
    .await;
    assert_eq!(parse_header(&r_cn).3, 1);

    // A query chases CNAME upstream and returns CNAME + A
    let r_a = udp_query(
        addr,
        &build_dns_query(0xF102, "partner-api.default.svc.cluster.local", DNS_TYPE_A),
    )
    .await;
    assert_eq!(parse_header(&r_a).3, 2);
    assert_eq!(extract_a_records(&r_a), vec![Ipv4Addr::new(192, 0, 2, 88)]);

    let _ = stop_tx.send(());
    let _ = stop_up.send(());
    let _ = srv.await;
}

#[tokio::test]
async fn conformance_upstream_udp_tc1_retries_over_tcp() {
    // Mock upstream: UDP returns TC=1 with 0 answers, TCP returns full A record
    // UDP and TCP port spaces are independent, so an ephemeral UDP port can
    // already be taken by an unrelated TCP listener (AddrInUse). Retry with a
    // fresh ephemeral port until both sockets bind on the same port.
    let (udp_sock, tcp_listener) = {
        let mut bound = None;
        for _ in 0..64 {
            let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let candidate = udp_sock.local_addr().unwrap();
            match TcpListener::bind(candidate).await {
                Ok(tcp_listener) => {
                    bound = Some((udp_sock, tcp_listener));
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(err) => panic!("failed to bind mock upstream TCP listener: {err}"),
            }
        }
        bound.expect("could not bind mock upstream UDP and TCP sockets on the same port")
    };
    let up_addr = udp_sock.local_addr().unwrap();
    let (stop_up_tx, mut stop_up_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            tokio::select! {
                _ = &mut stop_up_rx => break,
                res = udp_sock.recv_from(&mut buf) => {
                    if let Ok((n, peer)) = res {
                        let mut resp = build_mock_a_response(&buf[..n], Ipv4Addr::new(198, 51, 100, 1), 60);
                        // Truncate and set TC=1
                        let flags = u16::from_be_bytes([resp[2], resp[3]]) | FLAG_TC;
                        resp[2..4].copy_from_slice(&flags.to_be_bytes());
                        let _ = udp_sock.send_to(&resp, peer).await;
                    }
                }
                res = tcp_listener.accept() => {
                    if let Ok((mut stream, _)) = res {
                        tokio::spawn(async move {
                            let mut len_b = [0u8; 2];
                            if stream.read_exact(&mut len_b).await.is_ok() {
                                let mut q = vec![0u8; u16::from_be_bytes(len_b) as usize];
                                if stream.read_exact(&mut q).await.is_ok() {
                                    let resp = build_mock_a_response(&q, Ipv4Addr::new(198, 51, 100, 77), 60);
                                    let _ = stream.write_all(&(resp.len() as u16).to_be_bytes()).await;
                                    let _ = stream.write_all(&resp).await;
                                }
                            }
                        });
                    }
                }
            }
        }
    });

    let reg = EndpointRegistry::new();
    let dns = DnsServer::bind_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&reg),
        vec![up_addr],
        64,
    )
    .unwrap();
    let addr = dns.local_addr();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = dns
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    let resp = udp_query(
        addr,
        &build_dns_query(0xF201, "big.external.test", DNS_TYPE_A),
    )
    .await;
    assert_eq!(parse_header(&resp).1 & FLAG_TC, 0);
    assert_eq!(
        extract_a_records(&resp),
        vec![Ipv4Addr::new(198, 51, 100, 77)]
    );

    let _ = stop_tx.send(());
    let _ = stop_up_tx.send(());
    let _ = srv.await;
}

#[test]
fn conformance_dns_cache_bounded_lru_eviction_and_never_caches_servfail() {
    let cache = DnsCache::new(32); // 2 entries per shard across 16 shards
    let q_sf = build_dns_query(1, "bad.test", DNS_TYPE_A);
    let sf_resp = build_mock_servfail(&q_sf);
    cache.insert("bad.test", DNS_TYPE_A, DNS_CLASS_IN, &sf_resp);
    assert!(cache.get("bad.test", DNS_TYPE_A, DNS_CLASS_IN, 2).is_none());

    for i in 0..200u32 {
        let name = format!("host-{i}.cache.test");
        let q = build_dns_query(i as u16, &name, DNS_TYPE_A);
        let resp = build_mock_a_response(&q, Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8), 60);
        cache.insert(&name, DNS_TYPE_A, DNS_CLASS_IN, &resp);
    }
    assert!(
        cache.len() <= 32,
        "cache must stay strictly bounded at max_entries (got {})",
        cache.len()
    );
}
