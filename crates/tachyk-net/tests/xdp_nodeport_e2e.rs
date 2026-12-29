//! End-to-end correctness tests for the XDP NodePort/ClusterIP fast path.
//!
//! Includes portable tests (always run) and live Linux kernel tests (verifier load,
//! BPF_PROG_TEST_RUN packet/checksum validation, and real netns+veth TCP/UDP
//! round-trip DNAT + TCX egress rev-NAT) that run automatically when privileged
//! (CAP_BPF + CAP_NET_ADMIN) and skip cleanly in unprivileged environments.

use serde_json::json;
use std::net::{Ipv4Addr, SocketAddr};
use tachyk_net::{
    EndpointRegistry, XDP_PASS, XdpAttachMode, XdpNodePortConfig, XdpNodePortFastPath,
    rfc1624_csum_replace2, rfc1624_csum_replace4, xdp_nodeport_global_metrics,
};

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

fn build_ipv4_tcp_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + 20 + payload.len()) as u16;
    let mut frame = vec![0u8; 14 + total_len as usize];
    frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&total_len.to_be_bytes());
    frame[22] = 64;
    frame[23] = 6;
    frame[26..30].copy_from_slice(&src_ip.octets());
    frame[30..34].copy_from_slice(&dst_ip.octets());
    let ip_csum = rfc1071_checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_ne_bytes());
    frame[34..36].copy_from_slice(&sport.to_be_bytes());
    frame[36..38].copy_from_slice(&dport.to_be_bytes());
    frame[46] = 0x50;
    frame[47] = 0x02;
    frame[48..50].copy_from_slice(&65535u16.to_be_bytes());
    frame[54..].copy_from_slice(payload);
    let tcp_len = (20 + payload.len()) as u16;
    let mut pseudo = Vec::with_capacity(12 + tcp_len as usize);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&tcp_len.to_be_bytes());
    pseudo.extend_from_slice(&frame[34..]);
    let tcp_csum = rfc1071_checksum(&pseudo);
    frame[50..52].copy_from_slice(&tcp_csum.to_ne_bytes());
    frame
}

fn build_ipv4_udp_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut frame = vec![0u8; 14 + total_len as usize];
    frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&total_len.to_be_bytes());
    frame[22] = 64;
    frame[23] = 17;
    frame[26..30].copy_from_slice(&src_ip.octets());
    frame[30..34].copy_from_slice(&dst_ip.octets());
    let ip_csum = rfc1071_checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_ne_bytes());
    frame[34..36].copy_from_slice(&sport.to_be_bytes());
    frame[36..38].copy_from_slice(&dport.to_be_bytes());
    frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
    frame[42..].copy_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + udp_len as usize);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&frame[34..]);
    let mut udp_csum = rfc1071_checksum(&pseudo);
    if udp_csum == 0 {
        udp_csum = 0xffff;
    }
    frame[40..42].copy_from_slice(&udp_csum.to_ne_bytes());
    frame
}

fn verify_ipv4_tcp_checksums(frame: &[u8]) {
    assert_eq!(
        rfc1071_checksum(&frame[14..34]),
        0,
        "invalid IPv4 header checksum"
    );
    let tcp_len = (frame.len() - 34) as u16;
    let mut pseudo = Vec::with_capacity(12 + tcp_len as usize);
    pseudo.extend_from_slice(&frame[26..30]);
    pseudo.extend_from_slice(&frame[30..34]);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&tcp_len.to_be_bytes());
    pseudo.extend_from_slice(&frame[34..]);
    assert_eq!(rfc1071_checksum(&pseudo), 0, "invalid TCP checksum");
}

fn verify_ipv4_udp_checksums(frame: &[u8]) {
    assert_eq!(
        rfc1071_checksum(&frame[14..34]),
        0,
        "invalid IPv4 header checksum"
    );
    let udp_csum = u16::from_ne_bytes([frame[40], frame[41]]);
    if udp_csum != 0 {
        let udp_len = (frame.len() - 34) as u16;
        let mut pseudo = Vec::with_capacity(12 + udp_len as usize);
        pseudo.extend_from_slice(&frame[26..30]);
        pseudo.extend_from_slice(&frame[30..34]);
        pseudo.push(0);
        pseudo.push(17);
        pseudo.extend_from_slice(&udp_len.to_be_bytes());
        pseudo.extend_from_slice(&frame[34..]);
        assert_eq!(rfc1071_checksum(&pseudo), 0, "invalid UDP checksum");
    }
}

#[test]
fn xdp_rfc1624_checksum_property_test() {
    for i in 0u32..250 {
        let src = Ipv4Addr::new(10, 200, (i % 250) as u8, ((i * 7) % 250) as u8 + 1);
        let dst = Ipv4Addr::new(10, 96, 0, (i % 200) as u8 + 1);
        let new_dst = Ipv4Addr::new(10, 244, (i % 16) as u8, ((i * 13) % 240) as u8 + 1);
        let sport = 10000 + (i as u16) * 17;
        let dport = 30000 + (i as u16);
        let new_dport = 8000 + (i as u16);
        let payload = format!("xdp-check-{i}");

        let mut frame = build_ipv4_tcp_frame(src, dst, sport, dport, payload.as_bytes());
        verify_ipv4_tcp_checksums(&frame);

        let old_ip_csum = u16::from_ne_bytes([frame[24], frame[25]]);
        let old_tcp_csum = u16::from_ne_bytes([frame[50], frame[51]]);
        let old_d = u32::from_ne_bytes(dst.octets());
        let new_d = u32::from_ne_bytes(new_dst.octets());

        let new_ip_csum = rfc1624_csum_replace4(old_ip_csum, old_d, new_d);
        let tcp_c1 = rfc1624_csum_replace4(old_tcp_csum, old_d, new_d);
        let tcp_c2 = rfc1624_csum_replace2(tcp_c1, dport.to_be(), new_dport.to_be());

        frame[24..26].copy_from_slice(&new_ip_csum.to_ne_bytes());
        frame[30..34].copy_from_slice(&new_dst.octets());
        frame[36..38].copy_from_slice(&new_dport.to_be_bytes());
        frame[50..52].copy_from_slice(&tcp_c2.to_ne_bytes());
        verify_ipv4_tcp_checksums(&frame);
    }
}

#[test]
fn xdp_map_sync_handles_nodeport_clusterip_health_and_affinity() {
    let xdp = XdpNodePortFastPath::new(XdpNodePortConfig {
        interface: Some("tachyk-missing-iface99".to_string()),
        ..Default::default()
    });
    assert_eq!(xdp.mode(), XdpAttachMode::Fallback);

    let reg = EndpointRegistry::new();
    reg.upsert_k8s_service_json(
        "k8s/v1/services/prod/api".to_string(),
        serde_json::to_vec(&json!({
            "metadata": { "name": "api", "namespace": "prod" },
            "spec": {
                "type": "NodePort",
                "clusterIP": "10.96.1.10",
                "sessionAffinity": "ClientIP",
                "ports": [
                    { "name": "http", "protocol": "TCP", "port": 80, "targetPort": 8080, "nodePort": 30080 },
                    { "name": "dns", "protocol": "UDP", "port": 53, "targetPort": 5353, "nodePort": 30053 }
                ]
            }
        }))
        .unwrap()
        .as_slice(),
    );
    reg.upsert_k8s_endpoint_slice_json(
        "k8s/discovery.k8s.io/v1/endpointslices/prod/api-1".to_string(),
        serde_json::to_vec(&json!({
            "metadata": {
                "name": "api-1",
                "namespace": "prod",
                "labels": { "kubernetes.io/service-name": "api" }
            },
            "ports": [
                { "name": "http", "port": 8080, "protocol": "TCP" },
                { "name": "dns", "port": 5353, "protocol": "UDP" }
            ],
            "endpoints": [
                { "addresses": ["10.244.1.10"], "conditions": { "ready": true } },
                { "addresses": ["10.244.1.11"], "conditions": { "ready": true } },
                { "addresses": ["10.244.1.99"], "conditions": { "ready": false } }
            ]
        }))
        .unwrap()
        .as_slice(),
    );

    let before = xdp_nodeport_global_metrics();
    let r1 = xdp.sync_snapshot(&reg.snapshot());
    assert_eq!(r1.nodeport_services, 2);
    assert_eq!(r1.clusterip_services, 2);
    // Unhealthy endpoint 10.244.1.99 (ready: false) must be excluded (2 ready * 2 ports = 4).
    assert_eq!(r1.total_backends, 4);
    assert!(xdp_nodeport_global_metrics().syncs_fallback > before.syncs_fallback);

    let c1 = Ipv4Addr::new(198, 51, 100, 5);
    let pick1 = xdp.lookup_shadow(Ipv4Addr::new(203, 0, 113, 1), 30080, 6, c1);
    let pick2 = xdp.lookup_shadow(Ipv4Addr::new(203, 0, 113, 1), 30080, 6, c1);
    assert_eq!(pick1, pick2);
    assert_ne!(pick1.unwrap().0, Ipv4Addr::new(10, 244, 1, 99));

    // Mark all endpoints unready -> service pruned from XDP maps.
    reg.upsert_k8s_endpoint_slice_json(
        "k8s/discovery.k8s.io/v1/endpointslices/prod/api-1".to_string(),
        serde_json::to_vec(&json!({
            "metadata": {
                "name": "api-1",
                "namespace": "prod",
                "labels": { "kubernetes.io/service-name": "api" }
            },
            "ports": [
                { "name": "http", "port": 8080, "protocol": "TCP" },
                { "name": "dns", "port": 5353, "protocol": "UDP" }
            ],
            "endpoints": [
                { "addresses": ["10.244.1.10"], "conditions": { "ready": false } }
            ]
        }))
        .unwrap()
        .as_slice(),
    );
    let r2 = xdp.sync_snapshot(&reg.snapshot());
    assert_eq!(r2.nodeport_services, 0);
    assert_eq!(r2.total_backends, 0);
    assert_eq!(
        xdp.lookup_shadow(Ipv4Addr::new(203, 0, 113, 1), 30080, 6, c1),
        None
    );
}

#[cfg(target_os = "linux")]
mod linux_kernel_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    fn has_root_privs() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    struct VethGuard {
        iface: String,
        netns: Option<String>,
        lo_ip: Option<String>,
    }

    impl Drop for VethGuard {
        fn drop(&mut self) {
            let _ = Command::new("ip")
                .args(["link", "del", &self.iface])
                .status();
            if let Some(ref ns) = self.netns {
                let _ = Command::new("ip").args(["netns", "del", ns]).status();
            }
            if let Some(ref ip) = self.lo_ip {
                let _ = Command::new("ip")
                    .args(["addr", "del", ip, "dev", "lo"])
                    .status();
            }
        }
    }

    #[test]
    fn xdp_kernel_verifier_and_prog_test_run_dnat_tcp_and_udp() {
        if !has_root_privs() {
            eprintln!("skipping privileged XDP kernel test (not root)");
            return;
        }
        let pid = std::process::id();
        let if0 = format!("txdp{pid}a");
        let if1 = format!("txdp{pid}b");
        let _guard = VethGuard {
            iface: if0.clone(),
            netns: None,
            lo_ip: None,
        };
        assert!(
            Command::new("ip")
                .args(["link", "add", &if0, "type", "veth", "peer", "name", &if1])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("ip")
                .args(["link", "set", &if0, "up"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("ip")
                .args(["link", "set", &if1, "up"])
                .status()
                .unwrap()
                .success()
        );

        let xdp = XdpNodePortFastPath::new(XdpNodePortConfig {
            interface: Some(if0.clone()),
            ..Default::default()
        });
        assert!(
            xdp.mode().is_active(),
            "expected Native or Generic XDP mode, got {:?} ({:?})",
            xdp.mode(),
            xdp.fallback_reason()
        );
        eprintln!("XDP attached to {if0} in mode: {:?}", xdp.mode());

        let reg = EndpointRegistry::new();
        reg.upsert_k8s_service_json(
            "k8s/v1/services/default/echo".to_string(),
            serde_json::to_vec(&json!({
                "metadata": { "name": "echo", "namespace": "default" },
                "spec": {
                    "type": "NodePort",
                    "clusterIP": "10.96.0.42",
                    "sessionAffinity": "ClientIP",
                    "ports": [
                        { "name": "http", "protocol": "TCP", "port": 80, "targetPort": 8080, "nodePort": 30080 },
                        { "name": "udp", "protocol": "UDP", "port": 8081, "targetPort": 9091, "nodePort": 30081 }
                    ]
                }
            }))
            .unwrap()
            .as_slice(),
        );
        reg.upsert_k8s_endpoint_slice_json(
            "k8s/discovery.k8s.io/v1/endpointslices/default/echo-1".to_string(),
            serde_json::to_vec(&json!({
                "metadata": {
                    "name": "echo-1",
                    "namespace": "default",
                    "labels": { "kubernetes.io/service-name": "echo" }
                },
                "ports": [
                    { "name": "http", "port": 8080, "protocol": "TCP" },
                    { "name": "udp", "port": 9091, "protocol": "UDP" }
                ],
                "endpoints": [
                    { "addresses": ["10.244.0.11"], "conditions": { "ready": true } },
                    { "addresses": ["10.244.0.12"], "conditions": { "ready": true } }
                ]
            }))
            .unwrap()
            .as_slice(),
        );
        let rep = xdp.sync_snapshot(&reg.snapshot());
        assert_eq!(rep.nodeport_services, 2);
        assert_eq!(rep.clusterip_services, 2);

        // 1. TCP NodePort DNAT + ClientIP session affinity + valid checksums.
        let tcp_in = build_ipv4_tcp_frame(
            Ipv4Addr::new(10, 200, 0, 9),
            Ipv4Addr::new(10, 200, 0, 2),
            54321,
            30080,
            b"GET / HTTP/1.1\r\n",
        );
        let mut first_dst = None;
        for _ in 0..16 {
            let (action, out) = xdp.test_run_packet(&tcp_in).expect("BPF_PROG_TEST_RUN TCP");
            assert_eq!(action, XDP_PASS);
            let dst_ip = Ipv4Addr::new(out[30], out[31], out[32], out[33]);
            let dst_port = u16::from_be_bytes([out[36], out[37]]);
            assert!(
                dst_ip == Ipv4Addr::new(10, 244, 0, 11) || dst_ip == Ipv4Addr::new(10, 244, 0, 12),
                "unexpected rewritten dst_ip: {dst_ip}"
            );
            assert_eq!(dst_port, 8080);
            verify_ipv4_tcp_checksums(&out);
            if let Some(prev) = first_dst {
                assert_eq!(
                    prev, dst_ip,
                    "ClientIP session affinity must stick to one backend"
                );
            } else {
                first_dst = Some(dst_ip);
            }
        }

        // 2. UDP NodePort DNAT + valid checksums.
        let udp_in = build_ipv4_udp_frame(
            Ipv4Addr::new(10, 200, 0, 9),
            Ipv4Addr::new(10, 200, 0, 2),
            55000,
            30081,
            b"ping-udp",
        );
        let (udp_act, udp_out) = xdp.test_run_packet(&udp_in).expect("BPF_PROG_TEST_RUN UDP");
        assert_eq!(udp_act, XDP_PASS);
        let udp_dst_ip = Ipv4Addr::new(udp_out[30], udp_out[31], udp_out[32], udp_out[33]);
        assert!(
            udp_dst_ip == Ipv4Addr::new(10, 244, 0, 11)
                || udp_dst_ip == Ipv4Addr::new(10, 244, 0, 12)
        );
        assert_eq!(u16::from_be_bytes([udp_out[36], udp_out[37]]), 9091);
        verify_ipv4_udp_checksums(&udp_out);

        // 3. Non-service packet passes untouched.
        let non_svc = build_ipv4_tcp_frame(
            Ipv4Addr::new(10, 200, 0, 9),
            Ipv4Addr::new(10, 200, 0, 2),
            54321,
            22,
            b"ssh",
        );
        let (pass_act, pass_out) = xdp
            .test_run_packet(&non_svc)
            .expect("BPF_PROG_TEST_RUN pass");
        assert_eq!(pass_act, XDP_PASS);
        assert_eq!(pass_out, non_svc);

        // 4. Unhealthy endpoints removed -> packet passes untouched.
        reg.upsert_k8s_endpoint_slice_json(
            "k8s/discovery.k8s.io/v1/endpointslices/default/echo-1".to_string(),
            serde_json::to_vec(&json!({
                "metadata": {
                    "name": "echo-1",
                    "namespace": "default",
                    "labels": { "kubernetes.io/service-name": "echo" }
                },
                "ports": [{ "name": "http", "port": 8080, "protocol": "TCP" }],
                "endpoints": []
            }))
            .unwrap()
            .as_slice(),
        );
        xdp.sync_snapshot(&reg.snapshot());
        let (empty_act, empty_out) = xdp
            .test_run_packet(&tcp_in)
            .expect("BPF_PROG_TEST_RUN empty");
        assert_eq!(empty_act, XDP_PASS);
        assert_eq!(empty_out, tcp_in);

        let stats = xdp.refresh_stats();
        assert!(
            stats.packets_dnat >= 17,
            "expected >=17 dnat packets, got {stats:?}"
        );
        assert!(
            stats.packets_pass >= 2,
            "expected >=2 pass packets, got {stats:?}"
        );
        assert!(stats.bytes_dnat > 0);
    }

    #[test]
    fn xdp_live_netns_veth_tcp_and_udp_end_to_end() {
        if !has_root_privs() {
            eprintln!("skipping privileged live netns XDP test (not root)");
            return;
        }
        let pid = std::process::id();
        let ns = format!("txdp-ns-{pid}");
        let host_if = format!("txh{pid}");
        let peer_if = format!("txp{pid}");
        let backend_ip = Ipv4Addr::new(10, 244, 99, 10);
        let lo_cidr = format!("{backend_ip}/32");
        let _guard = VethGuard {
            iface: host_if.clone(),
            netns: Some(ns.clone()),
            lo_ip: Some(lo_cidr.clone()),
        };

        let run = |args: &[&str]| {
            let st = Command::new("ip").args(args).status().unwrap();
            assert!(st.success(), "ip {:?} failed", args);
        };
        run(&["netns", "add", &ns]);
        run(&[
            "link", "add", &host_if, "type", "veth", "peer", "name", &peer_if,
        ]);
        run(&["link", "set", &peer_if, "netns", &ns]);
        run(&["addr", "add", "10.203.0.2/24", "dev", &host_if]);
        run(&["link", "set", &host_if, "up"]);
        run(&["addr", "add", &lo_cidr, "dev", "lo"]);
        run(&["netns", "exec", &ns, "ip", "link", "set", "lo", "up"]);
        run(&[
            "netns",
            "exec",
            &ns,
            "ip",
            "addr",
            "add",
            "10.203.0.1/24",
            "dev",
            &peer_if,
        ]);
        run(&["netns", "exec", &ns, "ip", "link", "set", &peer_if, "up"]);
        run(&[
            "netns",
            "exec",
            &ns,
            "ip",
            "route",
            "add",
            "default",
            "via",
            "10.203.0.2",
        ]);

        let _ = Command::new("ip")
            .args([
                "netns", "exec", &ns, "ethtool", "-K", &peer_if, "tx", "off", "rx", "off",
            ])
            .status();

        let tcp_listener = TcpListener::bind(SocketAddr::from((backend_ip, 18080))).unwrap();
        tcp_listener.set_nonblocking(true).unwrap();
        let udp_socket = UdpSocket::bind(SocketAddr::from((backend_ip, 18081))).unwrap();
        udp_socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));

        let stop_tcp = Arc::clone(&stop);
        let tcp_thread = std::thread::spawn(move || {
            while !stop_tcp.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = tcp_listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 256];
                    if let Ok(n) = stream.read(&mut buf)
                        && n > 0
                    {
                        let _ = stream.write_all(&buf[..n]);
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });

        let stop_udp = Arc::clone(&stop);
        let udp_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            while !stop_udp.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = udp_socket.recv_from(&mut buf) {
                    let _ = udp_socket.send_to(&buf[..n], peer);
                }
            }
        });

        let xdp = XdpNodePortFastPath::new(XdpNodePortConfig {
            interface: Some(host_if.clone()),
            ..Default::default()
        });
        assert!(
            xdp.mode().is_active(),
            "XDP failed to attach to veth: {:?}",
            xdp.fallback_reason()
        );
        eprintln!(
            "Live netns XDP attached to {host_if} in mode: {:?}",
            xdp.mode()
        );

        let reg = EndpointRegistry::new();
        reg.upsert_k8s_service_json(
            "k8s/v1/services/default/live-echo".to_string(),
            serde_json::to_vec(&json!({
                "metadata": { "name": "live-echo", "namespace": "default" },
                "spec": {
                    "type": "NodePort",
                    "clusterIP": "10.96.9.9",
                    "ports": [
                        { "name": "tcp", "protocol": "TCP", "port": 80, "targetPort": 18080, "nodePort": 31080 },
                        { "name": "udp", "protocol": "UDP", "port": 81, "targetPort": 18081, "nodePort": 31081 }
                    ]
                }
            }))
            .unwrap()
            .as_slice(),
        );
        reg.upsert_k8s_endpoint_slice_json(
            "k8s/discovery.k8s.io/v1/endpointslices/default/live-echo-1".to_string(),
            serde_json::to_vec(&json!({
                "metadata": {
                    "name": "live-echo-1",
                    "namespace": "default",
                    "labels": { "kubernetes.io/service-name": "live-echo" }
                },
                "ports": [
                    { "name": "tcp", "port": 18080, "protocol": "TCP" },
                    { "name": "udp", "port": 18081, "protocol": "UDP" }
                ],
                "endpoints": [
                    { "addresses": [backend_ip.to_string()], "conditions": { "ready": true } }
                ]
            }))
            .unwrap()
            .as_slice(),
        );
        xdp.sync_snapshot(&reg.snapshot());

        let ns_file = std::fs::File::open(format!("/var/run/netns/{ns}")).unwrap();
        let client_res = std::thread::spawn(move || -> std::io::Result<(String, String)> {
            use std::os::fd::AsRawFd;
            let rc = unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut tcp = TcpStream::connect_timeout(
                &"10.203.0.2:31080".parse().unwrap(),
                Duration::from_secs(3),
            )?;
            tcp.set_read_timeout(Some(Duration::from_secs(3)))?;
            tcp.write_all(b"hello-xdp-tcp")?;
            let mut tcp_buf = [0u8; 64];
            let tn = tcp.read(&mut tcp_buf)?;
            let tcp_reply = String::from_utf8_lossy(&tcp_buf[..tn]).into_owned();

            let udp = UdpSocket::bind("10.203.0.1:0")?;
            udp.set_read_timeout(Some(Duration::from_secs(3)))?;
            udp.send_to(b"hello-xdp-udp", "10.203.0.2:31081")?;
            let mut udp_buf = [0u8; 64];
            let (un, src) = udp.recv_from(&mut udp_buf)?;
            assert_eq!(src, "10.203.0.2:31081".parse::<SocketAddr>().unwrap());
            let udp_reply = String::from_utf8_lossy(&udp_buf[..un]).into_owned();
            Ok((tcp_reply, udp_reply))
        })
        .join()
        .unwrap();

        stop.store(true, Ordering::Relaxed);
        let _ = tcp_thread.join();
        let _ = udp_thread.join();

        let (tcp_reply, udp_reply) = client_res.expect("live netns TCP/UDP round-trip failed");
        assert_eq!(tcp_reply, "hello-xdp-tcp");
        assert_eq!(udp_reply, "hello-xdp-udp");

        let stats = xdp.refresh_stats();
        eprintln!("Live netns XDP stats: {stats:?}");
        assert!(
            stats.packets_dnat >= 3,
            "expected >=3 DNAT packets, got {stats:?}"
        );
        assert!(
            stats.rev_nat_packets >= 2,
            "expected >=2 TCX rev-NAT packets, got {stats:?}"
        );
    }
}
