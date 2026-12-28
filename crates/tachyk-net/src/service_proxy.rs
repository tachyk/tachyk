use crate::ebpf_lb::{EbpfLbMode, EbpfServiceLb};
use crate::model::LbPolicy;
use crate::netlink::{
    NF_INET_LOCAL_OUT, NF_INET_POST_ROUTING, NF_INET_PRE_ROUTING, NF_IP_PRI_NAT_DST,
    NF_IP_PRI_NAT_SRC, NFPROTO_IPV4, NftBatchBuilder, NftNetlinkClient,
};
use crate::registry::{EndpointRegistry, RegistrySnapshot, ServiceEndpoints, ServicePortEntry};
use std::fmt::Write as _;
use std::future::Future;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Configuration for the Linux iptables NAT service proxy dataplane.
#[derive(Debug, Clone)]
pub struct ServiceProxyConfig {
    /// Optional Cluster DNS virtual IP (e.g. `10.96.0.10`) to DNAT port 53 (UDP+TCP) to `dns_target`.
    pub cluster_dns_ip: Option<Ipv4Addr>,
    /// Local address where the in-memory `DnsServer` listens.
    pub dns_target: Option<SocketAddr>,
    /// Firewall mark bit used for hairpin and NodePort masquerading.
    pub masquerade_mark: u32,
    /// Enable eBPF Service load balancing (`cgroup/connect4`, `connect6`, `sockops`)
    /// with automatic fallback to netlink `nf_tables` and `iptables`.
    pub enable_ebpf_lb: bool,
}

impl Default for ServiceProxyConfig {
    fn default() -> Self {
        Self {
            cluster_dns_ip: Some(Ipv4Addr::new(10, 96, 0, 10)),
            dns_target: None,
            masquerade_mark: 0x4000,
            enable_ebpf_lb: false,
        }
    }
}

/// Computes a short, deterministic 16-hex-char FNV-1a chain suffix (iptables chain names are <= 28 chars).
fn chain_hash(parts: &[&str]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for p in parts {
        for &b in p.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

fn svc_chain_name(ns: &str, name: &str, proto: &str, port: u16) -> String {
    let port_s = port.to_string();
    format!(
        "TACHYK-SVC-{}",
        &chain_hash(&[ns, name, proto, &port_s])[..12]
    )
}

fn sep_chain_name(ns: &str, name: &str, proto: &str, port: u16, ep: &SocketAddr) -> String {
    let port_s = port.to_string();
    let ep_s = ep.to_string();
    format!(
        "TACHYK-SEP-{}",
        &chain_hash(&[ns, name, proto, &port_s, &ep_s])[..12]
    )
}

/// Renders a complete, atomic `iptables-restore --noflush` ruleset for the `nat` table
/// covering ClusterIP (TCP/UDP), NodePort (TCP/UDP), SessionAffinity (`ClientIP`),
/// hairpin NAT, and optional Cluster DNS port-53 DNAT.
pub fn render_iptables_restore(snap: &RegistrySnapshot, cfg: &ServiceProxyConfig) -> String {
    let mut svcs: Vec<(&(String, String), &Arc<ServiceEndpoints>)> = snap.by_name.iter().collect();
    svcs.sort_by(|a, b| a.0.cmp(b.0));

    let mut chain_decls = String::with_capacity(2048);
    let mut chain_flushes = String::with_capacity(1024);
    let mut rules = String::with_capacity(4096);

    let mark_hex = format!("0x{:x}", cfg.masquerade_mark);

    chain_decls.push_str(
        "*nat
",
    );
    chain_decls.push_str(
        ":TACHYK-SERVICES - [0:0]
",
    );
    chain_decls.push_str(
        ":TACHYK-NODEPORTS - [0:0]
",
    );
    chain_decls.push_str(
        ":TACHYK-POSTROUTING - [0:0]
",
    );
    chain_decls.push_str(
        ":TACHYK-MARK-MASQ - [0:0]
",
    );

    chain_flushes.push_str(
        "-F TACHYK-SERVICES
",
    );
    chain_flushes.push_str(
        "-F TACHYK-NODEPORTS
",
    );
    chain_flushes.push_str(
        "-F TACHYK-POSTROUTING
",
    );
    chain_flushes.push_str(
        "-F TACHYK-MARK-MASQ
",
    );

    // Masquerade helpers
    let _ = writeln!(rules, "-A TACHYK-MARK-MASQ -j MARK --or-mark {mark_hex}");
    let _ = writeln!(
        rules,
        "-A TACHYK-POSTROUTING -m mark --mark {mark_hex}/{mark_hex} -j MASQUERADE"
    );

    // Optional Cluster DNS VIP redirect/DNAT (UDP + TCP port 53 -> local DnsServer).
    // When DnsServer binds 0.0.0.0:<port>, REDIRECT rewrites PREROUTING traffic from
    // isolated pod netns to the incoming bridge IP (tachyk-br0) and host OUTPUT traffic
    // to 127.0.0.1, avoiding Linux loopback/route_localnet drops on bridge interfaces.
    if let (Some(dns_ip), Some(dns_target)) = (cfg.cluster_dns_ip, cfg.dns_target) {
        let target_port = dns_target.port();
        if dns_target.ip().is_unspecified() {
            for proto in ["udp", "tcp"] {
                let _ = writeln!(
                    rules,
                    "-A TACHYK-SERVICES -d {dns_ip}/32 -p {proto} -m {proto} --dport 53 -j REDIRECT --to-ports {target_port}"
                );
            }
        } else {
            let target_ip = match dns_target.ip() {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
            };
            for proto in ["udp", "tcp"] {
                let _ = writeln!(
                    rules,
                    "-A TACHYK-SERVICES -d {dns_ip}/32 -p {proto} -m {proto} --dport 53 -j TACHYK-MARK-MASQ"
                );
                let _ = writeln!(
                    rules,
                    "-A TACHYK-SERVICES -d {dns_ip}/32 -p {proto} -m {proto} --dport 53 -j DNAT --to-destination {target_ip}:{target_port}"
                );
            }
        }
    }

    for ((ns, name), se) in svcs {
        let cluster_ip = se.service.cluster_ip;
        let is_headless = cluster_ip.is_unspecified();
        let client_ip_affinity = se.service.lb_policy == LbPolicy::ClientIp;
        let affinity_secs = se.session_affinity_timeout_secs.max(1);

        let mut ports: Vec<&ServicePortEntry> = se.ports.iter().collect();
        ports.sort_by(|a, b| {
            a.protocol
                .cmp(&b.protocol)
                .then(a.port.cmp(&b.port))
                .then(a.name.cmp(&b.name))
        });

        for pe in ports {
            let proto = match pe.protocol.to_ascii_lowercase().as_str() {
                "udp" => "udp",
                "sctp" => "sctp",
                _ => "tcp",
            };
            let v4_eps: Vec<SocketAddr> = pe
                .endpoints
                .iter()
                .filter(|ep| matches!(ep.addr.ip(), IpAddr::V4(_)))
                .map(|ep| ep.addr)
                .collect();

            if is_headless && pe.node_port.is_none() {
                continue;
            }
            if v4_eps.is_empty() {
                continue;
            }

            let svc_chain = svc_chain_name(ns, name, proto, pe.port);
            let _ = writeln!(chain_decls, ":{svc_chain} - [0:0]");
            let _ = writeln!(chain_flushes, "-F {svc_chain}");

            // ClusterIP VIP dispatch rule
            if !is_headless {
                let _ = writeln!(
                    rules,
                    "-A TACHYK-SERVICES -d {cluster_ip}/32 -p {proto} -m {proto} --dport {} -j {svc_chain}",
                    pe.port
                );
            }

            // NodePort dispatch rule (with masquerade mark for external/cross-node return traffic)
            if let Some(np) = pe.node_port {
                let _ = writeln!(
                    rules,
                    "-A TACHYK-NODEPORTS -p {proto} -m {proto} --dport {np} -j TACHYK-MARK-MASQ"
                );
                let _ = writeln!(
                    rules,
                    "-A TACHYK-NODEPORTS -p {proto} -m {proto} --dport {np} -j {svc_chain}"
                );
            }

            // Declare endpoint chains
            let mut ep_chains: Vec<(String, SocketAddr)> = Vec::with_capacity(v4_eps.len());
            for ep_addr in &v4_eps {
                let sep_chain = sep_chain_name(ns, name, proto, pe.port, ep_addr);
                let _ = writeln!(chain_decls, ":{sep_chain} - [0:0]");
                let _ = writeln!(chain_flushes, "-F {sep_chain}");
                ep_chains.push((sep_chain, *ep_addr));
            }

            // SessionAffinity: ClientIP sticky rcheck rules BEFORE probabilistic load balancing
            if client_ip_affinity && ep_chains.len() > 1 {
                for (sep_chain, _) in &ep_chains {
                    let _ = writeln!(
                        rules,
                        "-A {svc_chain} -m recent --name {sep_chain} --rcheck --seconds {affinity_secs} --reap -j {sep_chain}"
                    );
                }
            }

            // Uniform random load-balancing across N endpoints (probability = 1 / (N - i))
            let n = ep_chains.len();
            for (i, (sep_chain, ep_addr)) in ep_chains.iter().enumerate() {
                if i + 1 < n {
                    let prob = 1.0 / ((n - i) as f64);
                    let _ = writeln!(
                        rules,
                        "-A {svc_chain} -m statistic --mode random --probability {prob:.10} -j {sep_chain}"
                    );
                } else {
                    let _ = writeln!(rules, "-A {svc_chain} -j {sep_chain}");
                }

                // Hairpin & same-node bridge NAT: any pod in the endpoint's /24 subnet
                // on the local bridge would otherwise receive direct L2 replies bypassing
                // host conntrack, breaking ClusterIP/NodePort return-traffic un-DNAT.
                if let IpAddr::V4(v4) = ep_addr.ip() {
                    let o = v4.octets();
                    let _ = writeln!(
                        rules,
                        "-A {sep_chain} -s {}.{}.{}.0/24 -j TACHYK-MARK-MASQ",
                        o[0], o[1], o[2]
                    );
                } else {
                    let _ = writeln!(
                        rules,
                        "-A {sep_chain} -s {}/32 -j TACHYK-MARK-MASQ",
                        ep_addr.ip()
                    );
                }
                if client_ip_affinity && n > 1 {
                    let _ = writeln!(
                        rules,
                        "-A {sep_chain} -p {proto} -m recent --name {sep_chain} --set -j DNAT --to-destination {ep_addr}"
                    );
                } else {
                    let _ = writeln!(
                        rules,
                        "-A {sep_chain} -p {proto} -m {proto} -j DNAT --to-destination {ep_addr}"
                    );
                }
            }
        }
    }

    // Dispatch local-destination NodePort traffic at the end of TACHYK-SERVICES
    rules.push_str(
        "-A TACHYK-SERVICES -m addrtype --dst-type LOCAL -j TACHYK-NODEPORTS
",
    );
    rules.push_str(
        "COMMIT
",
    );

    let mut out = String::with_capacity(chain_decls.len() + chain_flushes.len() + rules.len());
    out.push_str(&chain_decls);
    out.push_str(&chain_flushes);
    out.push_str(&rules);
    out
}

static SVC_PROXY_EBPF_SYNCS: AtomicU64 = AtomicU64::new(0);
static SVC_PROXY_NETLINK_COMMITS: AtomicU64 = AtomicU64::new(0);
static SVC_PROXY_IPTABLES_FALLBACKS: AtomicU64 = AtomicU64::new(0);

/// Active kernel programming backend used by `ServiceProxyReconciler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceProxyBackend {
    Ebpf,
    NetlinkNftables,
    IptablesFallback,
}

impl ServiceProxyBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ebpf => "ebpf",
            Self::NetlinkNftables => "netlink-nftables",
            Self::IptablesFallback => "iptables-fallback",
        }
    }
}

/// Cumulative service proxy reconciliation counters exported to Prometheus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceProxyMetricsSnapshot {
    pub ebpf_syncs: u64,
    pub netlink_commits: u64,
    pub iptables_fallbacks: u64,
}

/// Returns global Prometheus counters for `ServiceProxyReconciler` backend commits.
pub fn service_proxy_metrics() -> ServiceProxyMetricsSnapshot {
    ServiceProxyMetricsSnapshot {
        ebpf_syncs: SVC_PROXY_EBPF_SYNCS.load(Ordering::Relaxed),
        netlink_commits: SVC_PROXY_NETLINK_COMMITS.load(Ordering::Relaxed),
        iptables_fallbacks: SVC_PROXY_IPTABLES_FALLBACKS.load(Ordering::Relaxed),
    }
}

/// Renders a complete, atomic `nf_tables` netlink transaction batch (`NFNL_MSG_BATCH_BEGIN` ..
/// `NFNL_MSG_BATCH_END`) for the `tachyk_nat` IPv4 table covering Cluster DNS VIP DNAT,
/// ClusterIP DNAT, NodePort DNAT, and postrouting masquerading.
pub fn render_nftables_batch(snap: &RegistrySnapshot, cfg: &ServiceProxyConfig) -> Vec<u8> {
    const TABLE: &str = "tachyk_nat";
    let mut builder = NftBatchBuilder::new(1);
    builder
        .add_table(NFPROTO_IPV4, TABLE)
        .add_base_chain(
            NFPROTO_IPV4,
            TABLE,
            "prerouting",
            "nat",
            NF_INET_PRE_ROUTING,
            NF_IP_PRI_NAT_DST,
        )
        .add_base_chain(
            NFPROTO_IPV4,
            TABLE,
            "output",
            "nat",
            NF_INET_LOCAL_OUT,
            NF_IP_PRI_NAT_DST,
        )
        .add_base_chain(
            NFPROTO_IPV4,
            TABLE,
            "postrouting",
            "nat",
            NF_INET_POST_ROUTING,
            NF_IP_PRI_NAT_SRC,
        )
        .add_masquerade_rule(NFPROTO_IPV4, TABLE, "postrouting", cfg.masquerade_mark);

    // Optional Cluster DNS VIP DNAT (UDP + TCP port 53 -> local DnsServer)
    if let (Some(dns_ip), Some(dns_target)) = (cfg.cluster_dns_ip, cfg.dns_target) {
        let target_ip = match dns_target.ip() {
            IpAddr::V4(v4) if v4.is_unspecified() => Ipv4Addr::LOCALHOST,
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
        };
        let target_port = dns_target.port();
        for proto in [17u8, 6u8] {
            for chain in ["prerouting", "output"] {
                builder.add_dnat_rule_v4(
                    NFPROTO_IPV4,
                    TABLE,
                    chain,
                    Some(dns_ip),
                    proto,
                    53,
                    target_ip,
                    target_port,
                );
            }
        }
    }

    let mut svcs: Vec<(&(String, String), &Arc<ServiceEndpoints>)> = snap.by_name.iter().collect();
    svcs.sort_by(|a, b| a.0.cmp(b.0));

    for (_, se) in svcs {
        let cluster_ip = se.service.cluster_ip;
        let is_headless = cluster_ip.is_unspecified();
        let mut ports: Vec<&ServicePortEntry> = se.ports.iter().collect();
        ports.sort_by(|a, b| {
            a.protocol
                .cmp(&b.protocol)
                .then(a.port.cmp(&b.port))
                .then(a.name.cmp(&b.name))
        });

        for pe in ports {
            let proto: u8 = match pe.protocol.to_ascii_lowercase().as_str() {
                "udp" => 17,
                "sctp" => 132,
                _ => 6,
            };
            let v4_eps: Vec<(Ipv4Addr, u16)> = pe
                .endpoints
                .iter()
                .filter_map(|ep| match ep.addr {
                    SocketAddr::V4(v4) => Some((*v4.ip(), v4.port())),
                    SocketAddr::V6(_) => None,
                })
                .collect();

            if (is_headless && pe.node_port.is_none()) || v4_eps.is_empty() {
                continue;
            }
            let (target_ip, target_port) = v4_eps[0];

            if !is_headless {
                for chain in ["prerouting", "output"] {
                    builder.add_dnat_rule_v4(
                        NFPROTO_IPV4,
                        TABLE,
                        chain,
                        Some(cluster_ip),
                        proto,
                        pe.port,
                        target_ip,
                        target_port,
                    );
                }
            }
            if let Some(np) = pe.node_port {
                for chain in ["prerouting", "output"] {
                    builder.add_dnat_rule_v4(
                        NFPROTO_IPV4,
                        TABLE,
                        chain,
                        None,
                        proto,
                        np,
                        target_ip,
                        target_port,
                    );
                }
            }
        }
    }

    builder.finish()
}

fn ensure_iptables_jump(table: &str, parent: &str, target: &str) -> bool {
    let check = Command::new("iptables")
        .args(["-w", "-t", table, "-C", parent, "-j", target])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if check.is_ok_and(|s| s.success()) {
        return true;
    }
    Command::new("iptables")
        .args(["-w", "-t", table, "-I", parent, "1", "-j", target])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn apply_iptables_restore(script: &str) -> Result<(), String> {
    let mut child = Command::new("iptables-restore")
        .args(["-w", "--noflush"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn iptables-restore: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("write iptables-restore stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait iptables-restore: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Zero-polling event-driven Service Proxy reconciler subscribed to `EndpointRegistry` generations.
pub struct ServiceProxyReconciler {
    registry: Arc<EndpointRegistry>,
    config: ServiceProxyConfig,
}

impl ServiceProxyReconciler {
    pub fn new(registry: Arc<EndpointRegistry>, config: ServiceProxyConfig) -> Self {
        Self { registry, config }
    }

    pub async fn run<F>(self, shutdown: F)
    where
        F: Future<Output = ()>,
    {
        tokio::pin!(shutdown);
        let mut gen_rx = self.registry.subscribe_generation();
        let mut hooks_installed = false;

        // Ensure IPv4 forwarding is enabled for Service ClusterIP/NodePort NAT.
        let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n");
        // Enable route_localnet on all interfaces when DNATing Cluster DNS to 127.0.0.1
        if self.config.dns_target.is_some() {
            let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/route_localnet", b"1\n");
            let _ = std::fs::write("/proc/sys/net/ipv4/conf/default/route_localnet", b"1\n");
            if let Ok(entries) = std::fs::read_dir("/proc/sys/net/ipv4/conf") {
                for entry in entries.flatten() {
                    let p = entry.path().join("route_localnet");
                    let _ = std::fs::write(p, b"1\n");
                }
            }
        }

        let ebpf_lb = if self.config.enable_ebpf_lb {
            Some(EbpfServiceLb::new(None, 4096))
        } else {
            None
        };
        let mut nft_client = NftNetlinkClient::open().ok();
        let mut last_err: Option<String> = None;
        loop {
            let snap = self.registry.snapshot();
            let mut committed = false;

            // 1. Primary eBPF Service LB path (when enabled and attached to cgroup v2)
            if let Some(ref lb) = ebpf_lb {
                let report = lb.sync_snapshot(&snap);
                if report.mode == EbpfLbMode::EbpfCgroup {
                    SVC_PROXY_EBPF_SYNCS.fetch_add(1, Ordering::Relaxed);
                    committed = true;
                    last_err = None;
                }
            }

            // 2. Full-featured atomic iptables-restore (multi-endpoint random LB,
            //    ClientIP SessionAffinity, hairpin NAT, masquerade mark, atomic chain flush)
            if !committed {
                let script = render_iptables_restore(&snap, &self.config);
                match apply_iptables_restore(&script) {
                    Ok(()) => {
                        SVC_PROXY_IPTABLES_FALLBACKS.fetch_add(1, Ordering::Relaxed);
                        last_err = None;
                        if !hooks_installed {
                            let ok_pre =
                                ensure_iptables_jump("nat", "PREROUTING", "TACHYK-SERVICES");
                            let ok_out = ensure_iptables_jump("nat", "OUTPUT", "TACHYK-SERVICES");
                            let ok_post =
                                ensure_iptables_jump("nat", "POSTROUTING", "TACHYK-POSTROUTING");
                            hooks_installed = ok_pre && ok_out && ok_post;
                        }
                    }
                    Err(e) => {
                        // 3. Pure-Rust AF_NETLINK nf_tables fallback when iptables-restore is unavailable
                        if let Some(ref mut nft) = nft_client {
                            let batch = render_nftables_batch(&snap, &self.config);
                            if nft.commit_batch(&batch).is_ok() {
                                SVC_PROXY_NETLINK_COMMITS.fetch_add(1, Ordering::Relaxed);
                                committed = true;
                                last_err = None;
                            }
                        }
                        if !committed && last_err.as_deref() != Some(e.as_str()) {
                            eprintln!("service-proxy iptables-restore failed: {e}");
                            last_err = Some(e);
                        }
                    }
                }
            }

            tokio::select! {
                biased;
                () = &mut shutdown => break,
                changed = gen_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    // Brief coalesce window to batch rapid Pod/Service updates
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break,
                        () = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_same_port_tcp_and_udp_cluster_ip_rules() {
        let reg = EndpointRegistry::new();
        reg.upsert_k8s_service_json(
            "k8s/v1/services/net/dual-proto".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "dual-proto", "namespace": "net" },
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "10.96.0.17",
                    "ports": [
                        { "name": "tcp-80", "protocol": "TCP", "port": 80, "targetPort": 8080 },
                        { "name": "udp-80", "protocol": "UDP", "port": 80, "targetPort": 8081 }
                    ]
                }
            }))
            .unwrap(),
        );
        reg.upsert_k8s_endpoint_slice_json(
            "k8s/discovery.k8s.io/v1/endpointslices/net/dual-proto".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": {
                    "name": "dual-proto",
                    "namespace": "net",
                    "labels": { "kubernetes.io/service-name": "dual-proto" }
                },
                "ports": [
                    { "name": "tcp-80", "protocol": "TCP", "port": 8080 },
                    { "name": "udp-80", "protocol": "UDP", "port": 8081 }
                ],
                "endpoints": [{
                    "addresses": ["10.244.0.9"],
                    "conditions": { "ready": true }
                }]
            }))
            .unwrap(),
        );

        let snap = reg.snapshot();
        let rules = render_iptables_restore(&snap, &ServiceProxyConfig::default());
        assert!(rules.contains("-d 10.96.0.17/32 -p tcp -m tcp --dport 80 -j TACHYK-SVC-"));
        assert!(rules.contains("-d 10.96.0.17/32 -p udp -m udp --dport 80 -j TACHYK-SVC-"));
        assert!(rules.contains("-p tcp -m tcp -j DNAT --to-destination 10.244.0.9:8080"));
        assert!(rules.contains("-p udp -m udp -j DNAT --to-destination 10.244.0.9:8081"));
        assert!(rules.contains("-s 10.244.0.0/24 -j TACHYK-MARK-MASQ"));
    }

    #[test]
    fn renders_nodeport_and_client_ip_session_affinity_transitions() {
        let reg = EndpointRegistry::new();
        reg.upsert_k8s_endpoint_slice_json(
            "k8s/discovery.k8s.io/v1/endpointslices/net/aff".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": {
                    "name": "aff",
                    "namespace": "net",
                    "labels": { "kubernetes.io/service-name": "aff" }
                },
                "ports": [{ "name": "http", "protocol": "TCP", "port": 8080 }],
                "endpoints": [
                    { "addresses": ["10.244.0.11"], "conditions": { "ready": true } },
                    { "addresses": ["10.244.0.12"], "conditions": { "ready": true } }
                ]
            }))
            .unwrap(),
        );

        // 1. NodePort + ClientIP affinity (timeoutSeconds = 180)
        reg.upsert_k8s_service_json(
            "k8s/v1/services/net/aff".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "aff", "namespace": "net" },
                "spec": {
                    "type": "NodePort",
                    "clusterIP": "10.96.0.88",
                    "sessionAffinity": "ClientIP",
                    "sessionAffinityConfig": { "clientIP": { "timeoutSeconds": 180 } },
                    "ports": [{ "name": "http", "protocol": "TCP", "port": 80, "targetPort": 8080, "nodePort": 30080 }]
                }
            }))
            .unwrap(),
        );
        let rules_aff = render_iptables_restore(&reg.snapshot(), &ServiceProxyConfig::default());
        assert!(
            rules_aff
                .contains("-A TACHYK-NODEPORTS -p tcp -m tcp --dport 30080 -j TACHYK-MARK-MASQ")
        );
        assert!(rules_aff.contains("--rcheck --seconds 180 --reap -j TACHYK-SEP-"));
        assert!(rules_aff.contains("--set -j DNAT --to-destination 10.244.0.11:8080"));
        assert!(rules_aff.contains("--set -j DNAT --to-destination 10.244.0.12:8080"));

        // 2. Switch sessionAffinity -> None
        reg.upsert_k8s_service_json(
            "k8s/v1/services/net/aff".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "aff", "namespace": "net" },
                "spec": {
                    "type": "NodePort",
                    "clusterIP": "10.96.0.88",
                    "sessionAffinity": "None",
                    "ports": [{ "name": "http", "protocol": "TCP", "port": 80, "targetPort": 8080, "nodePort": 30080 }]
                }
            }))
            .unwrap(),
        );
        let rules_none = render_iptables_restore(&reg.snapshot(), &ServiceProxyConfig::default());
        assert!(!rules_none.contains("--rcheck"));
        assert!(!rules_none.contains("--set"));
        assert!(rules_none.contains("--to-destination 10.244.0.11:8080"));

        // 3. Switch to ExternalName -> ClusterIP & NodePort rules disappear
        reg.upsert_k8s_service_json(
            "k8s/v1/services/net/aff".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "aff", "namespace": "net" },
                "spec": {
                    "type": "ExternalName",
                    "externalName": "example.com"
                }
            }))
            .unwrap(),
        );
        let rules_ext = render_iptables_restore(&reg.snapshot(), &ServiceProxyConfig::default());
        assert!(!rules_ext.contains("10.96.0.88"));
        assert!(!rules_ext.contains("30080"));
    }

    #[test]
    fn renders_cluster_dns_dnat_for_udp_and_tcp() {
        let reg = EndpointRegistry::new();
        let cfg = ServiceProxyConfig {
            cluster_dns_ip: Some(Ipv4Addr::new(10, 96, 0, 10)),
            dns_target: Some("127.0.0.1:5353".parse().unwrap()),
            masquerade_mark: 0x4000,
            enable_ebpf_lb: false,
        };
        let rules = render_iptables_restore(&reg.snapshot(), &cfg);
        assert!(rules.contains(
            "-d 10.96.0.10/32 -p udp -m udp --dport 53 -j DNAT --to-destination 127.0.0.1:5353"
        ));
        assert!(rules.contains("-d 10.96.0.10/32 -p udp -m udp --dport 53 -j TACHYK-MARK-MASQ"));
        assert!(rules.contains("-d 10.96.0.10/32 -p tcp -m tcp --dport 53 -j TACHYK-MARK-MASQ"));
        assert!(rules.contains(
            "-d 10.96.0.10/32 -p tcp -m tcp --dport 53 -j DNAT --to-destination 127.0.0.1:5353"
        ));
    }

    #[test]
    fn renders_cluster_dns_redirect_for_unspecified_bind() {
        let reg = EndpointRegistry::new();
        let cfg = ServiceProxyConfig {
            cluster_dns_ip: Some(Ipv4Addr::new(10, 96, 0, 10)),
            dns_target: Some("0.0.0.0:5353".parse().unwrap()),
            masquerade_mark: 0x4000,
            enable_ebpf_lb: false,
        };
        let rules = render_iptables_restore(&reg.snapshot(), &cfg);
        assert!(
            rules.contains("-d 10.96.0.10/32 -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353")
        );
        assert!(
            rules.contains("-d 10.96.0.10/32 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 5353")
        );
        assert!(!rules.contains("127.0.0.1:5353"));
    }

    #[test]
    fn renders_atomic_nftables_batch_for_clusterip_nodeport_and_dns() {
        let reg = EndpointRegistry::new();
        reg.upsert_k8s_service_json(
            "k8s/v1/services/net/api".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": { "name": "api", "namespace": "net" },
                "spec": {
                    "type": "NodePort",
                    "clusterIP": "10.96.0.55",
                    "ports": [{ "name": "http", "protocol": "TCP", "port": 80, "targetPort": 8080, "nodePort": 30080 }]
                }
            }))
            .unwrap(),
        );
        reg.upsert_k8s_endpoint_slice_json(
            "k8s/discovery.k8s.io/v1/endpointslices/net/api-1".to_string(),
            &serde_json::to_vec(&json!({
                "metadata": {
                    "name": "api-1",
                    "namespace": "net",
                    "labels": { "kubernetes.io/service-name": "api" }
                },
                "ports": [{ "name": "http", "port": 8080, "protocol": "TCP" }],
                "endpoints": [{ "addresses": ["10.244.0.21"], "conditions": { "ready": true } }]
            }))
            .unwrap(),
        );
        let cfg = ServiceProxyConfig {
            cluster_dns_ip: Some(Ipv4Addr::new(10, 96, 0, 10)),
            dns_target: Some("127.0.0.1:5353".parse().unwrap()),
            masquerade_mark: 0x4000,
            enable_ebpf_lb: true,
        };
        let batch = render_nftables_batch(&reg.snapshot(), &cfg);
        assert_eq!(batch.len() % 4, 0);
        // Must contain BATCH_BEGIN, NEWTABLE, 3 base chains, masquerade, 4 DNS DNAT, 2 ClusterIP DNAT, 2 NodePort DNAT, BATCH_END = 15 messages
        let mut offset = 0usize;
        let mut count = 0usize;
        while offset + crate::netlink::NLMSG_HDRLEN <= batch.len() {
            let len = u32::from_ne_bytes(batch[offset..offset + 4].try_into().unwrap()) as usize;
            assert!(len >= crate::netlink::NLMSG_HDRLEN + crate::netlink::NFGENMSG_LEN);
            count += 1;
            offset += crate::netlink::nlmsg_align(len);
        }
        assert_eq!(offset, batch.len());
        assert_eq!(count, 15);
    }
}
