//! nftables default-deny inbound host firewall for tachyk nodes.
//!
//! The ruleset is rendered as an atomic `nft -f` transaction for the
//! `inet tachyk_host_fw` table:
//!
//! - loopback, established/related traffic, and ICMP/ICMPv6 are accepted;
//! - the Kubernetes-compatible API port (6443 by default) stays open;
//! - SSH and the NodePort range are configurable;
//! - cluster-internal ports (native API 7443, Raft 7500-7599, WireGuard 51820
//!   and the WireGuard relay 51821 by default) are accepted only from the
//!   `cluster_peers_v4` / `cluster_peers_v6` sets, which are maintained from
//!   Raft membership and the WireGuard mesh registry;
//! - everything else inbound is dropped.

use std::collections::BTreeSet;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};

/// Name of the nftables table owned by the tachyk host firewall.
pub const HOST_FIREWALL_TABLE: &str = "tachyk_host_fw";

/// Configuration for the nftables default-deny inbound host firewall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFirewallConfig {
    /// TCP ports open to every source (Kubernetes-compatible API, default 6443).
    pub public_tcp_ports: Vec<u16>,
    /// SSH TCP ports (default 22). Empty disables inbound SSH through this firewall.
    pub ssh_tcp_ports: Vec<u16>,
    /// Optional inclusive NodePort TCP/UDP range (default 30000..=32767).
    pub node_port_range: Option<(u16, u16)>,
    /// TCP ports reachable only from cluster peers (default 7443 and 7500-7599).
    pub peer_tcp_ports: Vec<u16>,
    /// Inclusive TCP port ranges reachable only from cluster peers.
    pub peer_tcp_ranges: Vec<(u16, u16)>,
    /// UDP ports reachable only from cluster peers (default 51820 and 51821).
    pub peer_udp_ports: Vec<u16>,
    /// Cluster peer addresses allowed to reach the peer-only ports.
    pub cluster_peers: Vec<IpAddr>,
}

impl Default for HostFirewallConfig {
    fn default() -> Self {
        Self {
            public_tcp_ports: vec![6443],
            ssh_tcp_ports: vec![22],
            node_port_range: Some((30000, 32767)),
            peer_tcp_ports: vec![7443],
            peer_tcp_ranges: vec![(7500, 7599)],
            peer_udp_ports: vec![51820, 51821],
            cluster_peers: Vec::new(),
        }
    }
}

fn port_list(ports: &[u16]) -> String {
    let set: BTreeSet<u16> = ports.iter().copied().filter(|p| *p != 0).collect();
    set.iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn split_peers(peers: &[IpAddr]) -> (Vec<String>, Vec<String>) {
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    for ip in peers {
        match ip {
            IpAddr::V4(a) => {
                v4.insert(a.to_string());
            }
            IpAddr::V6(a) => {
                if let Some(mapped) = a.to_ipv4_mapped() {
                    v4.insert(mapped.to_string());
                } else {
                    v6.insert(a.to_string());
                }
            }
        }
    }
    (v4.into_iter().collect(), v6.into_iter().collect())
}

/// Renders the atomic `nft -f` default-deny inbound host firewall ruleset.
pub fn render_host_firewall_nftables_rules(cfg: &HostFirewallConfig) -> String {
    let (v4, v6) = split_peers(&cfg.cluster_peers);
    let mut out = String::new();
    out.push_str(&format!(
        "table inet {HOST_FIREWALL_TABLE}\nflush table inet {HOST_FIREWALL_TABLE}\ntable inet {HOST_FIREWALL_TABLE} {{\n"
    ));
    out.push_str("  set cluster_peers_v4 {\n    type ipv4_addr\n");
    if !v4.is_empty() {
        out.push_str(&format!("    elements = {{ {} }}\n", v4.join(", ")));
    }
    out.push_str("  }\n  set cluster_peers_v6 {\n    type ipv6_addr\n");
    if !v6.is_empty() {
        out.push_str(&format!("    elements = {{ {} }}\n", v6.join(", ")));
    }
    out.push_str(
        "  }\n  chain input {\n    type filter hook input priority 0; policy drop;\n    iifname \"lo\" accept\n    ct state established,related accept\n    ct state invalid drop\n    ip protocol icmp accept\n    ip6 nexthdr ipv6-icmp accept\n",
    );
    let public = port_list(&cfg.public_tcp_ports);
    if !public.is_empty() {
        out.push_str(&format!("    tcp dport {{ {public} }} accept\n"));
    }
    // SSH and NodePort settings cannot expose cluster-internal ports to non-peers.
    let mut tcp_peer: Vec<String> = Vec::new();
    let peer_ports = port_list(&cfg.peer_tcp_ports);
    if !peer_ports.is_empty() {
        tcp_peer.push(peer_ports);
    }
    for (a, b) in &cfg.peer_tcp_ranges {
        tcp_peer.push(format!("{}-{}", a.min(b), a.max(b)));
    }
    if !tcp_peer.is_empty() {
        let list = tcp_peer.join(", ");
        out.push_str(&format!(
            "    tcp dport {{ {list} }} ip saddr @cluster_peers_v4 accept\n"
        ));
        out.push_str(&format!(
            "    tcp dport {{ {list} }} ip6 saddr @cluster_peers_v6 accept\n"
        ));
        out.push_str(&format!("    tcp dport {{ {list} }} counter drop\n"));
    }
    let udp_peer = port_list(&cfg.peer_udp_ports);
    if !udp_peer.is_empty() {
        out.push_str(&format!(
            "    udp dport {{ {udp_peer} }} ip saddr @cluster_peers_v4 accept\n"
        ));
        out.push_str(&format!(
            "    udp dport {{ {udp_peer} }} ip6 saddr @cluster_peers_v6 accept\n"
        ));
        out.push_str(&format!("    udp dport {{ {udp_peer} }} counter drop\n"));
    }
    let ssh = port_list(&cfg.ssh_tcp_ports);
    if !ssh.is_empty() {
        out.push_str(&format!("    tcp dport {{ {ssh} }} accept\n"));
    }
    if let Some((start, end)) = cfg.node_port_range {
        let (start, end) = (start.min(end), start.max(end));
        out.push_str(&format!("    tcp dport {start}-{end} accept\n"));
        out.push_str(&format!("    udp dport {start}-{end} accept\n"));
    }
    out.push_str("    counter drop\n  }\n}\n");
    out
}

/// Renders an atomic transaction that replaces the cluster peer sets.
pub fn render_cluster_peers_update(peers: &[IpAddr]) -> String {
    let (v4, v6) = split_peers(peers);
    let mut out = format!(
        "flush set inet {HOST_FIREWALL_TABLE} cluster_peers_v4\nflush set inet {HOST_FIREWALL_TABLE} cluster_peers_v6\n"
    );
    if !v4.is_empty() {
        out.push_str(&format!(
            "add element inet {HOST_FIREWALL_TABLE} cluster_peers_v4 {{ {} }}\n",
            v4.join(", ")
        ));
    }
    if !v6.is_empty() {
        out.push_str(&format!(
            "add element inet {HOST_FIREWALL_TABLE} cluster_peers_v6 {{ {} }}\n",
            v6.join(", ")
        ));
    }
    out
}

fn run_nft(script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped()) // Avoid opening /dev/null under Landlock.
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot execute nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("cannot write nft ruleset: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("nft did not finish: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "nft failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Installs (or atomically replaces) the host firewall ruleset. Requires `CAP_NET_ADMIN`.
pub fn apply_host_firewall(cfg: &HostFirewallConfig) -> Result<(), String> {
    run_nft(&render_host_firewall_nftables_rules(cfg))
}

/// Replaces the cluster peer sets of an installed host firewall.
pub fn update_cluster_peers(peers: &[IpAddr]) -> Result<(), String> {
    run_nft(&render_cluster_peers_update(peers))
}

/// Removes the host firewall table if present.
pub fn remove_host_firewall() -> Result<(), String> {
    run_nft(&format!("destroy table inet {HOST_FIREWALL_TABLE}\n"))
}

/// Collects the cluster peer IP set from Raft membership addresses, the local
/// Raft/listen addresses, and WireGuard mesh endpoints.
pub fn cluster_peer_set(
    raft_peers: &[SocketAddr],
    local: &[SocketAddr],
    wg_endpoints: &[SocketAddr],
    extra: &[IpAddr],
) -> Vec<IpAddr> {
    let mut set = BTreeSet::new();
    for addr in raft_peers.iter().chain(local).chain(wg_endpoints) {
        let ip = addr.ip();
        if !ip.is_unspecified() {
            set.insert(ip.to_canonical());
        }
    }
    for ip in extra {
        if !ip.is_unspecified() {
            set.insert(ip.to_canonical());
        }
    }
    set.into_iter().collect()
}

/// Resolves the `nft` executable from PATH for the Landlock allowlist.
pub fn host_firewall_landlock_paths() -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("nft");
            if candidate.is_file() {
                if let Ok(canonical) = candidate.canonicalize() {
                    paths.push(canonical);
                }
                paths.push(candidate);
                break;
            }
        }
    }
    for p in [
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/etc/ld.so.cache",
        "/etc/localtime",
        "/etc/hosts",
        "/etc/protocols",
        "/usr/share/nftables",
    ] {
        let p = std::path::PathBuf::from(p);
        if let Ok(canonical) = p.canonicalize() {
            if !paths.contains(&canonical) {
                paths.push(canonical);
            }
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
    }
    paths
}

#[cfg(test)]
mod host_firewall_tests {
    use super::*;

    #[test]
    fn default_rules_keep_6443_open_and_restrict_cluster_ports_to_peers() {
        let cfg = HostFirewallConfig {
            cluster_peers: vec!["10.0.0.2".parse().unwrap(), "10.0.0.3".parse().unwrap()],
            ..Default::default()
        };
        let rules = render_host_firewall_nftables_rules(&cfg);
        assert!(rules.contains("policy drop;"), "{rules}");
        assert!(rules.contains("tcp dport { 6443 } accept"), "{rules}");
        assert!(rules.contains("tcp dport { 22 } accept"), "{rules}");
        assert!(rules.contains("tcp dport 30000-32767 accept"), "{rules}");
        assert!(
            rules.contains("tcp dport { 7443, 7500-7599 } ip saddr @cluster_peers_v4 accept"),
            "{rules}"
        );
        assert!(
            rules.contains("udp dport { 51820, 51821 } ip saddr @cluster_peers_v4 accept"),
            "{rules}"
        );
        assert!(
            rules.contains("elements = { 10.0.0.2, 10.0.0.3 }"),
            "{rules}"
        );
        // Cluster ports must never be accepted unconditionally.
        assert!(!rules.contains("tcp dport { 7443 } accept"), "{rules}");
        assert!(!rules.contains("51820 } accept"), "{rules}");
    }

    #[test]
    fn ssh_and_nodeports_are_configurable() {
        let cfg = HostFirewallConfig {
            ssh_tcp_ports: vec![2222],
            node_port_range: None,
            ..Default::default()
        };
        let rules = render_host_firewall_nftables_rules(&cfg);
        assert!(rules.contains("tcp dport { 2222 } accept"), "{rules}");
        assert!(!rules.contains("tcp dport { 22 } accept"), "{rules}");
        assert!(!rules.contains("30000-32767"), "{rules}");

        let closed = HostFirewallConfig {
            ssh_tcp_ports: vec![],
            ..Default::default()
        };
        let rules = render_host_firewall_nftables_rules(&closed);
        assert!(!rules.contains("dport { 22 }"), "{rules}");
    }

    #[test]
    fn overlapping_ssh_and_nodeports_do_not_expose_cluster_ports() {
        let cfg = HostFirewallConfig {
            ssh_tcp_ports: vec![22, 7443],
            node_port_range: Some((7500, 51821)),
            cluster_peers: vec!["10.0.0.2".parse().unwrap()],
            ..Default::default()
        };
        let rules = render_host_firewall_nftables_rules(&cfg);
        let pos = |text: &str| {
            rules
                .find(text)
                .unwrap_or_else(|| panic!("missing {text}: {rules}"))
        };
        let tcp_deny = pos("tcp dport { 7443, 7500-7599 } counter drop");
        let udp_deny = pos("udp dport { 51820, 51821 } counter drop");
        assert!(pos("ip saddr @cluster_peers_v4 accept") < tcp_deny);
        assert!(pos("tcp dport { 7443, 7500-7599 } ip6 saddr @cluster_peers_v6 accept") < tcp_deny);
        assert!(pos("udp dport { 51820, 51821 } ip saddr @cluster_peers_v4 accept") < udp_deny);
        assert!(tcp_deny < pos("tcp dport { 22, 7443 } accept"));
        assert!(tcp_deny < pos("tcp dport 7500-51821 accept"));
        assert!(udp_deny < pos("udp dport 7500-51821 accept"));
        assert!(pos("tcp dport { 6443 } accept") < tcp_deny);
    }

    #[test]
    fn empty_peer_set_drops_all_cluster_port_traffic_from_remote_hosts() {
        let rules = render_host_firewall_nftables_rules(&HostFirewallConfig::default());
        assert!(!rules.contains("elements ="), "{rules}");
        assert!(rules.contains("@cluster_peers_v4 accept"), "{rules}");
    }

    #[test]
    fn ipv6_peers_go_to_the_ipv6_set_and_mapped_addresses_to_ipv4() {
        let cfg = HostFirewallConfig {
            cluster_peers: vec![
                "fd00::2".parse().unwrap(),
                "::ffff:10.0.0.9".parse().unwrap(),
            ],
            ..Default::default()
        };
        let rules = render_host_firewall_nftables_rules(&cfg);
        assert!(rules.contains("elements = { 10.0.0.9 }"), "{rules}");
        assert!(rules.contains("elements = { fd00::2 }"), "{rules}");
    }

    #[test]
    fn peer_update_is_atomic_flush_then_add() {
        let script = render_cluster_peers_update(&["10.0.0.5".parse().unwrap()]);
        assert_eq!(
            script,
            "flush set inet tachyk_host_fw cluster_peers_v4\nflush set inet tachyk_host_fw cluster_peers_v6\nadd element inet tachyk_host_fw cluster_peers_v4 { 10.0.0.5 }\n"
        );
    }

    #[test]
    fn cluster_peer_set_merges_membership_sources_and_skips_unspecified() {
        let peers = cluster_peer_set(
            &[
                "10.0.0.2:7501".parse().unwrap(),
                "0.0.0.0:7502".parse().unwrap(),
            ],
            &["10.0.0.1:7443".parse().unwrap()],
            &["10.0.0.4:51820".parse().unwrap()],
            &["10.0.0.2".parse().unwrap()],
        );
        let rendered: Vec<String> = peers.iter().map(ToString::to_string).collect();
        assert_eq!(rendered, vec!["10.0.0.1", "10.0.0.2", "10.0.0.4"]);
    }
}
