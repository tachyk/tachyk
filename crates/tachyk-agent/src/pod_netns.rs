//! Per-pod Linux network namespace, bridge (`tachyk-br0`), and veth pair management
//! for built-in `tachyk-net` pod networking.
//!
//! Each non-`hostNetwork` pod gets an isolated Linux network namespace
//! (`/var/run/netns/tachyk-<8hex>`) with its own `lo` and `eth0` assigned the pod's
//! IPAM address (`<pod_ip>/<prefix>`), connected via a veth pair (`vth<8hex>`) to
//! `tachyk-br0` (with hairpin mode enabled) so pods on the same node never collide on
//! ports and are directly routable across nodes over the VXLAN/WireGuard overlay.

use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::path::Path;

/// Internal environment variable carrying the pod's Linux network namespace path
/// to all containers (init, main, sidecar, ephemeral) within the same Pod.
pub const POD_NETNS_ENV: &str = "TACHYK_POD_NETNS_PATH";

/// Internal environment variable carrying JSON-encoded hostPort mappings for a pod.
pub const HOST_PORTS_ENV: &str = "TACHYK_HOST_PORTS_JSON";

/// A single container `hostPort` mapping to program via host iptables DNAT.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HostPortMapping {
    #[serde(default)]
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    #[serde(default = "default_tcp_protocol")]
    pub protocol: String,
}

fn default_tcp_protocol() -> String {
    "TCP".to_string()
}

/// Host bridge device connecting all local built-in CNI pod veth pairs.
pub const POD_BRIDGE_NAME: &str = "tachyk-br0";

static POD_MTU: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

/// Records the pod interface MTU for subsequently created pod namespaces.
pub fn set_pod_mtu(mtu: u16) {
    POD_MTU.store(mtu, std::sync::atomic::Ordering::Relaxed);
}

/// Returns the pod interface MTU for pod `eth0`, veth pairs, and `tachyk-br0`.
pub fn pod_mtu() -> u16 {
    match POD_MTU.load(std::sync::atomic::Ordering::Relaxed) {
        0 => {
            let uplink = tachyk_net::mtu::detect_uplink_mtu(None, None);
            uplink
                .mtu
                .saturating_sub(tachyk_net::mtu::VXLAN_OVERHEAD_IPV4)
        }
        mtu => mtu,
    }
}

/// Applies `mtu` to the pod bridge, all host-side pod veths, and `eth0` in
/// every existing `tachyk-*` pod network namespace, so pods created before a
/// restart or MTU change use the current value.
#[cfg(target_os = "linux")]
pub fn apply_pod_mtu_to_existing(mtu: u16) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let mtu_str = mtu.to_string();
    if Path::new(&format!("/sys/class/net/{POD_BRIDGE_NAME}")).exists() {
        let _ = run_cmd("ip", &["link", "set", POD_BRIDGE_NAME, "mtu", &mtu_str]);
    }
    // Only change veth pairs attached to the tachyk pod bridge.
    if let Ok(entries) = std::fs::read_dir(format!("/sys/class/net/{POD_BRIDGE_NAME}/brif")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("vth") {
                let _ = run_cmd("ip", &["link", "set", &name, "mtu", &mtu_str]);
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir("/var/run/netns") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("tachyk-") {
                let _ = run_cmd("ip", &["-n", &name, "link", "set", "eth0", "mtu", &mtu_str]);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn apply_pod_mtu_to_existing(_mtu: u16) {}

/// Deterministic Linux netns and veth names derived from a pod's store key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodNetnsNames {
    pub ns_name: String,
    pub netns_path: String,
    pub veth_host: String,
    pub veth_peer: String,
}

/// IPv4 addresses currently assigned to `eth0` in existing `tachyk-*` pod
/// network namespaces. After an agent restart the in-memory IPAM is empty
/// while pod sandboxes keep running, so these addresses must be reserved
/// before new pods are allocated.
#[cfg(target_os = "linux")]
pub fn existing_pod_netns_ipv4s() -> Vec<std::net::Ipv4Addr> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/var/run/netns") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("tachyk-") {
            continue;
        }
        let Ok(output) = std::process::Command::new("ip")
            .args(["-n", &name, "-4", "-o", "addr", "show", "eth0"])
            .output()
        else {
            continue;
        };
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut fields = line.split_whitespace();
            while let Some(f) = fields.next() {
                if f == "inet"
                    && let Some(cidr) = fields.next()
                    && let Some(ip) = cidr.split('/').next()
                    && let Ok(ip) = ip.parse::<std::net::Ipv4Addr>()
                {
                    out.push(ip);
                }
            }
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn existing_pod_netns_ipv4s() -> Vec<std::net::Ipv4Addr> {
    Vec::new()
}

/// True when a `tachyk-*` pod network namespace other than the one for
/// `pod_key` already holds `ip`. A stored `pod_ip` that collides this way must
/// not be reused, or two live pods answer ARP for the same address.
#[cfg(target_os = "linux")]
pub fn pod_ip_held_by_other_netns(pod_key: &str, ip: std::net::Ipv4Addr) -> bool {
    let own = pod_netns_names(pod_key).ns_name;
    let Ok(entries) = std::fs::read_dir("/var/run/netns") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("tachyk-") || name == own {
            continue;
        }
        let Ok(output) = std::process::Command::new("ip")
            .args(["-n", &name, "-4", "-o", "addr", "show", "eth0"])
            .output()
        else {
            continue;
        };
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut fields = line.split_whitespace();
            while let Some(f) = fields.next() {
                if f == "inet"
                    && let Some(cidr) = fields.next()
                    && cidr.split('/').next() == Some(ip.to_string().as_str())
                {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(not(target_os = "linux"))]
pub fn pod_ip_held_by_other_netns(_pod_key: &str, _ip: std::net::Ipv4Addr) -> bool {
    false
}

/// Computes deterministic, `IFNAMSIZ`-safe (<= 15 chars) netns and veth names from `pod_key`.
pub fn pod_netns_names(pod_key: &str) -> PodNetnsNames {
    // 64-bit FNV-1a hash folded to 32-bit hex (8 chars) -> veth names are 11 chars (<= 15).
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in pod_key.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let id = ((h >> 32) ^ (h & 0xffff_ffff)) as u32;
    let hex = format!("{id:08x}");
    let ns_name = format!("tachyk-{hex}");
    let netns_path = format!("/var/run/netns/{ns_name}");
    PodNetnsNames {
        ns_name,
        netns_path,
        veth_host: format!("vth{hex}"),
        veth_peer: format!("vtp{hex}"),
    }
}

/// Parses an IPv4 CIDR string (e.g. `10.244.0.0/24`) into `(gateway_ip, prefix_len, canonical_cidr)`.
pub fn parse_pod_cidr(cidr: &str) -> Result<(Ipv4Addr, u8, String), String> {
    let (ip_str, prefix_str) = cidr
        .trim()
        .split_once('/')
        .ok_or_else(|| format!("invalid pod CIDR '{cidr}'"))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| format!("invalid pod CIDR IP '{ip_str}'"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| format!("invalid pod CIDR prefix '{prefix_str}'"))?;
    if !(8..=30).contains(&prefix) {
        return Err(format!("unsupported pod CIDR prefix /{prefix}"));
    }
    let mask = !0u32 << (32 - prefix);
    let net = Ipv4Addr::from(u32::from(ip) & mask);
    let gw = Ipv4Addr::from(u32::from(net) + 1);
    Ok((gw, prefix, format!("{net}/{prefix}")))
}

#[cfg(target_os = "linux")]
fn run_cmd(bin: &str, args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("{bin} {}: {e}", args.join(" ")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{bin} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Parses `ip -4 -o addr show dev <bridge>` output and returns all IPv4 CIDRs on the device.
pub fn parse_bridge_ipv4_addrs(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            while let Some(tok) = it.next() {
                if tok == "inet" {
                    return it.next().map(str::to_string);
                }
            }
            None
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn reconcile_bridge_ipv4_addrs(bridge: &str, desired_gw_cidr: &str) -> Result<(), String> {
    run_cmd("ip", &["addr", "replace", desired_gw_cidr, "dev", bridge])?;
    if let Ok(out) = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", bridge])
        .output()
        && out.status.success()
    {
        for existing in parse_bridge_ipv4_addrs(&String::from_utf8_lossy(&out.stdout)) {
            if existing != desired_gw_cidr {
                let _ = std::process::Command::new("ip")
                    .args(["addr", "del", &existing, "dev", bridge])
                    .output();
            }
        }
    }
    Ok(())
}

/// Reconciles `tachyk-br0`'s IPv4 gateway address if the bridge already exists on Linux as root.
/// Prevents stale `/16` fallback addresses from conflicting with cross-node VXLAN routes.
#[cfg(target_os = "linux")]
pub fn reconcile_pod_bridge_if_present(pod_cidr: &str) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if !std::path::Path::new(&format!("/sys/class/net/{POD_BRIDGE_NAME}")).exists() {
        return;
    }
    if let Ok((gw, prefix, _)) = parse_pod_cidr(pod_cidr) {
        let gw_cidr = format!("{gw}/{prefix}");
        let _ = reconcile_bridge_ipv4_addrs(POD_BRIDGE_NAME, &gw_cidr);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn reconcile_pod_bridge_if_present(_pod_cidr: &str) {}

#[cfg(target_os = "linux")]
fn ensure_iptables_rule(table: &str, chain: &str, rule: &[&str]) {
    let mut check = vec!["-w", "-t", table, "-C", chain];
    check.extend_from_slice(rule);
    if std::process::Command::new("iptables")
        .args(&check)
        .status()
        .is_ok_and(|s| s.success())
    {
        return;
    }
    let mut add = vec!["-w", "-t", table, "-A", chain];
    add.extend_from_slice(rule);
    let _ = std::process::Command::new("iptables").args(&add).status();
}

/// Ensures the node's pod bridge (`tachyk-br0`), sysctls, forwarding rules, and outbound NAT
/// are configured, then creates an isolated Linux network namespace and veth pair for the pod.
///
/// Returns `Ok(Some(netns_path))` when running as root on Linux, or `Ok(None)` when
/// unprivileged / non-Linux so local tests and unprivileged dev runs degrade gracefully.
#[cfg(target_os = "linux")]
pub fn setup_builtin_pod_netns(
    pod_key: &str,
    pod_ip: Ipv4Addr,
    pod_cidr: &str,
) -> Result<Option<String>, String> {
    // Only create kernel netns/veth when running as root (euid == 0).
    if unsafe { libc::geteuid() } != 0 {
        return Ok(None);
    }
    let (gw, prefix, canonical_cidr) = parse_pod_cidr(pod_cidr)?;
    let gw_cidr = format!("{gw}/{prefix}");
    let pod_ip_cidr = format!("{pod_ip}/{prefix}");
    let mtu_str = pod_mtu().to_string();
    let names = pod_netns_names(pod_key);

    // 1. Ensure tachyk-br0 exists with ONLY the node's pod-CIDR gateway IP and is UP.
    let _ = std::process::Command::new("ip")
        .args(["link", "add", POD_BRIDGE_NAME, "type", "bridge"])
        .output();
    reconcile_bridge_ipv4_addrs(POD_BRIDGE_NAME, &gw_cidr)?;
    run_cmd("ip", &["link", "set", POD_BRIDGE_NAME, "mtu", &mtu_str])?;
    run_cmd("ip", &["link", "set", POD_BRIDGE_NAME, "up"])?;

    // Enable IPv4 forwarding and route_localnet (for Cluster DNS 10.96.0.10 -> 127.0.0.1:5353).
    let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n");
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/route_localnet", b"1\n");
    let _ = std::fs::write(
        format!("/proc/sys/net/ipv4/conf/{POD_BRIDGE_NAME}/route_localnet"),
        b"1\n",
    );

    // Allow forwarding to/from tachyk-br0 and masquerade outbound non-cluster traffic
    // while preserving pod source IPs for intra-cluster / cross-node VXLAN traffic.
    ensure_iptables_rule(
        "filter",
        "FORWARD",
        &["-i", POD_BRIDGE_NAME, "-j", "ACCEPT"],
    );
    ensure_iptables_rule(
        "filter",
        "FORWARD",
        &["-o", POD_BRIDGE_NAME, "-j", "ACCEPT"],
    );
    ensure_iptables_rule(
        "filter",
        "INPUT",
        &[
            "-i",
            POD_BRIDGE_NAME,
            "-p",
            "udp",
            "--dport",
            "5353",
            "-j",
            "ACCEPT",
        ],
    );
    ensure_iptables_rule(
        "filter",
        "INPUT",
        &[
            "-i",
            POD_BRIDGE_NAME,
            "-p",
            "tcp",
            "--dport",
            "5353",
            "-j",
            "ACCEPT",
        ],
    );
    ensure_iptables_rule(
        "nat",
        "POSTROUTING",
        &[
            "-s",
            &canonical_cidr,
            "!",
            "-d",
            "10.244.0.0/16",
            "-j",
            "MASQUERADE",
        ],
    );

    // 2. Clean any stale veth/netns for this pod key, then create fresh netns + veth pair.
    let _ = std::process::Command::new("ip")
        .args(["link", "del", &names.veth_host])
        .output();
    let _ = std::process::Command::new("ip")
        .args(["netns", "del", &names.ns_name])
        .output();

    run_cmd("ip", &["netns", "add", &names.ns_name])?;
    if let Err(err) = (|| -> Result<(), String> {
        run_cmd(
            "ip",
            &[
                "link",
                "add",
                &names.veth_host,
                "type",
                "veth",
                "peer",
                "name",
                &names.veth_peer,
            ],
        )?;
        run_cmd(
            "ip",
            &["link", "set", &names.veth_host, "master", POD_BRIDGE_NAME],
        )?;
        run_cmd("ip", &["link", "set", &names.veth_host, "mtu", &mtu_str])?;
        run_cmd("ip", &["link", "set", &names.veth_host, "up"])?;
        run_cmd("ip", &["link", "set", POD_BRIDGE_NAME, "mtu", &mtu_str])?;
        // Enable bridge hairpin mode so a pod can reach its own Service ClusterIP.
        let _ = std::process::Command::new("ip")
            .args([
                "link",
                "set",
                &names.veth_host,
                "type",
                "bridge_slave",
                "hairpin",
                "on",
            ])
            .output();
        run_cmd(
            "ip",
            &["link", "set", &names.veth_peer, "netns", &names.ns_name],
        )?;
        run_cmd("ip", &["-n", &names.ns_name, "link", "set", "lo", "up"])?;
        run_cmd(
            "ip",
            &[
                "-n",
                &names.ns_name,
                "link",
                "set",
                &names.veth_peer,
                "name",
                "eth0",
            ],
        )?;
        run_cmd(
            "ip",
            &["-n", &names.ns_name, "link", "set", "eth0", "mtu", &mtu_str],
        )?;
        run_cmd(
            "ip",
            &[
                "-n",
                &names.ns_name,
                "addr",
                "add",
                &pod_ip_cidr,
                "dev",
                "eth0",
            ],
        )?;
        run_cmd("ip", &["-n", &names.ns_name, "link", "set", "eth0", "up"])?;
        let gw_str = gw.to_string();
        run_cmd(
            "ip",
            &[
                "-n",
                &names.ns_name,
                "route",
                "replace",
                "default",
                "via",
                &gw_str,
                "dev",
                "eth0",
            ],
        )?;
        Ok(())
    })() {
        teardown_builtin_pod_netns(pod_key);
        return Err(err);
    }

    Ok(Some(names.netns_path))
}

#[cfg(not(target_os = "linux"))]
pub fn setup_builtin_pod_netns(
    _pod_key: &str,
    _pod_ip: Ipv4Addr,
    _pod_cidr: &str,
) -> Result<Option<String>, String> {
    Ok(None)
}

/// Computes the deterministic per-pod iptables chain name for hostPort DNAT rules.
pub fn host_port_chain_name(pod_key: &str) -> String {
    let names = pod_netns_names(pod_key);
    let hex = names
        .ns_name
        .strip_prefix("tachyk-")
        .unwrap_or(&names.ns_name);
    format!("TACHYK-HP-{hex}")
}

/// Renders the per-pod iptables `nat` chain rules for `mappings`.
pub fn render_host_port_chain_rules(
    chain: &str,
    pod_ip: Ipv4Addr,
    mappings: &[HostPortMapping],
) -> Vec<Vec<String>> {
    let mut rules = Vec::new();
    for m in mappings {
        if m.host_port == 0 || m.container_port == 0 {
            continue;
        }
        let proto = match m.protocol.to_ascii_lowercase().as_str() {
            "udp" => "udp",
            "sctp" => "sctp",
            _ => "tcp",
        };
        let dst_args: Vec<String> = if m.host_ip.is_empty() || m.host_ip == "0.0.0.0" {
            vec![
                "-m".to_string(),
                "addrtype".to_string(),
                "--dst-type".to_string(),
                "LOCAL".to_string(),
            ]
        } else if let Ok(v4) = m.host_ip.parse::<Ipv4Addr>() {
            vec!["-d".to_string(), format!("{v4}/32")]
        } else {
            continue;
        };
        let hp = m.host_port.to_string();
        let dest = format!("{pod_ip}:{}", m.container_port);

        let mut mark_rule = vec![
            "-t".to_string(),
            "nat".to_string(),
            "-A".to_string(),
            chain.to_string(),
        ];
        mark_rule.extend(dst_args.iter().cloned());
        mark_rule.extend([
            "-p".to_string(),
            proto.to_string(),
            "-m".to_string(),
            proto.to_string(),
            "--dport".to_string(),
            hp.clone(),
            "-j".to_string(),
            "MARK".to_string(),
            "--or-mark".to_string(),
            "0x4000".to_string(),
        ]);
        rules.push(mark_rule);

        let mut dnat_rule = vec![
            "-t".to_string(),
            "nat".to_string(),
            "-A".to_string(),
            chain.to_string(),
        ];
        dnat_rule.extend(dst_args);
        dnat_rule.extend([
            "-p".to_string(),
            proto.to_string(),
            "-m".to_string(),
            proto.to_string(),
            "--dport".to_string(),
            hp,
            "-j".to_string(),
            "DNAT".to_string(),
            "--to-destination".to_string(),
            dest,
        ]);
        rules.push(dnat_rule);
    }
    rules
}

#[cfg(target_os = "linux")]
fn ensure_iptables_nat_jump(parent: &str, target: &str) {
    let check = std::process::Command::new("iptables")
        .args(["-t", "nat", "-C", parent, "-j", target])
        .output();
    if !check.is_ok_and(|o| o.status.success()) {
        let _ = std::process::Command::new("iptables")
            .args(["-t", "nat", "-I", parent, "1", "-j", target])
            .output();
    }
}

/// Programs host-side iptables DNAT rules for a pod's `hostPort` mappings.
#[cfg(target_os = "linux")]
pub fn setup_host_ports(
    pod_key: &str,
    pod_ip: Ipv4Addr,
    mappings: &[HostPortMapping],
) -> Result<(), String> {
    if mappings.is_empty() || unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    // Enable route_localnet so 127.0.0.1:<hostPort> DNAT to pod IP works cleanly.
    let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n");
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/route_localnet", b"1\n");
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/default/route_localnet", b"1\n");
    if let Ok(entries) = std::fs::read_dir("/proc/sys/net/ipv4/conf") {
        for entry in entries.flatten() {
            let _ = std::fs::write(entry.path().join("route_localnet"), b"1\n");
        }
    }

    let chain = host_port_chain_name(pod_key);
    let _ = std::process::Command::new("iptables")
        .args(["-t", "nat", "-N", "TACHYK-HOSTPORTS"])
        .output();
    let _ = std::process::Command::new("iptables")
        .args(["-t", "nat", "-N", "TACHYK-HP-POSTROUTING"])
        .output();
    let check_masq = std::process::Command::new("iptables")
        .args([
            "-t",
            "nat",
            "-C",
            "TACHYK-HP-POSTROUTING",
            "-m",
            "mark",
            "--mark",
            "0x4000/0x4000",
            "-j",
            "MASQUERADE",
        ])
        .output();
    if !check_masq.is_ok_and(|o| o.status.success()) {
        let _ = std::process::Command::new("iptables")
            .args([
                "-t",
                "nat",
                "-A",
                "TACHYK-HP-POSTROUTING",
                "-m",
                "mark",
                "--mark",
                "0x4000/0x4000",
                "-j",
                "MASQUERADE",
            ])
            .output();
    }
    ensure_iptables_nat_jump("PREROUTING", "TACHYK-HOSTPORTS");
    ensure_iptables_nat_jump("OUTPUT", "TACHYK-HOSTPORTS");
    ensure_iptables_nat_jump("POSTROUTING", "TACHYK-HP-POSTROUTING");

    let _ = std::process::Command::new("iptables")
        .args(["-t", "nat", "-N", &chain])
        .output();
    let _ = std::process::Command::new("iptables")
        .args(["-t", "nat", "-F", &chain])
        .output();

    for rule in render_host_port_chain_rules(&chain, pod_ip, mappings) {
        let args: Vec<&str> = rule.iter().map(String::as_str).collect();
        run_cmd("iptables", &args)?;
    }

    let check_jump = std::process::Command::new("iptables")
        .args(["-t", "nat", "-C", "TACHYK-HOSTPORTS", "-j", &chain])
        .output();
    if !check_jump.is_ok_and(|o| o.status.success()) {
        run_cmd(
            "iptables",
            &["-t", "nat", "-A", "TACHYK-HOSTPORTS", "-j", &chain],
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn setup_host_ports(
    _pod_key: &str,
    _pod_ip: Ipv4Addr,
    _mappings: &[HostPortMapping],
) -> Result<(), String> {
    Ok(())
}

/// Best-effort teardown of a pod's hostPort iptables DNAT chain.
#[cfg(target_os = "linux")]
pub fn teardown_host_ports(pod_key: &str) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let chain = host_port_chain_name(pod_key);
    let _ = std::process::Command::new("iptables")
        .args(["-t", "nat", "-D", "TACHYK-HOSTPORTS", "-j", &chain])
        .output();
    let _ = std::process::Command::new("iptables")
        .args(["-t", "nat", "-F", &chain])
        .output();
    let _ = std::process::Command::new("iptables")
        .args(["-t", "nat", "-X", &chain])
        .output();
}

#[cfg(not(target_os = "linux"))]
pub fn teardown_host_ports(_pod_key: &str) {}

/// Best-effort teardown of the pod's host veth and Linux network namespace.
#[cfg(target_os = "linux")]
pub fn teardown_builtin_pod_netns(pod_key: &str) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    teardown_host_ports(pod_key);
    let names = pod_netns_names(pod_key);
    let _ = std::process::Command::new("ip")
        .args(["link", "del", &names.veth_host])
        .output();
    let _ = std::process::Command::new("ip")
        .args(["netns", "del", &names.ns_name])
        .output();
}

#[cfg(not(target_os = "linux"))]
pub fn teardown_builtin_pod_netns(_pod_key: &str) {}

/// Names of builtin pod network namespaces that do not belong to a live pod.
///
/// An agent restart forgets in-memory state, but kernel namespaces created for
/// pods that were deleted earlier can remain. IPAM then starts again at the
/// first host address and can assign an address that a leftover namespace still
/// holds. Both interfaces answer ARP, so probes and pod-to-pod traffic
/// intermittently reach the leftover namespace instead of the live pod.
pub fn orphan_pod_netns_names(
    existing: &[String],
    live_pod_keys: &std::collections::HashSet<String>,
) -> Vec<String> {
    let live: std::collections::HashSet<String> = live_pod_keys
        .iter()
        .map(|key| pod_netns_names(key).ns_name)
        .collect();
    existing
        .iter()
        .filter(|name| name.starts_with("tachyk-") && !live.contains(*name))
        .cloned()
        .collect()
}

/// Removes builtin pod network namespaces left behind by pods that are no longer
/// assigned to this node. Safe to call on every reconcile: live pod namespaces
/// are kept.
#[cfg(target_os = "linux")]
pub fn sweep_orphaned_pod_netns(live_pod_keys: &std::collections::HashSet<String>) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir("/var/run/netns") else {
        return;
    };
    let existing: Vec<String> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    for ns_name in orphan_pod_netns_names(&existing, live_pod_keys) {
        let Some(hex) = ns_name.strip_prefix("tachyk-") else {
            continue;
        };
        let veth = format!("vth{hex}");
        let _ = std::process::Command::new("ip")
            .args(["link", "del", &veth])
            .output();
        let _ = std::process::Command::new("ip")
            .args(["netns", "del", &ns_name])
            .output();
    }
}

#[cfg(not(target_os = "linux"))]
pub fn sweep_orphaned_pod_netns(_live_pod_keys: &std::collections::HashSet<String>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pod_netns_names_are_deterministic_distinct_and_ifnamsiz_safe() {
        let a = pod_netns_names("pods/default/nginx-1");
        let b = pod_netns_names("pods/default/nginx-2");
        assert_eq!(a, pod_netns_names("pods/default/nginx-1"));
        assert_ne!(a.ns_name, b.ns_name);
        assert!(a.veth_host.len() <= 15);
        assert!(a.veth_peer.len() <= 15);
        assert!(a.netns_path.starts_with("/var/run/netns/tachyk-"));
    }

    #[test]
    fn parse_pod_cidr_computes_gateway_and_canonical_network() {
        let (gw, pfx, canon) = parse_pod_cidr("10.244.1.7/24").unwrap();
        assert_eq!(gw, Ipv4Addr::new(10, 244, 1, 1));
        assert_eq!(pfx, 24);
        assert_eq!(canon, "10.244.1.0/24");
        assert!(parse_pod_cidr("bad-cidr").is_err());
        assert!(parse_pod_cidr("10.244.0.0/31").is_err());
    }

    #[test]
    fn parse_bridge_ipv4_addrs_extracts_all_cidrs() {
        let sample = "3: tachyk-br0    inet 10.244.2.1/24 scope global tachyk-br0\\       valid_lft forever\n3: tachyk-br0    inet 10.244.0.1/16 scope global tachyk-br0\\       valid_lft forever\n";
        assert_eq!(
            parse_bridge_ipv4_addrs(sample),
            vec!["10.244.2.1/24".to_string(), "10.244.0.1/16".to_string()]
        );
    }

    #[test]
    fn render_host_port_chain_rules_separates_host_ip_and_protocol() {
        let chain = host_port_chain_name("pods/hostport/pod1");
        let rules = render_host_port_chain_rules(
            &chain,
            Ipv4Addr::new(10, 244, 0, 9),
            &[
                HostPortMapping {
                    host_ip: "127.0.0.1".to_string(),
                    host_port: 54323,
                    container_port: 8080,
                    protocol: "TCP".to_string(),
                },
                HostPortMapping {
                    host_ip: "167.235.198.61".to_string(),
                    host_port: 54323,
                    container_port: 8081,
                    protocol: "UDP".to_string(),
                },
                HostPortMapping {
                    host_ip: String::new(),
                    host_port: 54324,
                    container_port: 8082,
                    protocol: "TCP".to_string(),
                },
            ],
        );
        assert_eq!(rules.len(), 6);
        let joined: Vec<String> = rules.into_iter().map(|r| r.join(" ")).collect();
        assert!(joined[1].contains(
            "-d 127.0.0.1/32 -p tcp -m tcp --dport 54323 -j DNAT --to-destination 10.244.0.9:8080"
        ));
        assert!(joined[3].contains("-d 167.235.198.61/32 -p udp -m udp --dport 54323 -j DNAT --to-destination 10.244.0.9:8081"));
        assert!(joined[5].contains("-m addrtype --dst-type LOCAL -p tcp -m tcp --dport 54324 -j DNAT --to-destination 10.244.0.9:8082"));
    }

    #[test]
    fn orphan_pod_netns_names_keeps_live_pods_and_ignores_other_namespaces() {
        let live_key = "pods/default/nginx-1".to_string();
        let stale_key = "pods/default/deleted-pod".to_string();
        let live_ns = pod_netns_names(&live_key).ns_name;
        let stale_ns = pod_netns_names(&stale_key).ns_name;
        let existing = vec![live_ns.clone(), stale_ns.clone(), "cni-other".to_string()];
        let live = std::collections::HashSet::from([live_key]);
        assert_eq!(orphan_pod_netns_names(&existing, &live), vec![stale_ns]);
        assert!(orphan_pod_netns_names(&[live_ns], &live).is_empty());
    }
}
