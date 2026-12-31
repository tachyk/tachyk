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

/// Node-global network state that was last reconciled: `(gateway_cidr, canonical_cidr, mtu)`.
#[cfg(target_os = "linux")]
static NODE_NET_STATE: parking_lot::Mutex<Option<(String, String, u16)>> =
    parking_lot::Mutex::new(None);

/// Serializes node-global reconciliation and per-pod netlink setup sections that
/// touch shared devices.
#[cfg(target_os = "linux")]
static NODE_NET_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// Reconciles the node-global pod network: bridge `tachyk-br0` with the node's
/// pod-CIDR gateway address, bridge MTU, forwarding sysctls, and the forwarding
/// and masquerade firewall rules.
///
/// This used to run for every pod, spawning about ten `ip` and `iptables`
/// processes per pod start. It now runs once and is repeated only when the pod
/// CIDR or MTU changes or the bridge disappeared.
#[cfg(target_os = "linux")]
fn ensure_node_pod_network(
    nl: &mut crate::pod_netlink::Nl,
    gw_cidr: &str,
    canonical_cidr: &str,
    mtu: u16,
) -> Result<(), String> {
    let mut state = NODE_NET_STATE.lock();
    let want = (gw_cidr.to_string(), canonical_cidr.to_string(), mtu);
    if state.as_ref() == Some(&want) && crate::pod_netlink::link_exists(POD_BRIDGE_NAME) {
        return Ok(());
    }
    nl.add_bridge(POD_BRIDGE_NAME)
        .map_err(|e| format!("create bridge {POD_BRIDGE_NAME}: {e}"))?;
    reconcile_bridge_ipv4_addrs_nl(nl, POD_BRIDGE_NAME, gw_cidr)?;
    nl.set_mtu(POD_BRIDGE_NAME, u32::from(mtu))
        .map_err(|e| format!("set bridge mtu {mtu}: {e}"))?;
    nl.set_up(POD_BRIDGE_NAME)
        .map_err(|e| format!("bring bridge up: {e}"))?;

    // Enable IPv4 forwarding and route_localnet (for Cluster DNS 10.96.0.10 -> 127.0.0.1:5353).
    let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n");
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/route_localnet", b"1\n");
    let _ = std::fs::write(
        format!("/proc/sys/net/ipv4/conf/{POD_BRIDGE_NAME}/route_localnet"),
        b"1\n",
    );

    // Allow forwarding to/from tachyk-br0 and masquerade outbound non-cluster traffic
    // while preserving pod source IPs for intra-cluster / cross-node VXLAN traffic.
    ensure_node_firewall_rules(canonical_cidr);
    *state = Some(want);
    Ok(())
}

#[cfg(target_os = "linux")]
fn reconcile_bridge_ipv4_addrs_nl(
    nl: &mut crate::pod_netlink::Nl,
    bridge: &str,
    desired_gw_cidr: &str,
) -> Result<(), String> {
    let (ip_str, prefix_str) = desired_gw_cidr
        .split_once('/')
        .ok_or_else(|| format!("invalid gateway CIDR {desired_gw_cidr}"))?;
    let want_ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| format!("invalid gateway CIDR {desired_gw_cidr}"))?;
    let want_prefix: u8 = prefix_str
        .parse()
        .map_err(|_| format!("invalid gateway CIDR {desired_gw_cidr}"))?;
    nl.add_addr_v4(bridge, want_ip, want_prefix)
        .map_err(|e| format!("ip addr replace {desired_gw_cidr} dev {bridge}: {e}"))?;
    if let Ok(addrs) = nl.list_addrs_v4(bridge) {
        for (addr, prefix) in addrs {
            if addr != want_ip || prefix != want_prefix {
                let _ = nl.del_addr_v4(bridge, addr, prefix);
            }
        }
    }
    Ok(())
}

/// Node-global firewall rules for the pod bridge, installed in one
/// `iptables-restore --noflush` transaction per table instead of one process
/// per rule check and append.
#[cfg(target_os = "linux")]
fn ensure_node_firewall_rules(canonical_cidr: &str) {
    let filter_rules: [(&str, String); 4] = [
        ("FORWARD", format!("-i {POD_BRIDGE_NAME} -j ACCEPT")),
        ("FORWARD", format!("-o {POD_BRIDGE_NAME} -j ACCEPT")),
        (
            "INPUT",
            format!("-i {POD_BRIDGE_NAME} -p udp --dport 5353 -j ACCEPT"),
        ),
        (
            "INPUT",
            format!("-i {POD_BRIDGE_NAME} -p tcp --dport 5353 -j ACCEPT"),
        ),
    ];
    let nat_rules: [(&str, String); 1] = [(
        "POSTROUTING",
        format!("-s {canonical_cidr} ! -d 10.244.0.0/16 -j MASQUERADE"),
    )];
    ensure_rules_batched("filter", &filter_rules);
    ensure_rules_batched("nat", &nat_rules);
}

/// Drops implicit `-m udp` / `-m tcp` tokens so rule presence checks match `iptables -S`.
#[cfg(target_os = "linux")]
fn normalize_iptables_rule(line: &str) -> String {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "-m" && i + 1 < tokens.len() && matches!(tokens[i + 1], "udp" | "tcp") {
            i += 2;
            continue;
        }
        out.push(tokens[i]);
        i += 1;
    }
    out.join(" ")
}

/// Adds the rules that are not yet present, batching the additions into a
/// single `iptables-restore --noflush` transaction. Falls back to per-rule
/// `iptables` invocations when `iptables-restore` is unavailable.
#[cfg(target_os = "linux")]
fn ensure_rules_batched(table: &str, rules: &[(&str, String)]) {
    let existing = std::process::Command::new("iptables")
        .args(["-w", "-t", table, "-S"])
        .output();
    let existing_text = match existing {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => String::new(),
    };
    // `iptables -S` inserts implicit match modules (`-m udp`, `-m tcp`).
    let present: std::collections::HashSet<String> =
        existing_text.lines().map(normalize_iptables_rule).collect();
    let missing: Vec<String> = rules
        .iter()
        .map(|(chain, rule)| format!("-A {chain} {rule}"))
        .filter(|line| !present.contains(&normalize_iptables_rule(line)))
        .collect();
    if missing.is_empty() {
        return;
    }
    let mut script = format!("*{table}\n");
    for line in &missing {
        script.push_str(line);
        script.push('\n');
    }
    script.push_str("COMMIT\n");
    if !iptables_restore(&script) {
        for (chain, rule) in rules {
            let args: Vec<&str> = rule.split_whitespace().collect();
            ensure_iptables_rule(table, chain, &args);
        }
    }
}

/// Applies an `iptables-restore` script as one transaction. Returns false when
/// `iptables-restore` cannot be executed or rejects the script.
#[cfg(target_os = "linux")]
fn iptables_restore(script: &str) -> bool {
    use std::io::Write;
    let Ok(mut child) = std::process::Command::new("iptables-restore")
        .args(["-w", "--noflush"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(script.as_bytes()).is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }
    child.wait().is_ok_and(|s| s.success())
}

/// Ensures the node's pod bridge (`tachyk-br0`), sysctls, forwarding rules, and outbound NAT
/// are configured, then creates an isolated Linux network namespace and veth pair for the pod.
///
/// Returns `Ok(Some(netns_path))` when running as root on Linux, or `Ok(None)` when
/// unprivileged / non-Linux so local tests and unprivileged dev runs degrade gracefully.
///
/// All link, address, route, and namespace operations use rtnetlink directly;
/// no `ip` process is spawned on the pod startup path.
#[cfg(target_os = "linux")]
pub fn setup_builtin_pod_netns(
    pod_key: &str,
    pod_ip: Ipv4Addr,
    pod_cidr: &str,
) -> Result<Option<String>, String> {
    use crate::pod_netlink as nlx;
    use std::os::fd::AsRawFd;

    // Only create kernel netns/veth when running as root (euid == 0).
    if unsafe { libc::geteuid() } != 0 {
        return Ok(None);
    }
    let (gw, prefix, canonical_cidr) = parse_pod_cidr(pod_cidr)?;
    let gw_cidr = format!("{gw}/{prefix}");
    let mtu = pod_mtu();
    let names = pod_netns_names(pod_key);

    let _guard = NODE_NET_LOCK.lock();
    let mut nl = nlx::Nl::open().map_err(|e| format!("open rtnetlink: {e}"))?;

    // 1. Node-global bridge, sysctls, and firewall rules (once, or on change).
    ensure_node_pod_network(&mut nl, &gw_cidr, &canonical_cidr, mtu)?;

    // 2. Clean any stale veth/netns for this pod key, then create fresh netns + veth pair.
    //    Existence is checked first so no failing kernel operation is attempted.
    if nlx::link_exists(&names.veth_host) {
        let _ = nl.del_link(&names.veth_host);
    }
    if nlx::netns_exists(&names.ns_name) {
        let _ = nlx::netns_del(&names.ns_name);
    }

    nlx::netns_add(&names.ns_name).map_err(|e| format!("netns add {}: {e}", names.ns_name))?;
    let mtu32 = u32::from(mtu);
    if let Err(err) = (|| -> Result<(), String> {
        let ns_fd = nlx::netns_open(&names.ns_name)
            .map_err(|e| format!("open netns {}: {e}", names.ns_name))?;
        nl.add_veth_in_netns(&names.veth_host, &names.veth_peer, Some(ns_fd.as_raw_fd()))
            .map_err(|e| format!("create veth pair {}: {e}", names.veth_host))?;
        drop(ns_fd);
        nl.set_master(&names.veth_host, POD_BRIDGE_NAME)
            .map_err(|e| format!("attach {} to {POD_BRIDGE_NAME}: {e}", names.veth_host))?;
        nl.set_mtu(&names.veth_host, mtu32)
            .map_err(|e| format!("set veth mtu: {e}"))?;
        nl.set_up(&names.veth_host)
            .map_err(|e| format!("bring veth up: {e}"))?;
        // Enable bridge hairpin mode so a pod can reach its own Service ClusterIP.
        let _ = nl.set_hairpin(&names.veth_host);
        let peer = names.veth_peer.clone();
        let pod_mac = nlx::in_netns(&names.ns_name, |pnl| {
            pnl.set_up("lo")?;
            pnl.rename(&peer, "eth0")?;
            pnl.set_mtu("eth0", mtu32)?;
            pnl.add_addr_v4("eth0", pod_ip, prefix)?;
            pnl.set_up("eth0")?;
            pnl.replace_default_route_v4("eth0", gw)?;
            pnl.get_link_mac("eth0")
        })
        .map_err(|e| format!("configure pod netns {}: {e}", names.ns_name))?;
        // Immediately seed the host bridge ARP cache with the new pod's MAC so
        // reused pod IPs never blackhole probes or routed traffic on a stale
        // REACHABLE entry from a recently deleted pod.
        if nl
            .replace_neigh_v4(POD_BRIDGE_NAME, pod_ip, pod_mac)
            .is_err()
        {
            let _ = nl.del_neigh_v4(POD_BRIDGE_NAME, pod_ip);
        }
        Ok(())
    })() {
        teardown_builtin_pod_netns_locked(pod_key, Some(pod_ip));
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
    teardown_builtin_pod_netns_with_ip(pod_key, None);
}

/// Best-effort teardown of the pod's host veth, Linux network namespace, and
/// host bridge ARP neighbor entry for `pod_ip` (when known).
#[cfg(target_os = "linux")]
pub fn teardown_builtin_pod_netns_with_ip(pod_key: &str, pod_ip: Option<Ipv4Addr>) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    teardown_host_ports(pod_key);
    let _guard = NODE_NET_LOCK.lock();
    teardown_builtin_pod_netns_locked(pod_key, pod_ip);
}

#[cfg(target_os = "linux")]
fn teardown_builtin_pod_netns_locked(pod_key: &str, pod_ip: Option<Ipv4Addr>) {
    let names = pod_netns_names(pod_key);
    let mut nl = crate::pod_netlink::Nl::open().ok();
    if crate::pod_netlink::link_exists(&names.veth_host)
        && let Some(ref mut sock) = nl
    {
        let _ = sock.del_link(&names.veth_host);
    }
    if crate::pod_netlink::netns_exists(&names.ns_name) {
        let _ = crate::pod_netlink::netns_del(&names.ns_name);
    }
    if let (Some(ip), Some(sock)) = (pod_ip, nl.as_mut()) {
        let _ = sock.del_neigh_v4(POD_BRIDGE_NAME, ip);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn teardown_builtin_pod_netns(_pod_key: &str) {}

#[cfg(not(target_os = "linux"))]
pub fn teardown_builtin_pod_netns_with_ip(_pod_key: &str, _pod_ip: Option<Ipv4Addr>) {}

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
        if crate::pod_netlink::link_exists(&veth)
            && let Ok(mut nl) = crate::pod_netlink::Nl::open()
        {
            let _ = nl.del_link(&veth);
        }
        let _ = crate::pod_netlink::netns_del(&ns_name);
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

    #[test]
    fn orphan_pod_netns_names_keeps_a_pod_that_is_still_running_prestop() {
        // Graceful deletion removes the native pod record before preStop finishes.
        // The sweep must still treat that pod as live while shutdown is in progress,
        // otherwise the hook loses its network namespace and cannot deliver.
        let terminating = "pods/lifecycle/pod-with-prestop-exec-hook".to_string();
        let stale = "pods/default/deleted-pod".to_string();
        let terminating_ns = pod_netns_names(&terminating).ns_name;
        let stale_ns = pod_netns_names(&stale).ns_name;
        let existing = vec![terminating_ns.clone(), stale_ns.clone()];
        let store_live = std::collections::HashSet::new();
        assert!(orphan_pod_netns_names(&existing, &store_live).contains(&terminating_ns));
        let protected = std::collections::HashSet::from([terminating]);
        let orphans = orphan_pod_netns_names(&existing, &protected);
        assert_eq!(orphans, vec![stale_ns]);
        assert!(!orphans.contains(&terminating_ns));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn builtin_pod_netns_keeps_isolation_firewall_and_idempotent_cleanup() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let key_a = "pods/gb370/isolation-a";
        let key_b = "pods/gb370/isolation-b";
        let names_a = pod_netns_names(key_a);
        let names_b = pod_netns_names(key_b);
        teardown_builtin_pod_netns(key_a);
        teardown_builtin_pod_netns(key_b);

        let path_a = setup_builtin_pod_netns(key_a, Ipv4Addr::new(10, 244, 0, 21), "10.244.0.0/24")
            .expect("setup pod a");
        let path_b = setup_builtin_pod_netns(key_b, Ipv4Addr::new(10, 244, 0, 22), "10.244.0.0/24")
            .expect("setup pod b");
        let path_a = path_a.expect("root agent creates pod netns");
        let path_b = path_b.expect("root agent creates pod netns");
        assert_ne!(
            path_a, path_b,
            "each pod must get its own network namespace"
        );
        assert!(std::path::Path::new(&path_a).exists());
        assert!(std::path::Path::new(&path_b).exists());

        let inode = |path: &str| {
            std::fs::metadata(path).map(|m| {
                use std::os::unix::fs::MetadataExt;
                m.ino()
            })
        };
        let host_inode = inode("/proc/self/ns/net").expect("host netns");
        assert_ne!(inode(&path_a).expect("pod a netns"), host_inode);
        assert_ne!(
            inode(&path_a).expect("pod a netns"),
            inode(&path_b).expect("pod b netns")
        );

        let links_a = crate::pod_netlink::in_netns(&names_a.ns_name, |nl| {
            let mut names = Vec::new();
            for name in ["lo", "eth0", "tachyk-br0"] {
                if nl.link_index(name).is_ok() {
                    names.push(name.to_string());
                }
            }
            Ok(names)
        })
        .expect("inspect pod a netns");
        assert!(
            links_a.iter().any(|n| n == "eth0"),
            "pod netns must contain eth0"
        );
        assert!(
            links_a.iter().any(|n| n == "lo"),
            "pod netns must contain lo"
        );
        assert!(
            !links_a.iter().any(|n| n == "tachyk-br0"),
            "pod netns must not see the node bridge"
        );
        assert!(crate::pod_netlink::link_exists(&names_a.veth_host));
        assert!(crate::pod_netlink::link_exists(&names_b.veth_host));
        assert!(crate::pod_netlink::link_exists(POD_BRIDGE_NAME));

        let forward = std::process::Command::new("iptables")
            .args(["-w", "-S", "FORWARD"])
            .output()
            .expect("iptables");
        let forward = String::from_utf8_lossy(&forward.stdout);
        assert!(forward.contains("-A FORWARD -i tachyk-br0 -j ACCEPT"));
        assert!(forward.contains("-A FORWARD -o tachyk-br0 -j ACCEPT"));
        let input = std::process::Command::new("iptables")
            .args(["-w", "-S", "INPUT"])
            .output()
            .expect("iptables");
        let input = String::from_utf8_lossy(&input.stdout);
        let udp = input
            .lines()
            .filter(|l| {
                normalize_iptables_rule(l) == "-A INPUT -i tachyk-br0 -p udp --dport 5353 -j ACCEPT"
            })
            .count();
        let tcp = input
            .lines()
            .filter(|l| {
                normalize_iptables_rule(l) == "-A INPUT -i tachyk-br0 -p tcp --dport 5353 -j ACCEPT"
            })
            .count();
        assert!(udp >= 1, "DNS udp rule must be present: {input}");
        assert!(tcp >= 1, "DNS tcp rule must be present: {input}");
        let nat = std::process::Command::new("iptables")
            .args(["-w", "-t", "nat", "-S", "POSTROUTING"])
            .output()
            .expect("iptables");
        let nat = String::from_utf8_lossy(&nat.stdout);
        assert!(
            nat.contains("-s 10.244.0.0/24 ! -d 10.244.0.0/16 -j MASQUERADE"),
            "pod masquerade rule missing: {nat}"
        );

        setup_builtin_pod_netns(key_b, Ipv4Addr::new(10, 244, 0, 22), "10.244.0.0/24")
            .expect("second setup of pod b");
        let input_again = std::process::Command::new("iptables")
            .args(["-w", "-S", "INPUT"])
            .output()
            .expect("iptables");
        let input_again = String::from_utf8_lossy(&input_again.stdout);
        let udp_again = input_again
            .lines()
            .filter(|l| {
                normalize_iptables_rule(l) == "-A INPUT -i tachyk-br0 -p udp --dport 5353 -j ACCEPT"
            })
            .count();
        assert_eq!(
            udp_again, udp,
            "node firewall rules must not be duplicated per pod"
        );

        // Recreating the same pod key must replace stale state and update the host
        // bridge ARP entry to the new pod eth0 MAC without failing.
        setup_builtin_pod_netns(key_a, Ipv4Addr::new(10, 244, 0, 21), "10.244.0.0/24")
            .expect("stale cleanup must not fail pod setup");
        assert!(std::path::Path::new(&path_a).exists());
        let expected_mac =
            crate::pod_netlink::in_netns(&names_a.ns_name, |pnl| pnl.get_link_mac("eth0"))
                .expect("read pod eth0 MAC");
        let expected_mac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            expected_mac[0],
            expected_mac[1],
            expected_mac[2],
            expected_mac[3],
            expected_mac[4],
            expected_mac[5]
        );
        let neigh = std::process::Command::new("ip")
            .args(["neigh", "show", "10.244.0.21", "dev", POD_BRIDGE_NAME])
            .output()
            .expect("ip neigh show");
        let neigh_out = String::from_utf8_lossy(&neigh.stdout);
        assert!(
            neigh_out.contains(&expected_mac_str),
            "bridge ARP entry must match new pod eth0 MAC {expected_mac_str}: {neigh_out}"
        );

        teardown_builtin_pod_netns_with_ip(key_a, Some(Ipv4Addr::new(10, 244, 0, 21)));
        teardown_builtin_pod_netns_with_ip(key_a, Some(Ipv4Addr::new(10, 244, 0, 21)));
        teardown_builtin_pod_netns_with_ip(key_b, Some(Ipv4Addr::new(10, 244, 0, 22)));
        let neigh_after = std::process::Command::new("ip")
            .args(["neigh", "show", "10.244.0.21", "dev", POD_BRIDGE_NAME])
            .output()
            .expect("ip neigh show after teardown");
        assert!(
            String::from_utf8_lossy(&neigh_after.stdout)
                .trim()
                .is_empty(),
            "bridge ARP entry must be removed on teardown"
        );
        assert!(!std::path::Path::new(&path_a).exists());
        assert!(!std::path::Path::new(&path_b).exists());
        assert!(!crate::pod_netlink::link_exists(&names_a.veth_host));
        assert!(!crate::pod_netlink::link_exists(&names_b.veth_host));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn iptables_rule_normalization_ignores_implicit_protocol_matches() {
        assert_eq!(
            normalize_iptables_rule("-A INPUT -i tachyk-br0 -p udp -m udp --dport 5353 -j ACCEPT"),
            "-A INPUT -i tachyk-br0 -p udp --dport 5353 -j ACCEPT"
        );
    }
}
