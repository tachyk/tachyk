//! Per-pod Linux network namespace, bridge (`tachyk-br0`), and veth pair management
//! for built-in `tachyk-net` pod networking.
//!
//! Each non-`hostNetwork` pod gets an isolated Linux network namespace
//! (`/var/run/netns/tachyk-<8hex>`) with its own `lo` and `eth0` assigned the pod's
//! IPAM address (`<pod_ip>/<prefix>`), connected via a veth pair (`vth<8hex>`) to
//! `tachyk-br0` (with hairpin mode enabled) so pods on the same node never collide on
//! ports and are directly routable across nodes over the VXLAN/WireGuard overlay.

use std::net::Ipv4Addr;

/// Internal environment variable carrying the pod's Linux network namespace path
/// to all containers (init, main, sidecar, ephemeral) within the same Pod.
pub const POD_NETNS_ENV: &str = "TACHYK_POD_NETNS_PATH";

/// Host bridge device connecting all local built-in CNI pod veth pairs.
pub const POD_BRIDGE_NAME: &str = "tachyk-br0";

/// Default pod interface MTU (accounts for 50-byte VXLAN encapsulation overhead on 1500-byte NICs).
pub const POD_INTERFACE_MTU: u16 = 1450;

/// Deterministic Linux netns and veth names derived from a pod's store key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodNetnsNames {
    pub ns_name: String,
    pub netns_path: String,
    pub veth_host: String,
    pub veth_peer: String,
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
    let mtu_str = POD_INTERFACE_MTU.to_string();
    let names = pod_netns_names(pod_key);

    // 1. Ensure tachyk-br0 exists with ONLY the node's pod-CIDR gateway IP and is UP.
    let _ = std::process::Command::new("ip")
        .args(["link", "add", POD_BRIDGE_NAME, "type", "bridge"])
        .output();
    reconcile_bridge_ipv4_addrs(POD_BRIDGE_NAME, &gw_cidr)?;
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
        run_cmd("ip", &["link", "set", &names.veth_host, "up"])?;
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

/// Best-effort teardown of the pod's host veth and Linux network namespace.
#[cfg(target_os = "linux")]
pub fn teardown_builtin_pod_netns(pod_key: &str) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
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
}
