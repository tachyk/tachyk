//! Pod and overlay MTU calculation and uplink detection.
//!
//! Pod traffic that leaves a node through the built-in overlay is encapsulated
//! before it is sent over the uplink. The pod, veth, bridge, and overlay device
//! MTUs must therefore be small enough that an encapsulated full-size packet
//! still fits into the uplink MTU. Otherwise large packets are dropped or
//! fragmented while small packets keep working, which shows up as stalled
//! transfers.
//!
//! Encapsulation overhead, measured against the uplink MTU (the maximum outer
//! IP packet size):
//!
//! - VXLAN over IPv4: 20 (outer IPv4) + 8 (UDP) + 8 (VXLAN) + 14 (inner Ethernet) = 50
//! - VXLAN over IPv6: 40 (outer IPv6) + 8 (UDP) + 8 (VXLAN) + 14 (inner Ethernet) = 70
//! - WireGuard over IPv4: 20 (outer IPv4) + 8 (UDP) + 32 (WireGuard data header and tag) = 60
//! - WireGuard over IPv6: 40 (outer IPv6) + 8 (UDP) + 32 (WireGuard data header and tag) = 80
//!
//! These match the Linux kernel: `vxlan_headroom()` in `include/net/vxlan.h`
//! returns the outer IP header plus UDP, VXLAN, and Ethernet header, and the
//! WireGuard driver sizes its default MTU as `ETH_DATA_LEN - overhead` with
//! `overhead = MESSAGE_MINIMUM_LENGTH + sizeof(udphdr) + max(ipv6hdr, iphdr)`
//! (`drivers/net/wireguard/device.c`), which is 80 because it always reserves
//! the IPv6 header. On an IPv4-only underlay 60 bytes are sufficient.

use crate::overlay::OverlayBackend;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// VXLAN encapsulation overhead over an IPv4 underlay.
pub const VXLAN_OVERHEAD_IPV4: u16 = 50;
/// VXLAN encapsulation overhead over an IPv6 underlay.
pub const VXLAN_OVERHEAD_IPV6: u16 = 70;
/// WireGuard encapsulation overhead over an IPv4 underlay.
pub const WIREGUARD_OVERHEAD_IPV4: u16 = 60;
/// WireGuard encapsulation overhead over an IPv6 underlay.
pub const WIREGUARD_OVERHEAD_IPV6: u16 = 80;
/// MTU assumed when no uplink can be detected.
pub const DEFAULT_UPLINK_MTU: u16 = 1500;
/// Smallest MTU accepted for an override (Linux `ETH_MIN_MTU`).
pub const MIN_MTU: u16 = 68;
/// Largest MTU accepted for an override.
pub const MAX_MTU: u16 = 65535;

/// Overlay encapsulation used on a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtuOverlayMode {
    /// No overlay; pods only talk through the local bridge or host network.
    None,
    Vxlan,
    Wireguard,
}

impl MtuOverlayMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Vxlan => "vxlan",
            Self::Wireguard => "wireguard",
        }
    }

    /// Encapsulation overhead in bytes for the given underlay address family.
    pub fn overhead(self, underlay_ipv6: bool) -> u16 {
        match (self, underlay_ipv6) {
            (Self::None, _) => 0,
            (Self::Vxlan, false) => VXLAN_OVERHEAD_IPV4,
            (Self::Vxlan, true) => VXLAN_OVERHEAD_IPV6,
            (Self::Wireguard, false) => WIREGUARD_OVERHEAD_IPV4,
            (Self::Wireguard, true) => WIREGUARD_OVERHEAD_IPV6,
        }
    }
}

impl From<OverlayBackend> for MtuOverlayMode {
    fn from(b: OverlayBackend) -> Self {
        match b {
            OverlayBackend::Vxlan => Self::Vxlan,
            OverlayBackend::WireGuard => Self::Wireguard,
        }
    }
}

/// Inputs for the MTU decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtuInputs {
    pub mode: MtuOverlayMode,
    /// Whether the overlay underlay address is IPv6.
    pub underlay_ipv6: bool,
    /// MTU of the uplink that carries encapsulated overlay traffic.
    pub uplink_mtu: u16,
    /// Explicit pod interface MTU (`--pod-mtu`).
    pub pod_mtu: Option<u16>,
    /// Explicit overlay device MTU (`--overlay-mtu`).
    pub overlay_mtu: Option<u16>,
}

/// Result of the MTU decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtuDecision {
    pub mode: MtuOverlayMode,
    pub underlay_ipv6: bool,
    pub uplink_mtu: u16,
    pub overhead: u16,
    /// Largest pod/overlay MTU that fits into the uplink after encapsulation.
    pub max_fit_mtu: u16,
    /// MTU for the overlay device (`tachyk-vxlan0` or `tachyk-wg0`).
    pub overlay_mtu: u16,
    /// MTU for pod `eth0`, the pod veth pairs, and the pod bridge `tachyk-br0`.
    pub pod_mtu: u16,
    /// Human-readable description of where each value came from.
    pub source: String,
}

impl MtuDecision {
    /// True when an encapsulated full-size pod packet does not fit into the uplink.
    pub fn exceeds_uplink(&self) -> bool {
        u32::from(self.pod_mtu) + u32::from(self.overhead) > u32::from(self.uplink_mtu)
            || (self.mode != MtuOverlayMode::None
                && u32::from(self.overlay_mtu) + u32::from(self.overhead)
                    > u32::from(self.uplink_mtu))
    }

    /// One-line description suitable for logs.
    pub fn describe(&self) -> String {
        format!(
            "overlay={} underlay={} uplink_mtu={} overhead={} overlay_mtu={} pod_mtu={} ({})",
            self.mode.as_str(),
            if self.underlay_ipv6 { "ipv6" } else { "ipv4" },
            self.uplink_mtu,
            self.overhead,
            self.overlay_mtu,
            self.pod_mtu,
            self.source
        )
    }
}

/// Computes overlay and pod MTUs.
///
/// Without overrides the overlay and pod MTU are `uplink_mtu - overhead`.
/// An `--overlay-mtu` override sets the overlay device MTU and, unless
/// `--pod-mtu` is also given, the pod MTU. A `--pod-mtu` override sets only the
/// pod, veth, and bridge MTU. Overrides are applied as given; callers log a
/// warning when the result does not fit into the uplink.
pub fn decide_mtu(inputs: &MtuInputs) -> MtuDecision {
    let overhead = inputs.mode.overhead(inputs.underlay_ipv6);
    let max_fit_mtu = inputs.uplink_mtu.saturating_sub(overhead);
    let overlay_mtu = match inputs.overlay_mtu {
        Some(m) => m,
        None if inputs.mode == MtuOverlayMode::None => inputs.uplink_mtu,
        None => max_fit_mtu,
    };
    let (pod_mtu, pod_source) = match (inputs.pod_mtu, inputs.overlay_mtu) {
        (Some(m), _) => (m, "pod-mtu override"),
        (None, Some(m)) if inputs.mode != MtuOverlayMode::None => {
            (m, "follows overlay-mtu override")
        }
        _ => (
            max_fit_mtu,
            if overhead == 0 {
                "uplink MTU"
            } else {
                "uplink MTU minus encapsulation overhead"
            },
        ),
    };
    let overlay_source = if inputs.overlay_mtu.is_some() {
        "overlay-mtu override"
    } else {
        "derived"
    };
    MtuDecision {
        mode: inputs.mode,
        underlay_ipv6: inputs.underlay_ipv6,
        uplink_mtu: inputs.uplink_mtu,
        overhead,
        max_fit_mtu,
        overlay_mtu,
        pod_mtu,
        source: format!("pod MTU: {pod_source}; overlay MTU: {overlay_source}"),
    }
}

/// Parses and validates an MTU override value.
pub fn parse_mtu(name: &str, value: &str) -> Result<u16, String> {
    let mtu: u16 = value
        .trim()
        .parse()
        .map_err(|_| format!("invalid {name} '{value}' (expected an integer MTU)"))?;
    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return Err(format!(
            "invalid {name} '{value}' (expected {MIN_MTU}..={MAX_MTU})"
        ));
    }
    Ok(mtu)
}

/// Callback invoked with discovered peer addresses before the overlay is reconciled.
pub type PeerMtuHook = fn(&mut crate::overlay::OverlayConfig, &[IpAddr]);

static PEER_MTU_HOOK: std::sync::OnceLock<PeerMtuHook> = std::sync::OnceLock::new();

/// Registers the agent callback used by overlays with peer tracking enabled.
pub fn register_peer_mtu_hook(hook: PeerMtuHook) {
    let _ = PEER_MTU_HOOK.set(hook);
}

/// Returns the registered peer MTU callback.
pub fn peer_mtu_hook() -> Option<PeerMtuHook> {
    PEER_MTU_HOOK.get().copied()
}

/// Selects the peer uplink with the smallest capacity after encapsulation.
/// Returns `None` when no peer has a detectable uplink route.
pub fn detect_peer_uplink(
    interface: Option<&str>,
    mode: MtuOverlayMode,
    peers: &[IpAddr],
) -> Option<(UplinkMtu, bool)> {
    peers
        .iter()
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| (detect_uplink_mtu(interface, Some(*ip)), ip.is_ipv6()))
        .filter(|(u, _)| {
            u.source != "default"
                && !matches!(
                    u.interface.as_deref(),
                    Some("lo" | "tachyk-br0" | "tachyk-vxlan0" | "tachyk-wg0")
                )
        })
        .min_by_key(|(u, v6)| u.mtu.saturating_sub(mode.overhead(*v6)))
        .map(|(mut u, v6)| {
            if u.source == "route" {
                u.source = "peer route";
            }
            (u, v6)
        })
}

/// Where the uplink MTU was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkMtu {
    pub interface: Option<String>,
    pub mtu: u16,
    /// `interface`, `route`, or `default`.
    pub source: &'static str,
}

fn read_iface_mtu_in(sys_net: &Path, name: &str) -> Option<u16> {
    if name.is_empty() || name.contains('/') {
        return None;
    }
    std::fs::read_to_string(sys_net.join(name).join("mtu"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// One IPv4 routing table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Route4 {
    iface: String,
    dest: u32,
    mask: u32,
    metric: u32,
    mtu: u32,
    up: bool,
}

fn parse_route4(table: &str) -> Vec<Route4> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let c: Vec<&str> = line.split_whitespace().collect();
            if c.len() < 8 {
                return None;
            }
            // /proc/net/route prints addresses as little-endian hex words.
            let dest = u32::from_str_radix(c[1], 16).ok()?.swap_bytes();
            let flags = u32::from_str_radix(c[3], 16).ok()?;
            let metric = c[6].parse().ok()?;
            let mask = u32::from_str_radix(c[7], 16).ok()?.swap_bytes();
            let mtu = c.get(8).and_then(|m| m.parse().ok()).unwrap_or(0);
            Some(Route4 {
                iface: c[0].to_string(),
                dest,
                mask,
                metric,
                mtu,
                up: flags & 0x1 != 0,
            })
        })
        .collect()
}

/// Longest-prefix, lowest-metric route lookup for `target`.
fn lookup_route4(routes: &[Route4], target: Ipv4Addr) -> Option<&Route4> {
    let t = u32::from(target);
    routes
        .iter()
        .filter(|r| r.up && (t & r.mask) == (r.dest & r.mask))
        .min_by_key(|r| (std::cmp::Reverse(r.mask.count_ones()), r.metric))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Route6 {
    iface: String,
    dest: u128,
    prefix: u32,
    metric: u32,
}

fn parse_route6(table: &str) -> Vec<Route6> {
    table
        .lines()
        .filter_map(|line| {
            let c: Vec<&str> = line.split_whitespace().collect();
            if c.len() < 10 {
                return None;
            }
            let dest = u128::from_str_radix(c[0], 16).ok()?;
            let prefix = u32::from_str_radix(c[1], 16).ok()?;
            let metric = u32::from_str_radix(c[5], 16).ok()?;
            Some(Route6 {
                iface: c[9].to_string(),
                dest,
                prefix,
                metric,
            })
        })
        .collect()
}

fn lookup_route6(routes: &[Route6], target: Ipv6Addr) -> Option<&Route6> {
    let t = u128::from(target);
    routes
        .iter()
        .filter(|r| {
            if r.prefix == 0 {
                return true;
            }
            let shift = 128 - r.prefix.min(128);
            (t >> shift) == (r.dest >> shift)
        })
        .min_by_key(|r| (std::cmp::Reverse(r.prefix), r.metric))
}

/// Detects the uplink that carries traffic toward `target` (a peer or the
/// node's own underlay address) and returns its MTU.
///
/// Order: the explicit `interface`, the egress interface of the route toward
/// `target`, the default route interface, and finally [`DEFAULT_UPLINK_MTU`].
/// A per-route MTU smaller than the interface MTU is honored.
pub fn detect_uplink_mtu(interface: Option<&str>, target: Option<IpAddr>) -> UplinkMtu {
    detect_uplink_mtu_in(
        Path::new("/sys/class/net"),
        Path::new("/proc/net/route"),
        Path::new("/proc/net/ipv6_route"),
        interface,
        target,
    )
}

fn detect_uplink_mtu_in(
    sys_net: &Path,
    route4: &Path,
    route6: &Path,
    interface: Option<&str>,
    target: Option<IpAddr>,
) -> UplinkMtu {
    if let Some(name) = interface
        && let Some(mtu) = read_iface_mtu_in(sys_net, name)
    {
        return UplinkMtu {
            interface: Some(name.to_string()),
            mtu,
            source: "interface",
        };
    }
    let routes4 = std::fs::read_to_string(route4)
        .map(|s| parse_route4(&s))
        .unwrap_or_default();
    let routes6 = std::fs::read_to_string(route6)
        .map(|s| parse_route6(&s))
        .unwrap_or_default();

    let mut candidates: Vec<(String, Option<u32>)> = Vec::new();
    match target {
        Some(IpAddr::V4(v4)) if !v4.is_loopback() && !v4.is_unspecified() => {
            if let Some(r) = lookup_route4(&routes4, v4) {
                candidates.push((r.iface.clone(), Some(r.mtu)));
            }
        }
        Some(IpAddr::V6(v6)) if !v6.is_loopback() && !v6.is_unspecified() => {
            if let Some(r) = lookup_route6(&routes6, v6) {
                candidates.push((r.iface.clone(), None));
            }
        }
        _ => {}
    }
    if let Some(r) = routes4
        .iter()
        .filter(|r| r.up && r.dest == 0 && r.mask == 0)
        .min_by_key(|r| r.metric)
    {
        candidates.push((r.iface.clone(), Some(r.mtu)));
    }
    if let Some(r) = lookup_route6(&routes6, Ipv6Addr::UNSPECIFIED)
        && r.prefix == 0
    {
        candidates.push((r.iface.clone(), None));
    }
    for (iface, route_mtu) in candidates {
        if let Some(link_mtu) = read_iface_mtu_in(sys_net, &iface) {
            let mtu = match route_mtu {
                Some(m) if m > 0 && m < u32::from(link_mtu) => m as u16,
                _ => link_mtu,
            };
            return UplinkMtu {
                interface: Some(iface),
                mtu,
                source: "route",
            };
        }
    }
    UplinkMtu {
        interface: None,
        mtu: DEFAULT_UPLINK_MTU,
        source: "default",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(mode: MtuOverlayMode, ipv6: bool, uplink: u16) -> MtuInputs {
        MtuInputs {
            mode,
            underlay_ipv6: ipv6,
            uplink_mtu: uplink,
            pod_mtu: None,
            overlay_mtu: None,
        }
    }

    #[test]
    fn overhead_matches_encapsulation_headers() {
        assert_eq!(MtuOverlayMode::Vxlan.overhead(false), 50);
        assert_eq!(MtuOverlayMode::Vxlan.overhead(true), 70);
        assert_eq!(MtuOverlayMode::Wireguard.overhead(false), 60);
        assert_eq!(MtuOverlayMode::Wireguard.overhead(true), 80);
        assert_eq!(MtuOverlayMode::None.overhead(false), 0);
        assert_eq!(MtuOverlayMode::None.overhead(true), 0);
    }

    #[test]
    fn standard_ethernet_uplink() {
        let d = decide_mtu(&inputs(MtuOverlayMode::Vxlan, false, 1500));
        assert_eq!((d.overlay_mtu, d.pod_mtu), (1450, 1450));
        let d = decide_mtu(&inputs(MtuOverlayMode::Wireguard, false, 1500));
        assert_eq!((d.overlay_mtu, d.pod_mtu), (1440, 1440));
        let d = decide_mtu(&inputs(MtuOverlayMode::None, false, 1500));
        assert_eq!(d.pod_mtu, 1500);
    }

    #[test]
    fn openstack_tenant_network_mtus() {
        // Neutron VXLAN tenant networks advertise 1450, Geneve 1442.
        for uplink in [1450u16, 1442] {
            let vx = decide_mtu(&inputs(MtuOverlayMode::Vxlan, false, uplink));
            assert_eq!(vx.pod_mtu, uplink - 50);
            assert!(!vx.exceeds_uplink());
            let wg = decide_mtu(&inputs(MtuOverlayMode::Wireguard, false, uplink));
            assert_eq!(wg.pod_mtu, uplink - 60);
            assert!(!wg.exceeds_uplink());
            let vx6 = decide_mtu(&inputs(MtuOverlayMode::Vxlan, true, uplink));
            assert_eq!(vx6.pod_mtu, uplink - 70);
            let wg6 = decide_mtu(&inputs(MtuOverlayMode::Wireguard, true, uplink));
            assert_eq!(wg6.pod_mtu, uplink - 80);
        }
    }

    #[test]
    fn derived_mtu_is_never_raised_above_path() {
        // A small uplink must not be lifted to the IPv6 minimum of 1280.
        let d = decide_mtu(&inputs(MtuOverlayMode::Wireguard, false, 1300));
        assert_eq!(d.pod_mtu, 1240);
        assert!(!d.exceeds_uplink());
    }

    #[test]
    fn overrides_are_applied() {
        let mut i = inputs(MtuOverlayMode::Vxlan, false, 1450);
        i.overlay_mtu = Some(1350);
        let d = decide_mtu(&i);
        assert_eq!((d.overlay_mtu, d.pod_mtu), (1350, 1350));
        i.pod_mtu = Some(1300);
        let d = decide_mtu(&i);
        assert_eq!((d.overlay_mtu, d.pod_mtu), (1350, 1300));

        let mut i = inputs(MtuOverlayMode::Vxlan, false, 1450);
        i.pod_mtu = Some(1450);
        let d = decide_mtu(&i);
        assert_eq!(d.pod_mtu, 1450);
        assert_eq!(d.overlay_mtu, 1400);
        assert!(
            d.exceeds_uplink(),
            "fixed 1450 pod MTU on a 1450 uplink must warn"
        );

        let mut i = inputs(MtuOverlayMode::Wireguard, false, 1500);
        i.overlay_mtu = Some(1450);
        assert!(decide_mtu(&i).exceeds_uplink());
    }

    #[test]
    fn override_parsing() {
        assert_eq!(parse_mtu("--pod-mtu", "1400"), Ok(1400));
        assert!(parse_mtu("--pod-mtu", "abc").is_err());
        assert!(parse_mtu("--pod-mtu", "67").is_err());
        assert!(parse_mtu("--pod-mtu", "70000").is_err());
    }

    #[test]
    fn ipv4_route_parsing_and_lookup() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t01001EAC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth1\t00000A0A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
eth2\t00000A0A\t00000000\t0001\t0\t0\t0\t0000FEFF\t1400\t0\t0\n";
        let routes = parse_route4(table);
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[1].dest, u32::from(Ipv4Addr::new(10, 10, 0, 0)));
        assert_eq!(routes[1].mask, u32::from(Ipv4Addr::new(255, 255, 0, 0)));
        // 10.10.5.1 matches eth1 (/16) and eth2 (/15); the longest prefix wins.
        let r = lookup_route4(&routes, Ipv4Addr::new(10, 10, 5, 1)).unwrap();
        assert_eq!(r.iface, "eth1");
        // 10.11.0.1 matches only eth2 (/15).
        let r = lookup_route4(&routes, Ipv4Addr::new(10, 11, 0, 1)).unwrap();
        assert_eq!(r.iface, "eth2");
        assert_eq!(r.mtu, 1400);
        let r = lookup_route4(&routes, Ipv4Addr::new(192, 0, 2, 1)).unwrap();
        assert_eq!(r.iface, "eth0");
    }

    #[test]
    fn ipv6_route_lookup() {
        let table = "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n\
fd000000000000010000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth1\n";
        let routes = parse_route6(table);
        assert_eq!(routes.len(), 3);
        let r = lookup_route6(&routes, "fd00:0:0:1::5".parse().unwrap()).unwrap();
        assert_eq!(r.iface, "eth1");
        let r = lookup_route6(&routes, "2001:db8::1".parse().unwrap()).unwrap();
        assert_eq!(r.iface, "eth0");
        assert_eq!(r.prefix, 0);
    }

    #[test]
    fn detects_uplink_from_route_to_target() {
        let dir = std::env::temp_dir().join(format!("tachyk-mtu-test-{}", std::process::id()));
        let sys = dir.join("sys");
        for (name, mtu) in [("eth0", 1500), ("eth1", 1450)] {
            std::fs::create_dir_all(sys.join(name)).unwrap();
            std::fs::write(sys.join(name).join("mtu"), format!("{mtu}\n")).unwrap();
        }
        let r4 = dir.join("route");
        std::fs::write(
            &r4,
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
eth0 00000000 01001EAC 0003 0 0 0 00000000 0 0 0\n\
eth1 0000140A 00000000 0001 0 0 0 00FFFFFF 0 0 0\n",
        )
        .unwrap();
        let r6 = dir.join("ipv6_route");
        std::fs::write(&r6, "").unwrap();
        // Node address on the private cluster network eth1 (MTU 1450).
        let u = detect_uplink_mtu_in(&sys, &r4, &r6, None, Some("10.20.0.5".parse().unwrap()));
        assert_eq!(u.interface.as_deref(), Some("eth1"));
        assert_eq!(u.mtu, 1450);
        // Explicit interface wins.
        let u = detect_uplink_mtu_in(
            &sys,
            &r4,
            &r6,
            Some("eth0"),
            Some("10.20.0.5".parse().unwrap()),
        );
        assert_eq!(u.mtu, 1500);
        assert_eq!(u.source, "interface");
        // Unknown target falls back to the default route.
        let u = detect_uplink_mtu_in(&sys, &r4, &r6, None, None);
        assert_eq!(u.interface.as_deref(), Some("eth0"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
