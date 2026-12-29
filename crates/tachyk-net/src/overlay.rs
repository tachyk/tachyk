//! Multi-node pod-CIDR overlay: VXLAN and WireGuard backends.
//!
//! Each Kubernetes \`Node\` owns a \`podCIDR\`. To let pods on different nodes reach each
//! other, every node installs an overlay device and, per remote node, the forwarding
//! state that steers traffic for that node's \`podCIDR\` to its underlay address.
//!
//! The design keeps the dataplane untouched: forwarding itself is done by the kernel
//! (VXLAN encap or WireGuard), and this module only maintains control-plane state.
//! Reconciliation is event-driven on \`Node\` changes, renders a deterministic plan
//! (pure functions [\`render_vxlan_plan\`] and [\`render_wireguard_plan\`]), diffs it
//! against the last applied plan, and executes only the difference.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tachyk_store::{Store, WatchError};
use thiserror::Error;

/// Store prefix holding Kubernetes \`Node\` objects.
pub const K8S_NODES_PREFIX: &[u8] = b"k8s/v1/nodes/";
/// Node annotation carrying the node's WireGuard public key (base64, 44 chars).
pub const WG_PUBKEY_ANNOTATION: &str = "tachyk.dev/wg-pubkey";
/// VXLAN overlay device name.
pub const VXLAN_DEVICE: &str = "tachyk-vxlan0";
/// WireGuard overlay device name.
pub const WIREGUARD_DEVICE: &str = "tachyk-wg0";
/// Default VXLAN network identifier.
pub const DEFAULT_VXLAN_VNI: u32 = 1;
/// IANA-assigned VXLAN UDP port.
pub const VXLAN_PORT_IANA: u16 = 4789;
/// Legacy VXLAN UDP port used by some older overlays.
pub const VXLAN_PORT_LEGACY: u16 = 8472;
/// Default WireGuard UDP listen port.
pub const DEFAULT_WG_LISTEN_PORT: u16 = 51820;
/// Encapsulation overhead of VXLAN over IPv4/UDP (outer Ethernet + IP + UDP + VXLAN header).
pub const VXLAN_OVERHEAD: u16 = 50;
/// Encapsulation overhead of WireGuard over IPv4 (outer IP + UDP + WG header + tag).
pub const WIREGUARD_OVERHEAD: u16 = 60;

#[derive(Debug, Error)]
pub enum OverlayError {
    #[error("invalid overlay configuration: {0}")]
    InvalidConfig(String),
    #[error("overlay command '{0}' failed (exit={1}): {2}")]
    CommandFailed(String, i32, String),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

/// Overlay encapsulation backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayBackend {
    Vxlan,
    WireGuard,
}

/// A remote node participating in the overlay.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OverlayPeer {
    pub node_name: String,
    /// Underlay address of the remote node (\`InternalIP\`).
    pub endpoint_ip: IpAddr,
    /// Pod CIDR owned by the remote node.
    pub pod_cidr: String,
    /// WireGuard public key, required only for the WireGuard backend.
    pub wg_pubkey: Option<String>,
}

/// Local node overlay settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayConfig {
    pub backend: OverlayBackend,
    pub local_node: String,
    /// Underlay address of the local node.
    pub local_ip: IpAddr,
    /// Underlay interface MTU; the overlay MTU is derived from it.
    pub host_mtu: u16,
    pub vxlan_vni: u32,
    pub vxlan_port: u16,
    pub wg_listen_port: u16,
    /// File holding the local WireGuard private key (never passed on the command line).
    pub wg_private_key_file: Option<String>,
    /// Optional underlay parent interface for VXLAN (\`dev <parent>\`).
    pub vxlan_parent: Option<String>,
    /// Optional local node pod CIDR used to derive deterministic VTEP MAC and gateway IP.
    pub local_pod_cidr: Option<String>,
    /// Explicit overlay device MTU (`--overlay-mtu`); derived from the underlay when unset.
    pub mtu_override: Option<u16>,
    /// Whether the underlay toward peers uses IPv6 (larger encapsulation overhead).
    pub underlay_ipv6: bool,
    /// Optional agent callback adapting the MTU to the routes toward discovered peers.
    pub track_peer_mtu: bool,
}

impl OverlayConfig {
    pub fn vxlan(local_node: impl Into<String>, local_ip: IpAddr, host_mtu: u16) -> Self {
        Self {
            backend: OverlayBackend::Vxlan,
            local_node: local_node.into(),
            local_ip,
            host_mtu,
            vxlan_vni: DEFAULT_VXLAN_VNI,
            vxlan_port: VXLAN_PORT_IANA,
            wg_listen_port: DEFAULT_WG_LISTEN_PORT,
            wg_private_key_file: None,
            vxlan_parent: None,
            local_pod_cidr: None,
            mtu_override: None,
            underlay_ipv6: local_ip.is_ipv6(),
            track_peer_mtu: false,
        }
    }

    pub fn wireguard(local_node: impl Into<String>, local_ip: IpAddr, host_mtu: u16) -> Self {
        Self {
            backend: OverlayBackend::WireGuard,
            ..Self::vxlan(local_node, local_ip, host_mtu)
        }
    }

    /// Encapsulation overhead of this backend on its underlay address family.
    pub fn overhead(&self) -> u16 {
        crate::mtu::MtuOverlayMode::from(self.backend).overhead(self.underlay_ipv6)
    }

    /// Overlay MTU: the explicit override when set, otherwise the underlay MTU
    /// minus the backend encapsulation overhead. The result is never raised
    /// above what fits into the underlay.
    pub fn overlay_mtu(&self) -> u16 {
        self.mtu_override
            .unwrap_or_else(|| self.host_mtu.saturating_sub(self.overhead()))
    }

    pub fn device(&self) -> &'static str {
        match self.backend {
            OverlayBackend::Vxlan => VXLAN_DEVICE,
            OverlayBackend::WireGuard => WIREGUARD_DEVICE,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), OverlayError> {
        let overhead = self.overhead();
        if self.host_mtu <= overhead {
            return Err(OverlayError::InvalidConfig(format!(
                "host MTU {} is too small for overlay overhead {overhead}",
                self.host_mtu
            )));
        }
        if self.backend == OverlayBackend::Vxlan
            && self.vxlan_port != VXLAN_PORT_IANA
            && self.vxlan_port != VXLAN_PORT_LEGACY
        {
            return Err(OverlayError::InvalidConfig(format!(
                "VXLAN port {} must be {VXLAN_PORT_IANA} or {VXLAN_PORT_LEGACY}",
                self.vxlan_port
            )));
        }
        if self.backend == OverlayBackend::Vxlan && self.vxlan_vni > 0x00ff_ffff {
            return Err(OverlayError::InvalidConfig(format!(
                "VXLAN VNI {} exceeds 24 bits",
                self.vxlan_vni
            )));
        }
        if self.backend == OverlayBackend::WireGuard
            && self
                .wg_private_key_file
                .as_deref()
                .is_none_or(str::is_empty)
        {
            return Err(OverlayError::InvalidConfig(
                "WireGuard backend requires a private key file".into(),
            ));
        }
        Ok(())
    }
}

/// A single argv-style system command. Arguments are never passed through a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayCommand {
    pub program: String,
    pub args: Vec<String>,
    /// Treat a non-zero exit as success when stderr contains this marker
    /// (used to make device creation idempotent).
    pub tolerate: Option<String>,
}

impl OverlayCommand {
    pub(crate) fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            tolerate: None,
        }
    }

    pub(crate) fn tolerating(mut self, marker: &str) -> Self {
        self.tolerate = Some(marker.to_string());
        self
    }

    pub fn display(&self) -> String {
        let mut s = self.program.clone();
        for a in &self.args {
            s.push(' ');
            s.push_str(a);
        }
        s
    }
}

/// Desired overlay state rendered as commands, keyed by a stable owner so that
/// diffs can add, replace, and remove per-peer state independently.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverlayPlan {
    /// Device setup commands (idempotent), keyed \`device\`.
    pub device: Vec<OverlayCommand>,
    /// Per-peer install commands, keyed by node name.
    pub peers: BTreeMap<String, Vec<OverlayCommand>>,
    /// Per-peer removal commands, keyed by node name.
    pub removals: BTreeMap<String, Vec<OverlayCommand>>,
}

/// Incremental change between two plans.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverlayDiff {
    pub commands: Vec<OverlayCommand>,
    pub added: Vec<String>,
    pub updated: Vec<String>,
    pub removed: Vec<String>,
}

impl OverlayDiff {
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }
}

fn parse_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    if len > 32 {
        return None;
    }
    let mask = if len == 0 { 0 } else { !0u32 << (32 - len) };
    Some((Ipv4Addr::from(u32::from(ip) & mask), len))
}

fn canonical_cidr(cidr: &str) -> Option<String> {
    parse_cidr(cidr).map(|(ip, len)| format!("{ip}/{len}"))
}

/// Derives a stable, locally administered unicast MAC for a remote node's VTEP
/// from its pod CIDR network address (\`6e:74:<cidr bytes>\`).
pub fn vtep_mac_for_cidr(cidr: &str) -> Option<String> {
    let (net, _) = parse_cidr(cidr)?;
    let o = net.octets();
    Some(format!(
        "6e:74:{:02x}:{:02x}:{:02x}:{:02x}",
        o[0], o[1], o[2], o[3]
    ))
}

fn valid_wg_key(key: &str) -> bool {
    key.len() == 44
        && key.ends_with('=')
        && key[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// Extracts overlay peers from Kubernetes \`Node\` objects, skipping the local node
/// and nodes without both a \`podCIDR\` and an \`InternalIP\`. Output is sorted by node name.
pub fn peers_from_node_objects<'a, I>(local_node: &str, nodes: I) -> Vec<OverlayPeer>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut peers: BTreeMap<String, OverlayPeer> = BTreeMap::new();
    for raw in nodes {
        let Ok(node) = serde_json::from_slice::<Value>(raw) else {
            continue;
        };
        let Some(name) = node
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        if name == local_node {
            continue;
        }
        if node
            .pointer("/metadata/deletionTimestamp")
            .is_some_and(|v| !v.is_null())
        {
            continue;
        }
        let cidr = node
            .pointer("/spec/podCIDR")
            .and_then(Value::as_str)
            .or_else(|| {
                node.pointer("/spec/podCIDRs")
                    .and_then(Value::as_array)
                    .and_then(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .find(|c| !c.contains(':'))
                    })
            })
            .and_then(canonical_cidr);
        let Some(pod_cidr) = cidr else {
            continue;
        };
        let endpoint_ip = node
            .pointer("/status/addresses")
            .and_then(Value::as_array)
            .and_then(|addrs| {
                addrs.iter().find_map(|a| {
                    (a.get("type").and_then(Value::as_str) == Some("InternalIP"))
                        .then(|| a.get("address").and_then(Value::as_str))
                        .flatten()
                        .and_then(|ip| ip.parse::<IpAddr>().ok())
                })
            });
        let Some(endpoint_ip) = endpoint_ip else {
            continue;
        };
        let wg_pubkey = node
            .pointer("/metadata/annotations")
            .and_then(|a| a.get(WG_PUBKEY_ANNOTATION))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|k| valid_wg_key(k))
            .map(str::to_string);
        peers.insert(
            name.to_string(),
            OverlayPeer {
                node_name: name.to_string(),
                endpoint_ip,
                pod_cidr,
                wg_pubkey,
            },
        );
    }
    peers.into_values().collect()
}

/// Reads overlay peers from Kubernetes \`Node\` objects stored under \`k8s/v1/nodes/\`.
pub fn peers_from_store(store: &Store, local_node: &str) -> Vec<OverlayPeer> {
    let entries = store.list_prefix(K8S_NODES_PREFIX);
    peers_from_node_objects(local_node, entries.iter().map(|e| e.value.as_ref()))
}

fn sorted_unique(peers: &[OverlayPeer]) -> Vec<&OverlayPeer> {
    let mut map: BTreeMap<&str, &OverlayPeer> = BTreeMap::new();
    for p in peers {
        map.insert(p.node_name.as_str(), p);
    }
    map.into_values().collect()
}

/// Renders the full desired VXLAN state for the given peers.
///
/// Per remote node: a head-end replication FDB entry (\`00:00:00:00:00:00 dst <node IP>\`),
/// a permanent neighbour entry mapping the remote VTEP MAC to that node's pod-CIDR
/// gateway address, and a route for the remote \`podCIDR\` via that gateway.
pub fn render_vxlan_plan(
    cfg: &OverlayConfig,
    peers: &[OverlayPeer],
) -> Result<OverlayPlan, OverlayError> {
    cfg.validate()?;
    let dev = VXLAN_DEVICE;
    let local = cfg.local_ip.to_string();
    let vni = cfg.vxlan_vni.to_string();
    let port = cfg.vxlan_port.to_string();
    let mtu = cfg.overlay_mtu().to_string();

    let mut add = vec!["link", "add", dev, "type", "vxlan", "id", &vni];
    add.extend(["local", &local, "dstport", &port, "nolearning"]);
    if let Some(parent) = cfg.vxlan_parent.as_deref() {
        add.extend(["dev", parent]);
    }
    let mut device = vec![OverlayCommand::new("ip", &add).tolerating("File exists")];
    let local_cidr_opt = cfg
        .local_pod_cidr
        .as_deref()
        .or_else(|| {
            peers
                .iter()
                .find(|p| p.node_name == cfg.local_node)
                .map(|p| p.pod_cidr.as_str())
        })
        .and_then(canonical_cidr);
    if let Some(local_cidr) = local_cidr_opt {
        if let Some(local_mac) = vtep_mac_for_cidr(&local_cidr) {
            device.push(OverlayCommand::new(
                "ip",
                &["link", "set", dev, "address", &local_mac],
            ));
        }
        if let Some((net, _)) = parse_cidr(&local_cidr) {
            let local_gw = format!("{}/32", Ipv4Addr::from(u32::from(net) + 1));
            device.push(OverlayCommand::new(
                "ip",
                &["addr", "replace", &local_gw, "dev", dev],
            ));
            // The VXLAN device survives agent and control-plane restarts. If the
            // node's pod CIDR changed since the device was configured (for example
            // after the control-plane state was wiped and CIDRs were handed out in
            // a different order), the gateway address of the previous CIDR stays
            // assigned. A remote gateway that is local to this host makes the
            // route to that peer fail with EINVAL, and a route for the local CIDR
            // left on the VXLAN device takes precedence over the pod bridge, so
            // local pods become unreachable. Drop everything that belongs to a
            // previous local CIDR.
            device.push(OverlayCommand::new(
                "ip",
                &["addr", "prune-except", &local_gw, "dev", dev],
            ));
            device.push(
                OverlayCommand::new("ip", &["route", "del", &local_cidr, "dev", dev])
                    .tolerating("No such process"),
            );
            if let Some(local_mac) = vtep_mac_for_cidr(&local_cidr) {
                device.push(OverlayCommand::new(
                    "bridge",
                    &["fdb", "prune-mac", &local_mac, "dev", dev],
                ));
            }
        }
    }
    device.push(OverlayCommand::new(
        "ip",
        &["link", "set", dev, "mtu", &mtu],
    ));
    device.push(OverlayCommand::new("ip", &["link", "set", dev, "up"]));

    let mut plan = OverlayPlan {
        device,
        ..OverlayPlan::default()
    };
    for p in sorted_unique(peers) {
        if p.node_name == cfg.local_node || !p.endpoint_ip.is_ipv4() {
            continue;
        }
        let Some(cidr) = canonical_cidr(&p.pod_cidr) else {
            continue;
        };
        let Some(mac) = vtep_mac_for_cidr(&cidr) else {
            continue;
        };
        let (net, _) = parse_cidr(&cidr).expect("canonical cidr parses");
        let gw = Ipv4Addr::from(u32::from(net) + 1).to_string();
        let dst = p.endpoint_ip.to_string();
        plan.peers.insert(
            p.node_name.clone(),
            vec![
                OverlayCommand::new(
                    "bridge",
                    &[
                        "fdb",
                        "append",
                        "00:00:00:00:00:00",
                        "dev",
                        dev,
                        "dst",
                        &dst,
                    ],
                ),
                OverlayCommand::new(
                    "ip",
                    &[
                        "neigh",
                        "replace",
                        &gw,
                        "lladdr",
                        &mac,
                        "nud",
                        "permanent",
                        "dev",
                        dev,
                    ],
                ),
                OverlayCommand::new(
                    "bridge",
                    &["fdb", "replace", &mac, "dev", dev, "dst", &dst, "self"],
                ),
                OverlayCommand::new(
                    "ip",
                    &["route", "replace", &cidr, "via", &gw, "dev", dev, "onlink"],
                ),
            ],
        );
        plan.removals.insert(
            p.node_name.clone(),
            vec![
                OverlayCommand::new("ip", &["route", "del", &cidr, "dev", dev])
                    .tolerating("No such process"),
                OverlayCommand::new("ip", &["neigh", "del", &gw, "dev", dev]).tolerating("No such"),
                OverlayCommand::new("bridge", &["fdb", "del", &mac, "dev", dev, "dst", &dst])
                    .tolerating("No such"),
                OverlayCommand::new(
                    "bridge",
                    &["fdb", "del", "00:00:00:00:00:00", "dev", dev, "dst", &dst],
                )
                .tolerating("No such"),
            ],
        );
    }
    Ok(plan)
}

fn endpoint(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

/// Renders the full desired WireGuard state for the given peers.
///
/// Per remote node with a valid \`tachyk.dev/wg-pubkey\`: a WireGuard peer with
/// \`endpoint = <InternalIP>:<listen port>\` and \`allowed-ips = <podCIDR>\`, plus a
/// kernel route for that \`podCIDR\` via \`tachyk-wg0\`. Peers without a key are skipped.
pub fn render_wireguard_plan(
    cfg: &OverlayConfig,
    peers: &[OverlayPeer],
) -> Result<OverlayPlan, OverlayError> {
    cfg.validate()?;
    let dev = WIREGUARD_DEVICE;
    let key_file = cfg.wg_private_key_file.as_deref().unwrap_or_default();
    let port = cfg.wg_listen_port.to_string();
    let mtu = cfg.overlay_mtu().to_string();
    let device = vec![
        OverlayCommand::new("ip", &["link", "add", dev, "type", "wireguard"])
            .tolerating("File exists"),
        OverlayCommand::new(
            "wg",
            &["set", dev, "listen-port", &port, "private-key", key_file],
        ),
        OverlayCommand::new("ip", &["link", "set", dev, "mtu", &mtu]),
        OverlayCommand::new("ip", &["link", "set", dev, "up"]),
    ];

    let mut plan = OverlayPlan {
        device,
        ..OverlayPlan::default()
    };
    for p in sorted_unique(peers) {
        if p.node_name == cfg.local_node {
            continue;
        }
        let Some(key) = p.wg_pubkey.as_deref().filter(|k| valid_wg_key(k)) else {
            continue;
        };
        let Some(cidr) = canonical_cidr(&p.pod_cidr) else {
            continue;
        };
        let ep = endpoint(p.endpoint_ip, cfg.wg_listen_port);
        plan.peers.insert(
            p.node_name.clone(),
            vec![
                OverlayCommand::new(
                    "wg",
                    &[
                        "set",
                        dev,
                        "peer",
                        key,
                        "endpoint",
                        &ep,
                        "allowed-ips",
                        &cidr,
                        "persistent-keepalive",
                        "25",
                    ],
                ),
                OverlayCommand::new("ip", &["route", "replace", &cidr, "dev", dev]),
            ],
        );
        plan.removals.insert(
            p.node_name.clone(),
            vec![
                OverlayCommand::new("ip", &["route", "del", &cidr, "dev", dev])
                    .tolerating("No such process"),
                OverlayCommand::new("wg", &["set", dev, "peer", key, "remove"])
                    .tolerating("Unable to modify"),
            ],
        );
    }
    Ok(plan)
}

/// Computes the commands needed to move from \`previous\` to \`desired\`.
///
/// Unchanged peers produce no commands. Changed peers are removed with their old
/// parameters before the new ones are installed; deleted peers are removed.
pub fn diff_plans(previous: Option<&OverlayPlan>, desired: &OverlayPlan) -> OverlayDiff {
    let mut diff = OverlayDiff::default();
    let Some(prev) = previous else {
        diff.commands.extend(desired.device.iter().cloned());
        for (name, cmds) in &desired.peers {
            diff.commands.extend(cmds.iter().cloned());
            diff.added.push(name.clone());
        }
        return diff;
    };
    if prev.device != desired.device {
        diff.commands.extend(desired.device.iter().cloned());
    }
    let names: BTreeSet<&String> = prev.peers.keys().chain(desired.peers.keys()).collect();
    let mut stale_removals = Vec::new();
    for name in names {
        match (prev.peers.get(name), desired.peers.get(name)) {
            (None, Some(new)) => {
                diff.commands.extend(new.iter().cloned());
                diff.added.push(name.clone());
            }
            (Some(old), Some(new)) if old != new => {
                if let Some(rm) = prev.removals.get(name) {
                    stale_removals.extend(rm.iter().cloned());
                }
                diff.commands.extend(new.iter().cloned());
                diff.updated.push(name.clone());
            }
            (Some(_), None) => {
                if let Some(rm) = prev.removals.get(name) {
                    stale_removals.extend(rm.iter().cloned());
                }
                diff.removed.push(name.clone());
            }
            _ => {}
        }
    }
    // Removals of outdated state run first so a route or key that moved between
    // nodes never leaves two owners installed.
    stale_removals.append(&mut diff.commands);
    diff.commands = stale_removals;
    diff
}

/// Executes overlay commands on the host.
pub trait OverlayExecutor: Send {
    fn run(&mut self, cmd: &OverlayCommand) -> Result<(), OverlayError>;
}

/// Runs commands through the Linux \`ip\`, \`bridge\`, and \`wg\` utilities.
#[derive(Debug, Default)]
pub struct LinuxExecutor;

/// Removes every IPv4 address on `dev` except `keep` (`a.b.c.d/32`).
fn prune_ipv4_addrs_except(dev: &str, keep: &str) -> Result<(), OverlayError> {
    let out = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", dev])
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        // Device missing: nothing to prune.
        return Ok(());
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut it = line.split_whitespace();
        let mut cidr = None;
        while let Some(tok) = it.next() {
            if tok == "inet" {
                cidr = it.next();
                break;
            }
        }
        if let Some(c) = cidr
            && c != keep
        {
            let _ = Command::new("ip")
                .args(["addr", "del", c, "dev", dev])
                .stdin(Stdio::null())
                .output();
        }
    }
    Ok(())
}

/// Removes forwarding database entries for the local VTEP MAC that point to a
/// remote underlay address. Such entries are left behind when the MAC that used
/// to belong to a peer becomes the local node's MAC after a pod CIDR change.
fn prune_fdb_for_local_mac(dev: &str, mac: &str) -> Result<(), OverlayError> {
    let out = Command::new("bridge")
        .args(["fdb", "show", "dev", dev])
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Ok(());
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.first().copied() != Some(mac) {
            continue;
        }
        let dst = toks
            .iter()
            .position(|t| *t == "dst")
            .and_then(|i| toks.get(i + 1));
        if let Some(dst) = dst {
            let _ = Command::new("bridge")
                .args(["fdb", "del", mac, "dev", dev, "dst", dst])
                .stdin(Stdio::null())
                .output();
        }
    }
    Ok(())
}

impl OverlayExecutor for LinuxExecutor {
    fn run(&mut self, cmd: &OverlayCommand) -> Result<(), OverlayError> {
        let args: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
        match (cmd.program.as_str(), args.as_slice()) {
            ("ip", ["addr", "prune-except", keep, "dev", dev]) => {
                return prune_ipv4_addrs_except(dev, keep);
            }
            ("bridge", ["fdb", "prune-mac", mac, "dev", dev]) => {
                return prune_fdb_for_local_mac(dev, mac);
            }
            _ => {}
        }
        let out = Command::new(&cmd.program)
            .args(&cmd.args)
            .stdin(Stdio::null())
            .output()?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if cmd
            .tolerate
            .as_deref()
            .is_some_and(|marker| stderr.contains(marker))
        {
            return Ok(());
        }
        Err(OverlayError::CommandFailed(
            cmd.display(),
            out.status.code().unwrap_or(-1),
            stderr,
        ))
    }
}

static OVERLAY_NETLINK_OPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static OVERLAY_FALLBACK_OPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Returns cumulative `(netlink_ops, fallback_ops)` executed by `NetlinkExecutor`.
pub fn netlink_overlay_metrics() -> (u64, u64) {
    use std::sync::atomic::Ordering;
    (
        OVERLAY_NETLINK_OPS.load(Ordering::Relaxed),
        OVERLAY_FALLBACK_OPS.load(Ordering::Relaxed),
    )
}

/// Pure-Rust `AF_NETLINK` (`rtnetlink` + WireGuard `NETLINK_GENERIC`) overlay executor
/// with automatic probed fallback to `LinuxExecutor` (`ip`/`bridge`/`wg` commands).
pub struct NetlinkExecutor {
    rt: Option<crate::netlink::RtNetlinkClient>,
    wg: Option<crate::netlink::WireGuardNetlinkClient>,
    fallback: LinuxExecutor,
}

impl Default for NetlinkExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl NetlinkExecutor {
    /// Opens `NETLINK_ROUTE` and (best-effort) `NETLINK_GENERIC` WireGuard clients.
    /// Falls back transparently to command execution if netlink is unavailable.
    pub fn new() -> Self {
        Self {
            rt: crate::netlink::RtNetlinkClient::open().ok(),
            wg: crate::netlink::WireGuardNetlinkClient::open().ok(),
            fallback: LinuxExecutor,
        }
    }

    /// Returns true if the `rtnetlink` socket is open and active.
    pub fn has_rtnetlink(&self) -> bool {
        self.rt.is_some()
    }

    /// Returns true if the WireGuard Generic Netlink family was resolved.
    pub fn has_wireguard_netlink(&self) -> bool {
        self.wg.is_some()
    }

    fn try_netlink(&mut self, cmd: &OverlayCommand) -> Option<Result<(), OverlayError>> {
        match cmd.program.as_str() {
            "ip" => self.try_ip_netlink(cmd),
            "bridge" => self.try_bridge_netlink(cmd),
            "wg" => self.try_wg_netlink(cmd),
            _ => None,
        }
    }

    fn tolerate_io_err(cmd: &OverlayCommand, err: &std::io::Error) -> bool {
        let Some(marker) = cmd.tolerate.as_deref() else {
            return false;
        };
        match err.kind() {
            std::io::ErrorKind::AlreadyExists if marker.contains("File exists") => true,
            std::io::ErrorKind::NotFound
                if marker.contains("No such process")
                    || marker.contains("No such file")
                    || marker.contains("Cannot find") =>
            {
                true
            }
            _ => {
                // ESRCH (3) = "No such process", EEXIST (17) = "File exists", ENOENT (2)
                matches!(
                    (err.raw_os_error(), marker),
                    (Some(17), m) if m.contains("File exists")
                ) || matches!(
                    (err.raw_os_error(), marker),
                    (Some(3) | Some(2), m) if m.contains("No such process") || m.contains("No such file")
                )
            }
        }
    }

    fn map_nl_result(cmd: &OverlayCommand, res: std::io::Result<()>) -> Result<(), OverlayError> {
        match res {
            Ok(()) => Ok(()),
            Err(e) if Self::tolerate_io_err(cmd, &e) => Ok(()),
            Err(e) => Err(OverlayError::CommandFailed(
                cmd.display(),
                e.raw_os_error().unwrap_or(-1),
                e.to_string(),
            )),
        }
    }

    fn parse_mac(s: &str) -> Option<[u8; 6]> {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() != 6 {
            return None;
        }
        let mut mac = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            mac[i] = u8::from_str_radix(p, 16).ok()?;
        }
        Some(mac)
    }

    fn parse_cidr_v4(s: &str) -> Option<(Ipv4Addr, u8)> {
        let (ip_s, pfx_s) = s.split_once('/')?;
        let ip: Ipv4Addr = ip_s.parse().ok()?;
        let pfx: u8 = pfx_s.parse().ok()?;
        Some((ip, pfx))
    }

    fn try_ip_netlink(&mut self, cmd: &OverlayCommand) -> Option<Result<(), OverlayError>> {
        let rt = self.rt.as_mut()?;
        let args: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
        match args.as_slice() {
            // ip link add <name> type vxlan id <vni> local <ip> dstport <port> [dev <parent>] nolearning
            ["link", "add", name, "type", "vxlan", rest @ ..] => {
                let mut vni: Option<u32> = None;
                let mut local: Option<Ipv4Addr> = None;
                let mut dst_port: Option<u16> = None;
                let mut parent_name: Option<&str> = None;
                let mut i = 0;
                while i < rest.len() {
                    match rest[i] {
                        "id" if i + 1 < rest.len() => {
                            vni = rest[i + 1].parse().ok();
                            i += 2;
                        }
                        "local" if i + 1 < rest.len() => {
                            local = rest[i + 1].parse().ok();
                            i += 2;
                        }
                        "dstport" if i + 1 < rest.len() => {
                            dst_port = rest[i + 1].parse().ok();
                            i += 2;
                        }
                        "dev" if i + 1 < rest.len() => {
                            parent_name = Some(rest[i + 1]);
                            i += 2;
                        }
                        _ => i += 1,
                    }
                }
                let (vni, local, dst_port) = (vni?, local?, dst_port?);
                let parent_idx = match parent_name {
                    Some(p) => rt.find_link_index(p).ok().flatten(),
                    None => None,
                };
                Some(Self::map_nl_result(
                    cmd,
                    rt.create_vxlan_link(name, vni, local, dst_port, parent_idx),
                ))
            }
            // ip link add <name> type wireguard
            ["link", "add", name, "type", "wireguard"] => {
                Some(Self::map_nl_result(cmd, rt.create_wireguard_link(name)))
            }
            // ip link set <name> mtu <n>
            ["link", "set", name, "mtu", mtu_s] => {
                let mtu: u32 = mtu_s.parse().ok()?;
                let ifindex = rt.find_link_index(name).ok()??;
                Some(Self::map_nl_result(cmd, rt.set_link_mtu(ifindex, mtu)))
            }
            // ip link set <name> up
            ["link", "set", name, "up"] => {
                let ifindex = rt.find_link_index(name).ok()??;
                Some(Self::map_nl_result(
                    cmd,
                    rt.set_link_state(ifindex, true, None),
                ))
            }
            // ip neigh replace <ip> lladdr <mac> nud permanent dev <dev>
            [
                "neigh",
                "replace",
                ip_s,
                "lladdr",
                mac_s,
                "nud",
                "permanent",
                "dev",
                dev,
            ] => {
                let ip: Ipv4Addr = ip_s.parse().ok()?;
                let mac = Self::parse_mac(mac_s)?;
                let ifindex = rt.find_link_index(dev).ok()??;
                Some(Self::map_nl_result(
                    cmd,
                    rt.replace_neigh_v4(ifindex, ip, mac),
                ))
            }
            // ip neigh del <ip> dev <dev>
            ["neigh", "del", ip_s, "dev", dev] => {
                let ip: Ipv4Addr = ip_s.parse().ok()?;
                let ifindex = rt.find_link_index(dev).ok()??;
                Some(Self::map_nl_result(cmd, rt.delete_neigh_v4(ifindex, ip)))
            }
            // ip route replace <cidr> via <gw> dev <dev> onlink
            [
                "route",
                "replace",
                cidr_s,
                "via",
                gw_s,
                "dev",
                dev,
                "onlink",
            ] => {
                let (dst, pfx) = Self::parse_cidr_v4(cidr_s)?;
                let gw: Ipv4Addr = gw_s.parse().ok()?;
                let ifindex = rt.find_link_index(dev).ok()??;
                Some(Self::map_nl_result(
                    cmd,
                    rt.replace_route_v4(dst, pfx, Some(gw), ifindex, true),
                ))
            }
            // ip route replace <cidr> dev <dev>
            ["route", "replace", cidr_s, "dev", dev] => {
                let (dst, pfx) = Self::parse_cidr_v4(cidr_s)?;
                let ifindex = rt.find_link_index(dev).ok()??;
                Some(Self::map_nl_result(
                    cmd,
                    rt.replace_route_v4(dst, pfx, None, ifindex, false),
                ))
            }
            // ip route del <cidr> dev <dev>
            ["route", "del", cidr_s, "dev", dev] => {
                let (dst, pfx) = Self::parse_cidr_v4(cidr_s)?;
                let ifindex = rt.find_link_index(dev).ok()??;
                Some(Self::map_nl_result(
                    cmd,
                    rt.delete_route_v4(dst, pfx, ifindex),
                ))
            }
            _ => None,
        }
    }

    fn try_bridge_netlink(&mut self, cmd: &OverlayCommand) -> Option<Result<(), OverlayError>> {
        let rt = self.rt.as_mut()?;
        let args: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
        match args.as_slice() {
            // bridge fdb append <mac> dev <dev> dst <ip>
            ["fdb", "append", mac_s, "dev", dev, "dst", ip_s] => {
                let mac = Self::parse_mac(mac_s)?;
                let ip: Ipv4Addr = ip_s.parse().ok()?;
                let ifindex = rt.find_link_index(dev).ok()??;
                Some(Self::map_nl_result(
                    cmd,
                    rt.replace_fdb_v4(ifindex, mac, ip, true),
                ))
            }
            // bridge fdb replace <mac> dev <dev> dst <ip> self
            ["fdb", "replace", mac_s, "dev", dev, "dst", ip_s, "self"] => {
                let mac = Self::parse_mac(mac_s)?;
                let ip: Ipv4Addr = ip_s.parse().ok()?;
                let ifindex = rt.find_link_index(dev).ok()??;
                Some(Self::map_nl_result(
                    cmd,
                    rt.replace_fdb_v4(ifindex, mac, ip, false),
                ))
            }
            // bridge fdb del <mac> dev <dev> dst <ip> [self]
            ["fdb", "del", mac_s, "dev", dev, "dst", ip_s]
            | ["fdb", "del", mac_s, "dev", dev, "dst", ip_s, "self"] => {
                let mac = Self::parse_mac(mac_s)?;
                let ip: Ipv4Addr = ip_s.parse().ok()?;
                let ifindex = rt.find_link_index(dev).ok()??;
                Some(Self::map_nl_result(cmd, rt.delete_fdb_v4(ifindex, mac, ip)))
            }
            _ => None,
        }
    }

    fn try_wg_netlink(&mut self, cmd: &OverlayCommand) -> Option<Result<(), OverlayError>> {
        let wg = self.wg.as_mut()?;
        let args: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
        match args.as_slice() {
            // wg set <dev> listen-port <port> private-key <path>
            ["set", dev, "listen-port", port_s, "private-key", key_path] => {
                let port: u16 = port_s.parse().ok()?;
                let raw = std::fs::read_to_string(key_path).ok()?;
                let key = crate::netlink::decode_base64_32(&raw)?;
                Some(Self::map_nl_result(
                    cmd,
                    wg.set_device(dev, Some(port), Some(key), &[]),
                ))
            }
            // wg set <dev> peer <key> remove
            ["set", dev, "peer", key_s, "remove"] => {
                let pubkey = crate::netlink::decode_base64_32(key_s)?;
                let peer = crate::netlink::WgPeerConfig {
                    public_key: pubkey,
                    endpoint: None,
                    allowed_ips: Vec::new(),
                    persistent_keepalive: None,
                    remove: true,
                };
                Some(Self::map_nl_result(
                    cmd,
                    wg.set_device(dev, None, None, &[peer]),
                ))
            }
            // wg set <dev> peer <key> endpoint <ip:port> allowed-ips <cidr> persistent-keepalive <sec>
            [
                "set",
                dev,
                "peer",
                key_s,
                "endpoint",
                ep_s,
                "allowed-ips",
                cidr_s,
                "persistent-keepalive",
                ka_s,
            ] => {
                let pubkey = crate::netlink::decode_base64_32(key_s)?;
                let ep: std::net::SocketAddrV4 = ep_s.parse().ok()?;
                let (ip, pfx) = Self::parse_cidr_v4(cidr_s)?;
                let ka: u16 = ka_s.parse().ok()?;
                let peer = crate::netlink::WgPeerConfig {
                    public_key: pubkey,
                    endpoint: Some(ep),
                    allowed_ips: vec![(ip, pfx)],
                    persistent_keepalive: Some(ka),
                    remove: false,
                };
                Some(Self::map_nl_result(
                    cmd,
                    wg.set_device(dev, None, None, &[peer]),
                ))
            }
            _ => None,
        }
    }
}

impl OverlayExecutor for NetlinkExecutor {
    fn run(&mut self, cmd: &OverlayCommand) -> Result<(), OverlayError> {
        use std::sync::atomic::Ordering;
        if let Some(res) = self.try_netlink(cmd) {
            OVERLAY_NETLINK_OPS.fetch_add(1, Ordering::Relaxed);
            return res;
        }
        OVERLAY_FALLBACK_OPS.fetch_add(1, Ordering::Relaxed);
        self.fallback.run(cmd)
    }
}

/// Applies a diff in order, stopping at the first failing command.
pub fn apply_plan(
    diff: &OverlayDiff,
    exec: &mut dyn OverlayExecutor,
) -> Result<usize, OverlayError> {
    for cmd in &diff.commands {
        exec.run(cmd)?;
    }
    Ok(diff.commands.len())
}

/// Event-driven overlay controller for one local node.
pub struct OverlayReconciler {
    cfg: OverlayConfig,
    applied: Option<OverlayPlan>,
}

impl OverlayReconciler {
    pub fn new(cfg: OverlayConfig) -> Result<Self, OverlayError> {
        cfg.validate()?;
        Ok(Self { cfg, applied: None })
    }

    pub fn config(&self) -> &OverlayConfig {
        &self.cfg
    }

    pub fn render(&self, peers: &[OverlayPeer]) -> Result<OverlayPlan, OverlayError> {
        match self.cfg.backend {
            OverlayBackend::Vxlan => render_vxlan_plan(&self.cfg, peers),
            OverlayBackend::WireGuard => render_wireguard_plan(&self.cfg, peers),
        }
    }

    /// Reconciles the overlay towards the given peer set. Returns the applied diff;
    /// an unchanged peer set yields an empty diff and performs no system calls.
    /// On execution failure the previous state is kept so the next event retries.
    pub fn reconcile(
        &mut self,
        peers: &[OverlayPeer],
        exec: &mut dyn OverlayExecutor,
    ) -> Result<OverlayDiff, OverlayError> {
        if self.cfg.track_peer_mtu
            && let Some(hook) = crate::mtu::peer_mtu_hook()
        {
            let ips: Vec<IpAddr> = peers
                .iter()
                .filter(|p| p.node_name != self.cfg.local_node)
                .filter(|p| self.cfg.backend != OverlayBackend::Vxlan || p.endpoint_ip.is_ipv4())
                .map(|p| p.endpoint_ip)
                .collect();
            hook(&mut self.cfg, &ips);
        }
        let desired = self.render(peers)?;
        let diff = diff_plans(self.applied.as_ref(), &desired);
        if diff.is_empty() {
            self.applied = Some(desired);
            return Ok(diff);
        }
        apply_plan(&diff, exec)?;
        self.applied = Some(desired);
        Ok(diff)
    }

    /// Reconciles from the \`Node\` objects currently stored in \`store\`.
    pub fn reconcile_from_store(
        &mut self,
        store: &Store,
        exec: &mut dyn OverlayExecutor,
    ) -> Result<OverlayDiff, OverlayError> {
        for entry in store.list_prefix(K8S_NODES_PREFIX) {
            let Ok(node) = serde_json::from_slice::<Value>(&entry.value) else {
                continue;
            };
            if node.pointer("/metadata/name").and_then(Value::as_str)
                != Some(self.cfg.local_node.as_str())
            {
                continue;
            }
            if let Some(cidr) = node
                .pointer("/spec/podCIDR")
                .and_then(Value::as_str)
                .or_else(|| {
                    node.pointer("/spec/podCIDRs")
                        .and_then(Value::as_array)
                        .and_then(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .find(|c| !c.contains(':'))
                        })
                })
                .and_then(canonical_cidr)
            {
                self.cfg.local_pod_cidr = Some(cidr);
            }
            break;
        }
        let peers = peers_from_store(store, &self.cfg.local_node);
        self.reconcile(&peers, exec)
    }

    /// Forgets applied state so the next reconcile re-installs the full plan.
    pub fn reset(&mut self) {
        self.applied = None;
    }
}

/// Watches Kubernetes \`Node\` objects and reconciles the overlay on topology changes.
///
/// Runs entirely off the dataplane and store hot paths: it sleeps until a \`Node\`
/// event arrives, coalesces bursts for a short window, then reconciles once.
pub async fn run_overlay_sync<E, F>(
    store: Arc<Store>,
    mut reconciler: OverlayReconciler,
    mut exec: E,
    shutdown: F,
) where
    E: OverlayExecutor + 'static,
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown);
    let mut watch = store.watch(K8S_NODES_PREFIX.to_vec());
    if let Err(err) = reconciler.reconcile_from_store(&store, &mut exec) {
        eprintln!("overlay: initial reconcile failed: {err}");
    }
    loop {
        let first = tokio::select! {
            biased;
            () = &mut shutdown => return,
            ev = watch.recv() => ev,
        };
        match first {
            Ok(_) | Err(WatchError::Lagged(_)) => {}
            Err(WatchError::Closed) => return,
        }
        // Coalesce bursts of node updates (heartbeats, status changes).
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        loop {
            tokio::select! {
                biased;
                () = &mut shutdown => return,
                () = tokio::time::sleep_until(deadline) => break,
                ev = watch.recv() => {
                    if matches!(ev, Err(WatchError::Closed)) {
                        return;
                    }
                }
            }
        }
        if let Err(err) = reconciler.reconcile_from_store(&store, &mut exec) {
            eprintln!("overlay: reconcile failed: {err}");
            reconciler.reset();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Default)]
    struct Recorder {
        cmds: Vec<String>,
        fail_on: Option<String>,
    }

    impl OverlayExecutor for Recorder {
        fn run(&mut self, cmd: &OverlayCommand) -> Result<(), OverlayError> {
            let d = cmd.display();
            if self.fail_on.as_deref().is_some_and(|f| d.contains(f)) {
                return Err(OverlayError::CommandFailed(d, 1, "injected".into()));
            }
            self.cmds.push(d);
            Ok(())
        }
    }

    fn peer(name: &str, ip: &str, cidr: &str, key: Option<&str>) -> OverlayPeer {
        OverlayPeer {
            node_name: name.into(),
            endpoint_ip: ip.parse().unwrap(),
            pod_cidr: cidr.into(),
            wg_pubkey: key.map(str::to_string),
        }
    }

    const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const KEY_B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";

    fn vx_cfg() -> OverlayConfig {
        OverlayConfig::vxlan("node-a", "10.0.0.1".parse().unwrap(), 1500)
    }

    fn wg_cfg() -> OverlayConfig {
        let mut c = OverlayConfig::wireguard("node-a", "10.0.0.1".parse().unwrap(), 1500);
        c.wg_private_key_file = Some("/etc/tachyk/wg.key".into());
        c
    }

    #[test]
    fn mtu_is_derived_from_host_mtu() {
        assert_eq!(vx_cfg().overlay_mtu(), 1450);
        assert_eq!(wg_cfg().overlay_mtu(), 1440);
        let mut jumbo = vx_cfg();
        jumbo.host_mtu = 9000;
        assert_eq!(jumbo.overlay_mtu(), 8950);
    }

    #[test]
    fn invalid_config_is_rejected() {
        let mut c = vx_cfg();
        c.vxlan_port = 1234;
        assert!(render_vxlan_plan(&c, &[]).is_err());
        let mut c = vx_cfg();
        c.host_mtu = 40;
        assert!(OverlayReconciler::new(c).is_err());
        let c = OverlayConfig::wireguard("n", "10.0.0.1".parse().unwrap(), 1500);
        assert!(render_wireguard_plan(&c, &[]).is_err());
        let mut c = vx_cfg();
        c.vxlan_port = VXLAN_PORT_LEGACY;
        assert!(render_vxlan_plan(&c, &[]).is_ok());
    }

    #[test]
    fn vxlan_plan_renders_device_fdb_neigh_and_routes() {
        let peers = vec![
            peer("node-c", "10.0.0.3", "10.244.2.0/24", None),
            peer("node-b", "10.0.0.2", "10.244.1.7/24", None),
            peer("node-a", "10.0.0.1", "10.244.0.0/24", None),
        ];
        let plan = render_vxlan_plan(&vx_cfg(), &peers).unwrap();
        let dev: Vec<String> = plan.device.iter().map(OverlayCommand::display).collect();
        assert_eq!(
            dev,
            vec![
                "ip link add tachyk-vxlan0 type vxlan id 1 local 10.0.0.1 dstport 4789 nolearning",
                "ip link set tachyk-vxlan0 address 6e:74:0a:f4:00:00",
                "ip addr replace 10.244.0.1/32 dev tachyk-vxlan0",
                "ip addr prune-except 10.244.0.1/32 dev tachyk-vxlan0",
                "ip route del 10.244.0.0/24 dev tachyk-vxlan0",
                "bridge fdb prune-mac 6e:74:0a:f4:00:00 dev tachyk-vxlan0",
                "ip link set tachyk-vxlan0 mtu 1450",
                "ip link set tachyk-vxlan0 up",
            ]
        );
        assert_eq!(plan.device[0].tolerate.as_deref(), Some("File exists"));
        // Local node excluded; peers sorted by name.
        assert_eq!(
            plan.peers.keys().cloned().collect::<Vec<_>>(),
            vec!["node-b".to_string(), "node-c".to_string()]
        );
        let b: Vec<String> = plan.peers["node-b"]
            .iter()
            .map(OverlayCommand::display)
            .collect();
        assert_eq!(
            b,
            vec![
                "bridge fdb append 00:00:00:00:00:00 dev tachyk-vxlan0 dst 10.0.0.2",
                "ip neigh replace 10.244.1.1 lladdr 6e:74:0a:f4:01:00 nud permanent dev tachyk-vxlan0",
                "bridge fdb replace 6e:74:0a:f4:01:00 dev tachyk-vxlan0 dst 10.0.0.2 self",
                "ip route replace 10.244.1.0/24 via 10.244.1.1 dev tachyk-vxlan0 onlink",
            ]
        );
        assert_eq!(plan.removals["node-b"].len(), 4);
    }

    #[test]
    fn vxlan_plan_drops_state_left_by_a_previous_local_pod_cidr() {
        // Worker that previously owned 10.244.2.0/24 and now owns 10.244.1.0/24.
        let mut cfg = vx_cfg();
        cfg.local_node = "node-b".to_string();
        cfg.local_pod_cidr = Some("10.244.1.0/24".to_string());
        let peers = vec![
            peer("node-a", "10.0.0.1", "10.244.0.0/24", None),
            peer("node-c", "10.0.0.3", "10.244.2.0/24", None),
        ];
        let plan = render_vxlan_plan(&cfg, &peers).unwrap();
        let dev: Vec<String> = plan.device.iter().map(OverlayCommand::display).collect();
        let replace = dev
            .iter()
            .position(|c| c == "ip addr replace 10.244.1.1/32 dev tachyk-vxlan0")
            .expect("local gateway address is installed");
        assert_eq!(
            dev[replace + 1],
            "ip addr prune-except 10.244.1.1/32 dev tachyk-vxlan0"
        );
        assert_eq!(
            dev[replace + 2],
            "ip route del 10.244.1.0/24 dev tachyk-vxlan0"
        );
        assert!(plan.device[replace + 2].tolerate.is_some());
        assert_eq!(
            dev[replace + 3],
            "bridge fdb prune-mac 6e:74:0a:f4:01:00 dev tachyk-vxlan0"
        );
        // The route to the peer that now owns the previous local CIDR is still installed.
        let c: Vec<String> = plan.peers["node-c"]
            .iter()
            .map(OverlayCommand::display)
            .collect();
        assert!(c.contains(
            &"ip route replace 10.244.2.0/24 via 10.244.2.1 dev tachyk-vxlan0 onlink".to_string()
        ));

        // A fresh reconciler (agent restart) applies the cleanup as part of the device setup.
        let mut rec = OverlayReconciler::new(cfg).unwrap();
        let mut ex = Recorder::default();
        rec.reconcile(&peers, &mut ex).unwrap();
        assert!(
            ex.cmds
                .iter()
                .any(|c| c == "ip addr prune-except 10.244.1.1/32 dev tachyk-vxlan0")
        );
        assert!(
            ex.cmds
                .iter()
                .any(|c| c == "ip route del 10.244.1.0/24 dev tachyk-vxlan0")
        );
    }

    #[test]
    fn vxlan_plan_is_deterministic_regardless_of_input_order() {
        let a = vec![
            peer("node-b", "10.0.0.2", "10.244.1.0/24", None),
            peer("node-c", "10.0.0.3", "10.244.2.0/24", None),
        ];
        let b = vec![a[1].clone(), a[0].clone(), a[1].clone()];
        assert_eq!(
            render_vxlan_plan(&vx_cfg(), &a).unwrap(),
            render_vxlan_plan(&vx_cfg(), &b).unwrap()
        );
    }

    #[test]
    fn wireguard_plan_renders_peers_and_routes() {
        let peers = vec![
            peer("node-b", "10.0.0.2", "10.244.1.0/24", Some(KEY_A)),
            peer("node-c", "10.0.0.3", "10.244.2.0/24", None),
            peer("node-d", "fd00::4", "10.244.3.0/24", Some(KEY_B)),
        ];
        let plan = render_wireguard_plan(&wg_cfg(), &peers).unwrap();
        let dev: Vec<String> = plan.device.iter().map(OverlayCommand::display).collect();
        assert_eq!(
            dev,
            vec![
                "ip link add tachyk-wg0 type wireguard",
                "wg set tachyk-wg0 listen-port 51820 private-key /etc/tachyk/wg.key",
                "ip link set tachyk-wg0 mtu 1440",
                "ip link set tachyk-wg0 up",
            ]
        );
        // node-c has no key and is skipped.
        assert_eq!(
            plan.peers.keys().cloned().collect::<Vec<_>>(),
            vec!["node-b".to_string(), "node-d".to_string()]
        );
        let b: Vec<String> = plan.peers["node-b"]
            .iter()
            .map(OverlayCommand::display)
            .collect();
        assert_eq!(
            b,
            vec![
                format!(
                    "wg set tachyk-wg0 peer {KEY_A} endpoint 10.0.0.2:51820 allowed-ips 10.244.1.0/24 persistent-keepalive 25"
                ),
                "ip route replace 10.244.1.0/24 dev tachyk-wg0".to_string(),
            ]
        );
        assert!(
            plan.peers["node-d"][0]
                .display()
                .contains("endpoint [fd00::4]:51820")
        );
    }

    #[test]
    fn reconcile_is_idempotent_and_diffs_peer_changes() {
        let mut r = OverlayReconciler::new(vx_cfg()).unwrap();
        let mut ex = Recorder::default();
        let b = peer("node-b", "10.0.0.2", "10.244.1.0/24", None);
        let c = peer("node-c", "10.0.0.3", "10.244.2.0/24", None);

        let d = r.reconcile(&[b.clone(), c.clone()], &mut ex).unwrap();
        assert_eq!(d.added, vec!["node-b", "node-c"]);
        assert_eq!(ex.cmds.len(), 3 + 4 + 4);

        ex.cmds.clear();
        let d = r.reconcile(&[c.clone(), b.clone()], &mut ex).unwrap();
        assert!(d.is_empty());
        assert!(ex.cmds.is_empty());

        // node-b moves to a new underlay IP: old state removed, new installed.
        ex.cmds.clear();
        let b2 = peer("node-b", "10.0.0.22", "10.244.1.0/24", None);
        let d = r.reconcile(&[b2, c.clone()], &mut ex).unwrap();
        assert_eq!(d.updated, vec!["node-b"]);
        assert!(d.added.is_empty());
        assert!(ex.cmds[0].starts_with("ip route del 10.244.1.0/24"));
        assert!(ex.cmds.iter().any(|c| c.contains("dst 10.0.0.22")));
        assert!(!ex.cmds.iter().any(|c| c.contains("10.244.2.0/24")));

        // node-c leaves.
        ex.cmds.clear();
        let d = r
            .reconcile(
                &[peer("node-b", "10.0.0.22", "10.244.1.0/24", None)],
                &mut ex,
            )
            .unwrap();
        assert_eq!(d.removed, vec!["node-c"]);
        assert!(ex.cmds.iter().all(|c| !c.contains("add")));
        assert!(
            ex.cmds
                .iter()
                .any(|c| c == "ip route del 10.244.2.0/24 dev tachyk-vxlan0")
        );
    }

    #[test]
    fn failed_apply_keeps_previous_state_for_retry() {
        let mut r = OverlayReconciler::new(wg_cfg()).unwrap();
        let mut ex = Recorder {
            fail_on: Some("allowed-ips".into()),
            ..Recorder::default()
        };
        let b = peer("node-b", "10.0.0.2", "10.244.1.0/24", Some(KEY_A));
        assert!(r.reconcile(std::slice::from_ref(&b), &mut ex).is_err());
        ex.fail_on = None;
        ex.cmds.clear();
        let d = r.reconcile(&[b], &mut ex).unwrap();
        assert_eq!(d.added, vec!["node-b"]);
        assert!(ex.cmds[0].starts_with("ip link add tachyk-wg0"));
    }

    #[test]
    fn wireguard_key_rotation_removes_old_peer() {
        let mut r = OverlayReconciler::new(wg_cfg()).unwrap();
        let mut ex = Recorder::default();
        r.reconcile(
            &[peer("node-b", "10.0.0.2", "10.244.1.0/24", Some(KEY_A))],
            &mut ex,
        )
        .unwrap();
        ex.cmds.clear();
        let d = r
            .reconcile(
                &[peer("node-b", "10.0.0.2", "10.244.1.0/24", Some(KEY_B))],
                &mut ex,
            )
            .unwrap();
        assert_eq!(d.updated, vec!["node-b"]);
        assert!(
            ex.cmds
                .contains(&format!("wg set tachyk-wg0 peer {KEY_A} remove"))
        );
        assert!(ex.cmds.iter().any(|c| c.contains(KEY_B)));
    }

    #[test]
    fn peers_are_read_from_kubernetes_node_objects() {
        let node = |name: &str, cidr: Option<&str>, ip: Option<&str>, key: Option<&str>| {
            let mut spec = json!({});
            if let Some(c) = cidr {
                spec["podCIDR"] = json!(c);
            }
            let mut status = json!({"addresses": [{"type": "Hostname", "address": name}]});
            if let Some(i) = ip {
                status["addresses"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"type": "InternalIP", "address": i}));
            }
            let mut meta = json!({"name": name});
            if let Some(k) = key {
                meta["annotations"] = json!({WG_PUBKEY_ANNOTATION: k});
            }
            serde_json::to_vec(&json!({
                "apiVersion": "v1", "kind": "Node",
                "metadata": meta, "spec": spec, "status": status
            }))
            .unwrap()
        };
        let nodes = [
            node(
                "node-c",
                Some("10.244.2.0/24"),
                Some("10.0.0.3"),
                Some("not-a-key"),
            ),
            node("node-a", Some("10.244.0.0/24"), Some("10.0.0.1"), None),
            node(
                "node-b",
                Some("10.244.1.0/24"),
                Some("10.0.0.2"),
                Some(KEY_A),
            ),
            node("node-d", None, Some("10.0.0.4"), None),
            b"not json".to_vec(),
        ];
        let peers = peers_from_node_objects("node-a", nodes.iter().map(Vec::as_slice));
        assert_eq!(peers.len(), 2);
        assert_eq!(
            peers[0],
            peer("node-b", "10.0.0.2", "10.244.1.0/24", Some(KEY_A))
        );
        assert_eq!(peers[1], peer("node-c", "10.0.0.3", "10.244.2.0/24", None));
    }

    #[test]
    fn peers_are_read_from_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), Default::default()).unwrap();
        let put = |name: &str, cidr: &str, ip: &str| {
            let v = json!({
                "metadata": {"name": name},
                "spec": {"podCIDRs": [cidr]},
                "status": {"addresses": [{"type": "InternalIP", "address": ip}]}
            });
            store
                .put(
                    format!("k8s/v1/nodes/_cluster/{name}").into_bytes(),
                    serde_json::to_vec(&v).unwrap(),
                )
                .unwrap();
        };
        put("node-a", "10.244.0.0/24", "10.0.0.1");
        put("node-b", "10.244.1.0/24", "10.0.0.2");
        let peers = peers_from_store(&store, "node-a");
        assert_eq!(
            peers,
            vec![peer("node-b", "10.0.0.2", "10.244.1.0/24", None)]
        );

        let mut r = OverlayReconciler::new(vx_cfg()).unwrap();
        let mut ex = Recorder::default();
        let d = r.reconcile_from_store(&store, &mut ex).unwrap();
        assert_eq!(d.added, vec!["node-b"]);
        put("node-c", "10.244.2.0/24", "10.0.0.3");
        let d = r.reconcile_from_store(&store, &mut ex).unwrap();
        assert_eq!(d.added, vec!["node-c"]);
    }
}
