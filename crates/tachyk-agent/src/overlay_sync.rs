//! Agent-side wiring for the multi-node pod-CIDR overlay and node pod IPAM.
//!
//! Overlay networking is disabled by default (`none`). In that mode nothing is
//! spawned, no extra connection is opened, and pod handling is unchanged. When
//! `vxlan` or `wireguard` is selected, the agent mirrors Kubernetes `Node`
//! objects from `tachyk serve` into a private local view and runs
//! [`tachyk_net::overlay::run_overlay_sync`] against it, fully off the pod
//! scheduling and execution paths.

use parking_lot::Mutex;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use tachyk_api::{Client, Endpoint};
use tachyk_net::cni::IpamAllocator;
use tachyk_net::overlay::{
    DEFAULT_WG_LISTEN_PORT, K8S_NODES_PREFIX, NetlinkExecutor, OverlayBackend, OverlayConfig,
    OverlayExecutor, OverlayPlan, OverlayReconciler, VXLAN_PORT_IANA, apply_plan, diff_plans,
    run_overlay_sync,
};
use tachyk_net::wg_mesh::{
    WG_MESH_PEERS_PREFIX, WgKeyPair, WgPeerRecord, ensure_local_keypair, peers_from_wg_mesh_store,
    render_wg_mesh_plan, wg_mesh_peer_key,
};
use tachyk_store::{Store, StoreConfig, WatchEventKind};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Local pod CIDR used for IPAM when the node has no assigned `spec.podCIDR`.
pub const DEFAULT_LOCAL_POD_CIDR: &str = "10.244.0.0/16";
/// Default underlay MTU when it cannot be read from sysfs.
pub const DEFAULT_HOST_MTU: u16 = 1500;

/// Overlay encapsulation selected at agent startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverlayMode {
    /// No overlay; single-node networking only.
    #[default]
    None,
    Vxlan,
    Wireguard,
}

impl OverlayMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Vxlan => "vxlan",
            Self::Wireguard => "wireguard",
        }
    }

    pub fn is_enabled(self) -> bool {
        self != Self::None
    }
}

impl FromStr for OverlayMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "disabled" | "off" => Ok(Self::None),
            "vxlan" => Ok(Self::Vxlan),
            "wireguard" | "wg" => Ok(Self::Wireguard),
            other => Err(format!(
                "invalid overlay mode '{other}' (expected none, vxlan, or wireguard)"
            )),
        }
    }
}

/// Overlay settings for one agent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OverlaySettings {
    pub mode: OverlayMode,
    /// Underlay parent interface for VXLAN (`dev <parent>`); also used to read the host MTU.
    pub interface: Option<String>,
    /// UDP port: VXLAN destination port (4789 or 8472) or WireGuard listen port.
    pub port: Option<u16>,
    /// File holding the local WireGuard private key (required for `wireguard`).
    pub wg_private_key_file: Option<PathBuf>,
    /// Underlay address advertised to peers; defaults to the detected node IP.
    pub node_ip: Option<IpAddr>,
    /// Enable optional automatic WireGuard key exchange and peer discovery (off by default).
    pub wg_auto_mesh: bool,
    /// Advertise NAT-behind status and allow control-plane UDP relay fallback (off by default).
    pub wg_relay: bool,
    /// Optional control-plane UDP relay endpoint for NAT fallback.
    pub wg_relay_addr: Option<SocketAddr>,
    /// Explicit pod interface MTU (`--pod-mtu`, env `TACHYK_POD_MTU`).
    pub pod_mtu: Option<u16>,
    /// Explicit overlay device MTU (`--overlay-mtu`, env `TACHYK_OVERLAY_MTU`).
    pub overlay_mtu: Option<u16>,
}

impl OverlaySettings {
    /// Reads `TACHYK_OVERLAY_MODE`, `TACHYK_OVERLAY_INTERFACE`, `TACHYK_OVERLAY_PORT`,
    /// and `TACHYK_OVERLAY_WG_KEY_FILE`.
    pub fn from_env() -> Result<Self, String> {
        let var = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let mode = match var("TACHYK_OVERLAY_MODE") {
            Some(m) => m.parse()?,
            None => OverlayMode::None,
        };
        let port = match var("TACHYK_OVERLAY_PORT") {
            Some(p) => Some(
                p.parse::<u16>()
                    .map_err(|_| format!("invalid TACHYK_OVERLAY_PORT '{p}'"))?,
            ),
            None => None,
        };
        let parse_bool = |name: &str| -> Result<bool, String> {
            match var(name) {
                None => Ok(false),
                Some(v) => match v.to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" | "on" => Ok(true),
                    "0" | "false" | "no" | "off" => Ok(false),
                    other => Err(format!("invalid {name} '{other}' (expected true or false)")),
                },
            }
        };
        let wg_auto_mesh = parse_bool("TACHYK_WG_AUTO_MESH")?;
        let wg_relay = parse_bool("TACHYK_WG_RELAY")?;
        let pod_mtu = match var("TACHYK_POD_MTU") {
            Some(v) => Some(tachyk_net::mtu::parse_mtu("TACHYK_POD_MTU", &v)?),
            None => None,
        };
        let overlay_mtu = match var("TACHYK_OVERLAY_MTU") {
            Some(v) => Some(tachyk_net::mtu::parse_mtu("TACHYK_OVERLAY_MTU", &v)?),
            None => None,
        };
        let wg_relay_addr = match var("TACHYK_WG_RELAY_ADDR") {
            Some(a) => Some(
                a.parse::<SocketAddr>()
                    .map_err(|_| format!("invalid TACHYK_WG_RELAY_ADDR '{a}'"))?,
            ),
            None => None,
        };
        Ok(Self {
            mode,
            interface: var("TACHYK_OVERLAY_INTERFACE"),
            port,
            wg_private_key_file: var("TACHYK_OVERLAY_WG_KEY_FILE").map(PathBuf::from),
            node_ip: None,
            wg_auto_mesh,
            wg_relay,
            wg_relay_addr,
            pod_mtu,
            overlay_mtu,
        })
    }
}

/// Reads the MTU of `iface` from sysfs, falling back to the default route
/// interface and finally [`DEFAULT_HOST_MTU`].
pub fn detect_host_mtu(iface: Option<&str>) -> u16 {
    detect_uplink(iface, None).mtu
}

/// Detects the uplink that carries overlay traffic toward `target` (the
/// node's underlay address or a peer): the configured interface, otherwise
/// the egress interface of the route toward `target`, otherwise the default
/// route interface.
pub fn detect_uplink(iface: Option<&str>, target: Option<IpAddr>) -> tachyk_net::mtu::UplinkMtu {
    tachyk_net::mtu::detect_uplink_mtu(iface, target)
}

/// Decides the overlay and pod MTUs for the given settings and underlay address.
pub fn decide_node_mtu(
    settings: &OverlaySettings,
    local_ip: Option<IpAddr>,
) -> tachyk_net::mtu::MtuDecision {
    decision_for_route(settings, local_ip, local_ip)
}

fn decision_for_route(
    settings: &OverlaySettings,
    local_ip: Option<IpAddr>,
    route_target: Option<IpAddr>,
) -> tachyk_net::mtu::MtuDecision {
    use tachyk_net::mtu::{MtuInputs, MtuOverlayMode, decide_mtu};
    let mode = if settings.mode == OverlayMode::None && settings.wg_auto_mesh {
        OverlayMode::Wireguard
    } else {
        settings.mode
    };
    let uplink = detect_uplink(settings.interface.as_deref(), route_target);
    decide_mtu(&MtuInputs {
        mode: match mode {
            OverlayMode::None => MtuOverlayMode::None,
            OverlayMode::Vxlan => MtuOverlayMode::Vxlan,
            OverlayMode::Wireguard => MtuOverlayMode::Wireguard,
        },
        underlay_ipv6: local_ip.is_some_and(|ip| ip.is_ipv6()),
        uplink_mtu: uplink.mtu,
        pod_mtu: settings.pod_mtu,
        overlay_mtu: settings.overlay_mtu,
    })
}

/// Computes and applies the node MTU decision: records the pod MTU for pod
/// network namespaces, updates existing pod interfaces, and logs the decision.
pub fn apply_node_mtu(
    settings: &OverlaySettings,
    local_ip: Option<IpAddr>,
) -> tachyk_net::mtu::MtuDecision {
    apply_routed_node_mtu(settings, local_ip, local_ip)
}

fn apply_routed_node_mtu(
    settings: &OverlaySettings,
    local_ip: Option<IpAddr>,
    route_target: Option<IpAddr>,
) -> tachyk_net::mtu::MtuDecision {
    let uplink = detect_uplink(settings.interface.as_deref(), route_target);
    let decision = decision_for_route(settings, local_ip, route_target);
    crate::pod_netns::set_pod_mtu(decision.pod_mtu);
    crate::pod_netns::apply_pod_mtu_to_existing(decision.pod_mtu);
    eprintln!(
        "mtu: uplink={} ({}, source {}) {}",
        uplink.interface.as_deref().unwrap_or("unknown"),
        uplink.mtu,
        uplink.source,
        decision.describe()
    );
    if decision.exceeds_uplink() {
        eprintln!(
            "mtu: [WARN] pod MTU {} + encapsulation overhead {} exceeds uplink MTU {}; large pod packets to other nodes may be dropped. Lower --pod-mtu/--overlay-mtu or remove the override.",
            decision.pod_mtu.max(decision.overlay_mtu),
            decision.overhead,
            decision.uplink_mtu
        );
    }
    decision
}

/// MTU state of the running agent, used when overlay peers are discovered.
static MTU_STATE: Mutex<Option<MtuState>> = Mutex::new(None);

struct MtuState {
    settings: OverlaySettings,
    decision: tachyk_net::mtu::MtuDecision,
}

fn adapt_mtu_to_peers(cfg: &mut OverlayConfig, peers: &[IpAddr]) {
    use tachyk_net::mtu::{MtuInputs, MtuOverlayMode, decide_mtu, detect_peer_uplink};
    let mut state = MTU_STATE.lock();
    let Some(state) = state.as_mut() else {
        return;
    };
    let mode = MtuOverlayMode::from(cfg.backend);
    let mut targets = peers.to_vec();
    if state.settings.wg_relay
        && !targets.is_empty()
        && let Some(relay) = state.settings.wg_relay_addr
    {
        targets.push(relay.ip());
    }
    let Some((uplink, ipv6)) =
        detect_peer_uplink(state.settings.interface.as_deref(), mode, &targets)
    else {
        return;
    };
    let decision = decide_mtu(&MtuInputs {
        mode,
        underlay_ipv6: ipv6,
        uplink_mtu: uplink.mtu,
        pod_mtu: state.settings.pod_mtu,
        overlay_mtu: state.settings.overlay_mtu,
    });
    if decision == state.decision || decision.max_fit_mtu < tachyk_net::mtu::MIN_MTU {
        return;
    }
    cfg.host_mtu = decision.uplink_mtu;
    cfg.underlay_ipv6 = decision.underlay_ipv6;
    crate::pod_netns::set_pod_mtu(decision.pod_mtu);
    crate::pod_netns::apply_pod_mtu_to_existing(decision.pod_mtu);
    eprintln!(
        "mtu: updated from peer routes: uplink={} ({}, source {}) {}",
        uplink.interface.as_deref().unwrap_or("unknown"),
        uplink.mtu,
        uplink.source,
        decision.describe()
    );
    if decision.exceeds_uplink() {
        eprintln!(
            "mtu: [WARN] pod MTU {} + encapsulation overhead {} exceeds uplink MTU {}; large pod packets to other nodes may be dropped.",
            decision.pod_mtu.max(decision.overlay_mtu),
            decision.overhead,
            decision.uplink_mtu
        );
    }
    state.decision = decision;
}

/// Builds the overlay reconciler configuration for the local node.
pub fn build_overlay_config(
    settings: &OverlaySettings,
    node_name: &str,
    local_ip: IpAddr,
    host_mtu: u16,
) -> Result<OverlayConfig, String> {
    let mut cfg = match settings.mode {
        OverlayMode::None => return Err("overlay mode is none".to_string()),
        OverlayMode::Vxlan => OverlayConfig::vxlan(node_name, local_ip, host_mtu),
        OverlayMode::Wireguard => OverlayConfig::wireguard(node_name, local_ip, host_mtu),
    };
    if let Some(port) = settings.port {
        match cfg.backend {
            OverlayBackend::Vxlan => cfg.vxlan_port = port,
            OverlayBackend::WireGuard => cfg.wg_listen_port = port,
        }
    }
    if cfg.backend == OverlayBackend::Vxlan {
        cfg.vxlan_parent = settings.interface.clone();
    }
    if cfg.backend == OverlayBackend::WireGuard {
        cfg.wg_private_key_file = settings
            .wg_private_key_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        if settings.port.is_none() {
            cfg.wg_listen_port = DEFAULT_WG_LISTEN_PORT;
        }
    }
    if cfg.backend == OverlayBackend::Vxlan && settings.port.is_none() {
        cfg.vxlan_port = VXLAN_PORT_IANA;
    }
    cfg.mtu_override = settings.overlay_mtu;
    cfg.underlay_ipv6 = local_ip.is_ipv6();
    OverlayReconciler::new(cfg.clone()).map_err(|e| e.to_string())?;
    Ok(cfg)
}

/// Extracts the IPv4 `spec.podCIDR` (or first IPv4 `spec.podCIDRs` entry) of a Node object.
pub fn node_pod_cidr_from_json(raw: &[u8]) -> Option<String> {
    let node: Value = serde_json::from_slice(raw).ok()?;
    let v4 = |v: &Value| -> Option<String> {
        let c = v.as_str()?;
        let (ip, prefix) = c.split_once('/')?;
        ip.parse::<Ipv4Addr>().ok()?;
        let p: u8 = prefix.parse().ok()?;
        (p <= 32).then(|| c.to_string())
    };
    node.pointer("/spec/podCIDR").and_then(v4).or_else(|| {
        node.pointer("/spec/podCIDRs")
            .and_then(Value::as_array)
            .and_then(|a| a.iter().find_map(v4))
    })
}

fn local_node_key(node_name: &str) -> Vec<u8> {
    format!("k8s/v1/nodes/_cluster/{node_name}").into_bytes()
}

/// Pod IPAM bound to the node's assigned `spec.podCIDR`.
///
/// Starts on the local default CIDR. The allocator is only created on first use,
/// so agents that never consult it pay nothing.
pub struct NodePodIpam {
    state: Mutex<IpamState>,
}

struct IpamState {
    cidr: String,
    assigned: bool,
    allocator: Option<Arc<IpamAllocator>>,
}

impl Default for NodePodIpam {
    fn default() -> Self {
        Self::new()
    }
}

impl NodePodIpam {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(IpamState {
                cidr: DEFAULT_LOCAL_POD_CIDR.to_string(),
                assigned: false,
                allocator: None,
            }),
        }
    }

    /// Sets the node's assigned pod CIDR. `None` or an invalid value restores the
    /// local default. Returns `true` when the effective CIDR changed.
    pub fn set_node_pod_cidr(&self, cidr: Option<&str>) -> bool {
        let valid = cidr.filter(|c| IpamAllocator::from_cidr(c).is_ok());
        let (next, assigned) = match valid {
            Some(c) => (c.to_string(), true),
            None => (DEFAULT_LOCAL_POD_CIDR.to_string(), false),
        };
        let mut st = self.state.lock();
        st.assigned = assigned;
        if st.cidr == next {
            return false;
        }
        let reconcile_cidr = assigned.then(|| next.clone());
        st.cidr = next;
        st.allocator = None;
        drop(st);
        if let Some(c) = reconcile_cidr {
            crate::pod_netns::reconcile_pod_bridge_if_present(&c);
        }
        true
    }

    /// Current effective pod CIDR.
    pub fn pod_cidr(&self) -> String {
        self.state.lock().cidr.clone()
    }

    /// Whether the CIDR came from the node's `spec.podCIDR`.
    pub fn is_node_assigned(&self) -> bool {
        self.state.lock().assigned
    }

    /// Returns the allocator for the current CIDR, creating it on first use.
    pub fn allocator(&self) -> Arc<IpamAllocator> {
        let mut st = self.state.lock();
        if let Some(a) = &st.allocator {
            return Arc::clone(a);
        }
        let a = Arc::new(
            IpamAllocator::from_cidr(&st.cidr)
                .or_else(|_| IpamAllocator::from_cidr(DEFAULT_LOCAL_POD_CIDR))
                .expect("default local pod CIDR is valid"),
        );
        for ip in crate::pod_netns::existing_pod_netns_ipv4s() {
            a.reserve(ip);
        }
        st.allocator = Some(Arc::clone(&a));
        a
    }

    /// Refreshes the CIDR from the local `Node` object stored in `view`.
    pub fn refresh_from_store(&self, view: &Store, node_name: &str) -> bool {
        let cidr = view
            .get(&local_node_key(node_name))
            .and_then(|e| node_pod_cidr_from_json(&e.value));
        self.set_node_pod_cidr(cidr.as_deref())
    }
}

/// Handle for a running overlay sync task.
pub struct OverlayHandle {
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl OverlayHandle {
    /// Signals shutdown and waits for the overlay task to finish.
    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.task.await;
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

/// Starts overlay synchronization when the mode is enabled. Returns `None` for
/// [`OverlayMode::None`] without spawning a task or opening a connection.
pub fn start_overlay(
    endpoint: Endpoint,
    node_name: String,
    mut settings: OverlaySettings,
    ipam: Arc<NodePodIpam>,
) -> Result<Option<OverlayHandle>, String> {
    let local_ip = match settings.node_ip {
        Some(ip) => ip,
        None => crate::detect_node_ip()
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    };
    // The control plane is the first known peer of a worker. Use the route to
    // it until the routes to the other nodes are known.
    let mut route_target = Some(local_ip);
    if settings.interface.is_none()
        && settings.node_ip.is_none()
        && let Endpoint::Tcp(addr) = &endpoint
        && !addr.ip().is_loopback()
        && !addr.ip().is_unspecified()
    {
        let uplink = tachyk_net::mtu::detect_uplink_mtu(None, Some(addr.ip()));
        if uplink.source == "route" {
            route_target = Some(addr.ip());
        }
    }
    let decision = apply_routed_node_mtu(&settings, Some(local_ip), route_target);
    if !settings.mode.is_enabled() && !settings.wg_auto_mesh {
        return Ok(None);
    }
    let host_mtu = decision.uplink_mtu;

    if settings.wg_auto_mesh {
        if settings.mode == OverlayMode::Vxlan {
            return Err(
                "invalid overlay configuration: --wg-auto-mesh cannot be combined with --overlay-mode vxlan"
                    .to_string(),
            );
        }
        settings.mode = OverlayMode::Wireguard;
        let key_path = settings
            .wg_private_key_file
            .clone()
            .unwrap_or_else(|| PathBuf::from("/var/lib/tachyk/wg-mesh.key"));
        let keypair = ensure_local_keypair(&key_path).map_err(|e| e.to_string())?;
        settings.wg_private_key_file = Some(key_path);
        let mut cfg = build_overlay_config(&settings, &node_name, local_ip, host_mtu)?;
        tachyk_net::mtu::register_peer_mtu_hook(adapt_mtu_to_peers);
        cfg.track_peer_mtu = true;
        let wg_relay = settings.wg_relay;
        let wg_relay_addr = settings.wg_relay_addr;
        *MTU_STATE.lock() = Some(MtuState { settings, decision });
        return Ok(Some(spawn_wg_mesh_task(
            endpoint,
            node_name,
            cfg,
            keypair,
            wg_relay,
            wg_relay_addr,
            NetlinkExecutor::new(),
            ipam,
        )));
    }

    let mut cfg = build_overlay_config(&settings, &node_name, local_ip, host_mtu)?;
    tachyk_net::mtu::register_peer_mtu_hook(adapt_mtu_to_peers);
    cfg.track_peer_mtu = true;
    let reconciler = OverlayReconciler::new(cfg).map_err(|e| e.to_string())?;
    *MTU_STATE.lock() = Some(MtuState { settings, decision });
    Ok(Some(spawn_overlay_task(
        endpoint,
        node_name,
        reconciler,
        NetlinkExecutor::new(),
        ipam,
    )))
}

/// Spawns the WireGuard auto-mesh registration and peer-sync loop with a
/// caller-provided executor.
#[allow(clippy::too_many_arguments)]
pub fn spawn_wg_mesh_task<E>(
    endpoint: Endpoint,
    node_name: String,
    cfg: OverlayConfig,
    keypair: WgKeyPair,
    local_nat_behind: bool,
    relay_endpoint: Option<SocketAddr>,
    exec: E,
    ipam: Arc<NodePodIpam>,
) -> OverlayHandle
where
    E: OverlayExecutor + 'static,
{
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(run_wg_mesh_agent(
        endpoint,
        node_name,
        cfg,
        keypair,
        local_nat_behind,
        relay_endpoint,
        exec,
        ipam,
        stop_rx,
    ));
    OverlayHandle { stop_tx, task }
}

/// Spawns the node mirror and overlay sync loop with a caller-provided executor.
pub fn spawn_overlay_task<E>(
    endpoint: Endpoint,
    node_name: String,
    reconciler: OverlayReconciler,
    exec: E,
    ipam: Arc<NodePodIpam>,
) -> OverlayHandle
where
    E: OverlayExecutor + 'static,
{
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(run_overlay_agent(
        endpoint, node_name, reconciler, exec, ipam, stop_rx,
    ));
    OverlayHandle { stop_tx, task }
}

async fn stopped(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

fn apply_event(view: &Store, kind: WatchEventKind, key: &[u8], value: Option<&[u8]>) {
    match kind {
        WatchEventKind::Put => {
            if let Some(v) = value {
                let _ = view.put(key.to_vec(), v.to_vec());
            }
        }
        WatchEventKind::Delete => {
            let _ = view.delete(key);
        }
    }
}

/// Mirrors remote `Node` objects into a local view and drives `run_overlay_sync`.
async fn run_overlay_agent<E>(
    endpoint: Endpoint,
    node_name: String,
    reconciler: OverlayReconciler,
    exec: E,
    ipam: Arc<NodePodIpam>,
    mut stop_rx: watch::Receiver<bool>,
) where
    E: OverlayExecutor + 'static,
{
    let view_dir = match view_dir(&node_name) {
        Ok(d) => d,
        Err(err) => {
            eprintln!("overlay: cannot create local node view: {err}");
            return;
        }
    };
    let view = match Store::open(
        &view_dir.0,
        StoreConfig {
            keep_history: false,
            ..StoreConfig::default()
        },
    ) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            eprintln!("overlay: cannot open local node view: {err}");
            return;
        }
    };

    let (sync_stop_tx, sync_stop_rx) = watch::channel(false);
    let sync = tokio::spawn(run_overlay_sync(
        Arc::clone(&view),
        reconciler,
        exec,
        stopped_owned(sync_stop_rx),
    ));

    'outer: loop {
        // Subscribe before listing so no node change is missed.
        let connected = async {
            let watcher = Client::connect(&endpoint)
                .await?
                .watch(K8S_NODES_PREFIX)
                .await?;
            let mut lister = Client::connect(&endpoint).await?;
            let entries = lister.list_prefix(K8S_NODES_PREFIX).await?;
            Ok::<_, tachyk_api::ApiError>((watcher, entries))
        };
        let (mut stream, entries) = tokio::select! {
            biased;
            () = stopped(&mut stop_rx) => break 'outer,
            res = connected => match res {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("overlay: node watch unavailable: {err}");
                    tokio::select! {
                        biased;
                        () = stopped(&mut stop_rx) => break 'outer,
                        () = tokio::time::sleep(std::time::Duration::from_secs(1)) => continue 'outer,
                    }
                }
            },
        };

        // Replace the view with the listed snapshot.
        let listed: std::collections::BTreeSet<Vec<u8>> =
            entries.iter().map(|e| e.key.to_vec()).collect();
        for old in view.list_prefix(K8S_NODES_PREFIX) {
            if !listed.contains(old.key.as_ref()) {
                let _ = view.delete(&old.key);
            }
        }
        for e in &entries {
            let _ = view.put(e.key.to_vec(), e.value.to_vec());
        }
        ipam.refresh_from_store(&view, &node_name);

        loop {
            let ev = tokio::select! {
                biased;
                () = stopped(&mut stop_rx) => break 'outer,
                ev = stream.recv() => ev,
            };
            match ev {
                Ok(ev) => {
                    apply_event(&view, ev.kind, &ev.key, ev.value.as_deref());
                    ipam.refresh_from_store(&view, &node_name);
                }
                Err(_) => continue 'outer,
            }
        }
    }

    let _ = sync_stop_tx.send(true);
    let _ = sync.await;
}

/// Registers this node's local WireGuard public key and reconciles the mesh
/// whenever peer keys, endpoints, or pod CIDRs change in the control plane.
#[allow(clippy::too_many_arguments)]
async fn run_wg_mesh_agent<E>(
    endpoint: Endpoint,
    node_name: String,
    cfg: OverlayConfig,
    keypair: WgKeyPair,
    local_nat_behind: bool,
    relay_endpoint: Option<SocketAddr>,
    mut exec: E,
    ipam: Arc<NodePodIpam>,
    mut stop_rx: watch::Receiver<bool>,
) where
    E: OverlayExecutor + 'static,
{
    let view_dir = match view_dir(&format!("wg-mesh-{node_name}")) {
        Ok(d) => d,
        Err(err) => {
            eprintln!("wg-mesh: cannot create local view: {err}");
            return;
        }
    };
    let view = match Store::open(
        &view_dir.0,
        StoreConfig {
            keep_history: false,
            ..StoreConfig::default()
        },
    ) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            eprintln!("wg-mesh: cannot open local view: {err}");
            return;
        }
    };

    let public_key = keypair.public_key_base64();
    let advertised_ep = SocketAddr::new(cfg.local_ip, cfg.wg_listen_port);
    let mut last_plan: Option<OverlayPlan> = None;
    let mut published_cidr = String::new();
    let mut local_rev: u64 = 0;

    'outer: loop {
        let connected = async {
            let peer_watcher = Client::connect(&endpoint)
                .await?
                .watch(WG_MESH_PEERS_PREFIX)
                .await?;
            let node_watcher = Client::connect(&endpoint)
                .await?
                .watch(K8S_NODES_PREFIX)
                .await?;
            let mut client = Client::connect(&endpoint).await?;
            let node_entries = client.list_prefix(K8S_NODES_PREFIX).await?;
            let peer_entries = client.list_prefix(WG_MESH_PEERS_PREFIX).await?;
            Ok::<_, tachyk_api::ApiError>((
                peer_watcher,
                node_watcher,
                client,
                node_entries,
                peer_entries,
            ))
        };

        let (mut peer_stream, mut node_stream, mut client, node_entries, peer_entries) = tokio::select! {
            biased;
            () = stopped(&mut stop_rx) => break 'outer,
            res = connected => match res {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("wg-mesh: control-plane watch unavailable: {err}");
                    tokio::select! {
                        biased;
                        () = stopped(&mut stop_rx) => break 'outer,
                        () = tokio::time::sleep(std::time::Duration::from_secs(1)) => continue 'outer,
                    }
                }
            },
        };

        for e in &node_entries {
            let _ = view.put(e.key.to_vec(), e.value.to_vec());
        }
        ipam.refresh_from_store(&view, &node_name);

        let listed_peers: std::collections::BTreeSet<Vec<u8>> =
            peer_entries.iter().map(|e| e.key.to_vec()).collect();
        for old in view.list_prefix(WG_MESH_PEERS_PREFIX) {
            if !listed_peers.contains(old.key.as_ref()) {
                let _ = view.delete(&old.key);
            }
        }
        for e in &peer_entries {
            let _ = view.put(e.key.to_vec(), e.value.to_vec());
        }

        // Publish (or re-publish) this node's public key, endpoint, and pod CIDR.
        let current_cidr = ipam.pod_cidr();
        if current_cidr != published_cidr {
            local_rev += 1;
            let record = WgPeerRecord {
                node_name: node_name.clone(),
                public_key: public_key.clone(),
                endpoint: advertised_ep,
                pod_cidr: current_cidr.clone(),
                nat_behind: local_nat_behind,
                relay_endpoint,
                revision: local_rev,
                updated_at_unix: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            };
            if let Ok(bytes) = serde_json::to_vec(&record) {
                let key = wg_mesh_peer_key(&node_name);
                if client.put(&key, &bytes, false).await.is_ok() {
                    let _ = view.put(key, bytes);
                    published_cidr = current_cidr;
                }
            }
        }

        reconcile_wg_mesh_once(
            &view,
            &cfg,
            local_nat_behind,
            relay_endpoint,
            &mut exec,
            &mut last_plan,
        );

        loop {
            tokio::select! {
                biased;
                () = stopped(&mut stop_rx) => break 'outer,
                ev = peer_stream.recv() => match ev {
                    Ok(ev) => {
                        apply_event(&view, ev.kind, &ev.key, ev.value.as_deref());
                        reconcile_wg_mesh_once(
                            &view,
                            &cfg,
                            local_nat_behind,
                            relay_endpoint,
                            &mut exec,
                            &mut last_plan,
                        );
                    }
                    Err(_) => continue 'outer,
                },
                ev = node_stream.recv() => match ev {
                    Ok(ev) => {
                        apply_event(&view, ev.kind, &ev.key, ev.value.as_deref());
                        if ipam.refresh_from_store(&view, &node_name) {
                            let new_cidr = ipam.pod_cidr();
                            if new_cidr != published_cidr {
                                local_rev += 1;
                                let record = WgPeerRecord {
                                    node_name: node_name.clone(),
                                    public_key: public_key.clone(),
                                    endpoint: advertised_ep,
                                    pod_cidr: new_cidr.clone(),
                                    nat_behind: local_nat_behind,
                                    relay_endpoint,
                                    revision: local_rev,
                                    updated_at_unix: std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_secs())
                                        .unwrap_or(0),
                                };
                                if let Ok(bytes) = serde_json::to_vec(&record) {
                                    let key = wg_mesh_peer_key(&node_name);
                                    if client.put(&key, &bytes, false).await.is_ok() {
                                        let _ = view.put(key, bytes);
                                        published_cidr = new_cidr;
                                    }
                                }
                            }
                        }
                    }
                    Err(_) => continue 'outer,
                },
            }
        }
    }
}

fn reconcile_wg_mesh_once<E: OverlayExecutor>(
    view: &Store,
    cfg: &OverlayConfig,
    local_nat_behind: bool,
    relay_endpoint: Option<SocketAddr>,
    exec: &mut E,
    last_plan: &mut Option<OverlayPlan>,
) {
    let peers = peers_from_wg_mesh_store(view, Some(&cfg.local_node));
    let mut adapted;
    let cfg = if cfg.track_peer_mtu
        && let Some(hook) = tachyk_net::mtu::peer_mtu_hook()
    {
        adapted = cfg.clone();
        let ips: Vec<IpAddr> = peers.iter().map(|p| p.endpoint.ip()).collect();
        hook(&mut adapted, &ips);
        if let Some(state) = MTU_STATE.lock().as_ref() {
            adapted.host_mtu = state.decision.uplink_mtu;
            adapted.underlay_ipv6 = state.decision.underlay_ipv6;
        }
        &adapted
    } else {
        cfg
    };
    match render_wg_mesh_plan(cfg, &peers, local_nat_behind, relay_endpoint) {
        Ok(desired) => {
            let diff = diff_plans(last_plan.as_ref(), &desired);
            if diff.is_empty() {
                return;
            }
            if let Err(err) = apply_plan(&diff, exec) {
                eprintln!("wg-mesh: reconcile failed: {err}");
            } else {
                *last_plan = Some(desired);
            }
        }
        Err(err) => {
            eprintln!("wg-mesh: render plan failed: {err}");
        }
    }
}

async fn stopped_owned(rx: watch::Receiver<bool>) {
    let mut rx = rx;
    stopped(&mut rx).await;
}

struct ViewDir(PathBuf);

impl Drop for ViewDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

static VIEW_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn view_dir(node_name: &str) -> std::io::Result<ViewDir> {
    let safe: String = node_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let seq = VIEW_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tachyk-overlay-{safe}-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(ViewDir(dir))
}
