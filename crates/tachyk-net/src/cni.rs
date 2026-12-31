use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// Default directory for external CNI network configuration files.
pub const DEFAULT_CNI_CONF_DIR: &str = "/etc/cni/net.d";
/// Default directory for external CNI plugin binaries (`CNI_PATH`).
pub const DEFAULT_CNI_BIN_DIR: &str = "/opt/cni/bin";

#[derive(Debug, Error)]
pub enum CniError {
    #[error("invalid CIDR subnet: {0}")]
    InvalidCidr(String),
    #[error("IPAM subnet exhausted")]
    SubnetExhausted,
    #[error("CNI plugin binary not found: {0}")]
    PluginNotFound(PathBuf),
    #[error("no valid CNI configuration found in {0}")]
    ConfigNotFound(PathBuf),
    #[error("invalid CNI configuration: {0}")]
    InvalidConfig(String),
    #[error("CNI plugin '{0}' failed (exit={1}): {2}")]
    PluginFailed(String, i32, String),
    #[error("CNI plugin '{plugin}' error (code={code}): {msg}{}", if details.is_empty() { String::new() } else { format!(" ({details})") })]
    PluginStructuredError {
        plugin: String,
        code: u32,
        msg: String,
        details: String,
    },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Pod networking CNI provider mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CniMode {
    /// Built-in `tachyk-net` IPAM and optional VXLAN/WireGuard overlay.
    #[default]
    Builtin,
    /// Bring-Your-Own-CNI: delegate pod networking to external CNI 1.0.0 plugins
    /// discovered in `conf_dir` and executed from `bin_dir`, disabling built-in
    /// IPAM and overlay reconciliation.
    External,
}

impl CniMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::External => "external",
        }
    }

    pub fn is_external(self) -> bool {
        self == Self::External
    }
}

impl fmt::Display for CniMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CniMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "builtin" | "tachyk-net" | "tachyk" => Ok(Self::Builtin),
            "external" | "byo" | "none" => Ok(Self::External),
            other => Err(format!(
                "invalid CNI mode '{other}' (expected builtin or external)"
            )),
        }
    }
}

/// CNI runtime configuration for an agent or server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CniSettings {
    pub mode: CniMode,
    pub conf_dir: PathBuf,
    pub bin_dir: PathBuf,
}

impl Default for CniSettings {
    fn default() -> Self {
        Self {
            mode: CniMode::Builtin,
            conf_dir: PathBuf::from(DEFAULT_CNI_CONF_DIR),
            bin_dir: PathBuf::from(DEFAULT_CNI_BIN_DIR),
        }
    }
}

impl CniSettings {
    /// Reads `TACHYK_CNI_MODE`, `TACHYK_CNI_CONF_DIR`, and `TACHYK_CNI_BIN_DIR`.
    pub fn from_env() -> Result<Self, String> {
        let var = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let mode = match var("TACHYK_CNI_MODE") {
            Some(m) => m.parse()?,
            None => CniMode::Builtin,
        };
        let conf_dir = var("TACHYK_CNI_CONF_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CNI_CONF_DIR));
        let bin_dir = var("TACHYK_CNI_BIN_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CNI_BIN_DIR));
        Ok(Self {
            mode,
            conf_dir,
            bin_dir,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CniCommand {
    Add,
    Del,
    Check,
    Version,
}

impl CniCommand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "ADD",
            Self::Del => "DEL",
            Self::Check => "CHECK",
            Self::Version => "VERSION",
        }
    }

    pub fn metric_label(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Del => "del",
            Self::Check => "check",
            Self::Version => "version",
        }
    }
}

// ---------------------------------------------------------------------------
// Low-cardinality Prometheus counters for CNI operations
// ---------------------------------------------------------------------------

struct CniAtomicCounters {
    builtin_add_ok: AtomicU64,
    builtin_add_err: AtomicU64,
    builtin_del_ok: AtomicU64,
    builtin_del_err: AtomicU64,
    external_add_ok: AtomicU64,
    external_add_err: AtomicU64,
    external_del_ok: AtomicU64,
    external_del_err: AtomicU64,
    external_check_ok: AtomicU64,
    external_check_err: AtomicU64,
    external_version_ok: AtomicU64,
    external_version_err: AtomicU64,
}

impl CniAtomicCounters {
    const fn new() -> Self {
        Self {
            builtin_add_ok: AtomicU64::new(0),
            builtin_add_err: AtomicU64::new(0),
            builtin_del_ok: AtomicU64::new(0),
            builtin_del_err: AtomicU64::new(0),
            external_add_ok: AtomicU64::new(0),
            external_add_err: AtomicU64::new(0),
            external_del_ok: AtomicU64::new(0),
            external_del_err: AtomicU64::new(0),
            external_check_ok: AtomicU64::new(0),
            external_check_err: AtomicU64::new(0),
            external_version_ok: AtomicU64::new(0),
            external_version_err: AtomicU64::new(0),
        }
    }
}

static CNI_METRICS: CniAtomicCounters = CniAtomicCounters::new();

/// Snapshot of cumulative CNI operation counts for Prometheus exposition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CniMetricsSnapshot {
    pub builtin_add_ok: u64,
    pub builtin_add_err: u64,
    pub builtin_del_ok: u64,
    pub builtin_del_err: u64,
    pub external_add_ok: u64,
    pub external_add_err: u64,
    pub external_del_ok: u64,
    pub external_del_err: u64,
    pub external_check_ok: u64,
    pub external_check_err: u64,
    pub external_version_ok: u64,
    pub external_version_err: u64,
}

impl CniMetricsSnapshot {
    /// Returns all `(mode, command, result, count)` series for Prometheus rendering.
    pub fn series(&self) -> [(&'static str, &'static str, &'static str, u64); 12] {
        [
            ("builtin", "add", "ok", self.builtin_add_ok),
            ("builtin", "add", "error", self.builtin_add_err),
            ("builtin", "del", "ok", self.builtin_del_ok),
            ("builtin", "del", "error", self.builtin_del_err),
            ("external", "add", "ok", self.external_add_ok),
            ("external", "add", "error", self.external_add_err),
            ("external", "del", "ok", self.external_del_ok),
            ("external", "del", "error", self.external_del_err),
            ("external", "check", "ok", self.external_check_ok),
            ("external", "check", "error", self.external_check_err),
            ("external", "version", "ok", self.external_version_ok),
            ("external", "version", "error", self.external_version_err),
        ]
    }
}

/// Records one CNI operation in the global Prometheus counters.
pub fn record_cni_operation(mode: CniMode, command: CniCommand, ok: bool) {
    let counter = match (mode, command, ok) {
        (CniMode::Builtin, CniCommand::Add, true) => &CNI_METRICS.builtin_add_ok,
        (CniMode::Builtin, CniCommand::Add, false) => &CNI_METRICS.builtin_add_err,
        (CniMode::Builtin, CniCommand::Del, true) => &CNI_METRICS.builtin_del_ok,
        (CniMode::Builtin, CniCommand::Del, false) => &CNI_METRICS.builtin_del_err,
        (CniMode::External, CniCommand::Add, true) => &CNI_METRICS.external_add_ok,
        (CniMode::External, CniCommand::Add, false) => &CNI_METRICS.external_add_err,
        (CniMode::External, CniCommand::Del, true) => &CNI_METRICS.external_del_ok,
        (CniMode::External, CniCommand::Del, false) => &CNI_METRICS.external_del_err,
        (CniMode::External, CniCommand::Check, true) => &CNI_METRICS.external_check_ok,
        (CniMode::External, CniCommand::Check, false) => &CNI_METRICS.external_check_err,
        (CniMode::External, CniCommand::Version, true) => &CNI_METRICS.external_version_ok,
        (CniMode::External, CniCommand::Version, false) => &CNI_METRICS.external_version_err,
        (CniMode::Builtin, CniCommand::Check | CniCommand::Version, _) => return,
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Returns a point-in-time snapshot of all CNI operation counters.
pub fn cni_operation_metrics() -> CniMetricsSnapshot {
    CniMetricsSnapshot {
        builtin_add_ok: CNI_METRICS.builtin_add_ok.load(Ordering::Relaxed),
        builtin_add_err: CNI_METRICS.builtin_add_err.load(Ordering::Relaxed),
        builtin_del_ok: CNI_METRICS.builtin_del_ok.load(Ordering::Relaxed),
        builtin_del_err: CNI_METRICS.builtin_del_err.load(Ordering::Relaxed),
        external_add_ok: CNI_METRICS.external_add_ok.load(Ordering::Relaxed),
        external_add_err: CNI_METRICS.external_add_err.load(Ordering::Relaxed),
        external_del_ok: CNI_METRICS.external_del_ok.load(Ordering::Relaxed),
        external_del_err: CNI_METRICS.external_del_err.load(Ordering::Relaxed),
        external_check_ok: CNI_METRICS.external_check_ok.load(Ordering::Relaxed),
        external_check_err: CNI_METRICS.external_check_err.load(Ordering::Relaxed),
        external_version_ok: CNI_METRICS.external_version_ok.load(Ordering::Relaxed),
        external_version_err: CNI_METRICS.external_version_err.load(Ordering::Relaxed),
    }
}

// ---------------------------------------------------------------------------
// Built-in IPAM allocator
// ---------------------------------------------------------------------------

/// Deterministic in-memory IPAM subnet allocator (e.g. `10.244.0.0/16`).
pub struct IpamAllocator {
    network: u32,
    prefix_len: u8,
    gateway: Ipv4Addr,
    host_start: u32,
    host_end: u32,
    leases: Mutex<IpamState>,
}

struct IpamState {
    by_container: BTreeMap<String, Ipv4Addr>,
    used: BTreeSet<u32>,
    next_candidate: u32,
}

impl IpamAllocator {
    pub fn from_cidr(cidr: &str) -> Result<Self, CniError> {
        let (ip_str, prefix_str) = cidr
            .split_once('/')
            .ok_or_else(|| CniError::InvalidCidr(cidr.to_string()))?;
        let base: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| CniError::InvalidCidr(cidr.to_string()))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| CniError::InvalidCidr(cidr.to_string()))?;
        if !(8..=30).contains(&prefix_len) {
            return Err(CniError::InvalidCidr(cidr.to_string()));
        }
        let mask = !0u32 << (32 - prefix_len);
        let network = u32::from(base) & mask;
        let broadcast = network | !mask;
        let gateway_u32 = network + 1;
        let host_start = network + 2;
        let host_end = broadcast - 1;
        Ok(Self {
            network,
            prefix_len,
            gateway: Ipv4Addr::from(gateway_u32),
            host_start,
            host_end,
            leases: Mutex::new(IpamState {
                by_container: BTreeMap::new(),
                used: BTreeSet::new(),
                next_candidate: host_start,
            }),
        })
    }

    pub fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn subnet_cidr(&self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.network), self.prefix_len)
    }

    /// Returns the currently allocated IPv4 address for `container_id`, if any.
    pub fn lookup(&self, container_id: &str) -> Option<Ipv4Addr> {
        self.leases.lock().by_container.get(container_id).copied()
    }

    /// Allocates (or returns existing) IPv4 address for `container_id`, rotating
    /// through the subnet before reusing recently released addresses.
    pub fn allocate(&self, container_id: &str) -> Result<Ipv4Addr, CniError> {
        let mut st = self.leases.lock();
        if let Some(&existing) = st.by_container.get(container_id) {
            return Ok(existing);
        }
        let start = st.next_candidate.clamp(self.host_start, self.host_end);
        for cand in (start..=self.host_end).chain(self.host_start..start) {
            if !st.used.contains(&cand) {
                st.used.insert(cand);
                st.next_candidate = if cand == self.host_end {
                    self.host_start
                } else {
                    cand + 1
                };
                let ip = Ipv4Addr::from(cand);
                st.by_container.insert(container_id.to_string(), ip);
                return Ok(ip);
            }
        }
        Err(CniError::SubnetExhausted)
    }

    /// Marks `ip` as in use without binding it to a container id.
    ///
    /// Used after an agent restart to reserve addresses that live pod network
    /// namespaces still hold, so a new pod never receives a duplicate address.
    pub fn reserve(&self, ip: Ipv4Addr) {
        let v = u32::from(ip);
        if (self.host_start..=self.host_end).contains(&v) {
            self.leases.lock().used.insert(v);
        }
    }

    pub fn release(&self, container_id: &str) -> Option<Ipv4Addr> {
        let mut st = self.leases.lock();
        let ip = st.by_container.remove(container_id)?;
        st.used.remove(&u32::from(ip));
        Some(ip)
    }
}

// ---------------------------------------------------------------------------
// CNI 1.0.0 data model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CniNetworkConfig {
    pub cni_version: String,
    pub name: String,
    #[serde(rename = "type")]
    pub plugin_type: String,
    pub bridge: String,
    pub is_gateway: bool,
    pub ip_masq: bool,
    pub ipam: CniIpamConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CniIpamConfig {
    #[serde(rename = "type")]
    pub ipam_type: String,
    pub subnet: String,
    pub gateway: String,
}

/// CNI 1.0.0 interface entry returned in `CniResult`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CniInterface {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
}

/// CNI 1.0.0 IP address entry (IPv4 or IPv6 CIDR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CniIpEntry {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<usize>,
}

/// CNI 1.0.0 route entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CniRoute {
    pub dst: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gw: Option<String>,
}

/// CNI 1.0.0 DNS configuration returned by a plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CniDns {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameservers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

/// CNI 1.0.0 result JSON returned by `ADD`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CniResult {
    pub cni_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<CniInterface>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<CniIpEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<CniRoute>,
    #[serde(default)]
    pub dns: CniDns,
}

impl CniResult {
    /// Parses all valid IPv4/IPv6 addresses from `ips` (stripping CIDR suffix).
    pub fn parsed_ips(&self) -> Vec<IpAddr> {
        self.ips
            .iter()
            .filter_map(|e| e.address.split('/').next())
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect()
    }

    /// Returns the first IPv4 address in `ips`, if present.
    pub fn first_ipv4(&self) -> Option<Ipv4Addr> {
        self.parsed_ips().into_iter().find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
    }

    /// Returns the first IP (IPv4 preferred, otherwise IPv6), if present.
    pub fn primary_ip(&self) -> Option<IpAddr> {
        if let Some(v4) = self.first_ipv4() {
            return Some(IpAddr::V4(v4));
        }
        self.parsed_ips().into_iter().next()
    }
}

/// CNI 1.0.0 `VERSION` command output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CniVersionResult {
    pub cni_version: String,
    #[serde(default)]
    pub supported_versions: Vec<String>,
}

/// Structured CNI 1.0.0 error payload emitted on stdout when a plugin exits non-zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CniPluginError {
    #[serde(default)]
    pub cni_version: String,
    pub code: u32,
    pub msg: String,
    #[serde(default)]
    pub details: Option<String>,
}

/// CNI `runtimeConfig.portMappings` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CniPortMapping {
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
}

/// CNI `runtimeConfig.bandwidth` entry (bits per second / bytes burst).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CniBandwidth {
    pub ingress_rate: u64,
    pub ingress_burst: u64,
    pub egress_rate: u64,
    pub egress_burst: u64,
}

/// CNI 1.0.0 `runtimeConfig` capability values passed to plugins that declare them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CniRuntimeConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_mappings: Vec<CniPortMapping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<CniBandwidth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
}

impl CniRuntimeConfig {
    pub fn is_empty(&self) -> bool {
        self.port_mappings.is_empty() && self.bandwidth.is_none() && self.ips.is_empty()
    }

    /// Builds the `runtimeConfig` JSON object filtered by a plugin's `capabilities` map.
    ///
    /// Per CNI convention, when `capabilities` is declared on a plugin config, only
    /// capability keys explicitly set to `true` are injected. If no `capabilities` map
    /// is declared, all non-empty runtime config fields are included.
    pub fn to_filtered_value(&self, capabilities: Option<&Map<String, Value>>) -> Option<Value> {
        if self.is_empty() {
            return None;
        }
        let allows = |key: &str| match capabilities {
            Some(caps) => caps.get(key).and_then(Value::as_bool).unwrap_or(false),
            None => true,
        };
        let mut obj = Map::new();
        if !self.port_mappings.is_empty()
            && allows("portMappings")
            && let Ok(v) = serde_json::to_value(&self.port_mappings)
        {
            obj.insert("portMappings".to_string(), v);
        }
        if let Some(ref bw) = self.bandwidth
            && allows("bandwidth")
            && let Ok(v) = serde_json::to_value(bw)
        {
            obj.insert("bandwidth".to_string(), v);
        }
        if !self.ips.is_empty()
            && allows("ips")
            && let Ok(v) = serde_json::to_value(&self.ips)
        {
            obj.insert("ips".to_string(), v);
        }
        if obj.is_empty() {
            None
        } else {
            Some(Value::Object(obj))
        }
    }
}

/// Parameters for a CNI 1.0.0 `ADD` / `CHECK` / `DEL` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CniInvocation {
    pub container_id: String,
    pub netns_path: String,
    pub ifname: String,
    pub args: BTreeMap<String, String>,
    pub runtime_config: CniRuntimeConfig,
}

impl CniInvocation {
    /// Creates a standard Kubernetes pod CNI invocation with `K8S_POD_*` args.
    pub fn for_k8s_pod(
        container_id: impl Into<String>,
        netns_path: impl Into<String>,
        ifname: impl Into<String>,
        pod_name: impl Into<String>,
        pod_namespace: impl Into<String>,
        pod_uid: impl Into<String>,
    ) -> Self {
        let cid = container_id.into();
        let mut args = BTreeMap::new();
        args.insert("K8S_POD_NAME".to_string(), pod_name.into());
        args.insert("K8S_POD_NAMESPACE".to_string(), pod_namespace.into());
        args.insert("K8S_POD_INFRA_CONTAINER_ID".to_string(), cid.clone());
        let uid = pod_uid.into();
        if !uid.is_empty() {
            args.insert("K8S_POD_UID".to_string(), uid);
        }
        Self {
            container_id: cid,
            netns_path: netns_path.into(),
            ifname: ifname.into(),
            args,
            runtime_config: CniRuntimeConfig::default(),
        }
    }

    /// Formats `args` as the CNI 1.0.0 `CNI_ARGS` environment variable (`K1=V1;K2=V2`).
    pub fn format_cni_args(&self) -> Option<String> {
        if self.args.is_empty() {
            return None;
        }
        let joined = self
            .args
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(";");
        Some(joined)
    }
}

/// Discovered and validated CNI network configuration (single `.conf` or chained `.conflist`).
#[derive(Debug, Clone)]
pub struct CniLoadedConfig {
    pub source_path: PathBuf,
    pub cni_version: String,
    pub name: String,
    pub disable_check: bool,
    pub plugins: Vec<Value>,
}

// ---------------------------------------------------------------------------
// Production CNI 1.0.0 External Runner
// ---------------------------------------------------------------------------

/// Executes external CNI 1.0.0 plugins discovered from `conf_dir` using binaries in `bin_dir`.
#[derive(Debug, Clone)]
pub struct ExternalCniRunner {
    conf_dir: PathBuf,
    bin_dir: PathBuf,
}

impl ExternalCniRunner {
    pub fn new(conf_dir: impl Into<PathBuf>, bin_dir: impl Into<PathBuf>) -> Self {
        Self {
            conf_dir: conf_dir.into(),
            bin_dir: bin_dir.into(),
        }
    }

    pub fn from_settings(settings: &CniSettings) -> Self {
        Self::new(settings.conf_dir.clone(), settings.bin_dir.clone())
    }

    pub fn conf_dir(&self) -> &Path {
        &self.conf_dir
    }

    pub fn bin_dir(&self) -> &Path {
        &self.bin_dir
    }

    /// Discovers the highest-priority valid CNI configuration in `conf_dir`.
    ///
    /// Files are scanned in lexicographical filename order, matching standard `libcni`
    /// precedence (e.g. `05-cilium.conflist` before `10-calico.conflist` before
    /// `99-loopback.conf`). Hidden files and non-CNI or malformed JSON files are skipped.
    pub fn discover_config(&self) -> Result<CniLoadedConfig, CniError> {
        let entries = match fs::read_dir(&self.conf_dir) {
            Ok(rd) => rd,
            Err(_) => return Err(CniError::ConfigNotFound(self.conf_dir.clone())),
        };

        let mut candidates: Vec<(String, PathBuf)> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let path = entry.path();
                if !path.is_file() {
                    return None;
                }
                let file_name = entry.file_name().to_str()?.to_string();
                if file_name.starts_with('.') {
                    return None;
                }
                let ext = path.extension().and_then(|e| e.to_str())?;
                if matches!(ext, "conflist" | "conf" | "json") {
                    Some((file_name, path))
                } else {
                    None
                }
            })
            .collect();

        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        for (_name, path) in candidates {
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            if let Some(loaded) = parse_cni_config_value(path, value) {
                return Ok(loaded);
            }
        }

        Err(CniError::ConfigNotFound(self.conf_dir.clone()))
    }

    /// Runs `ADD` across the discovered CNI plugin chain in forward order.
    ///
    /// Threads each plugin's `CniResult` as `prevResult` into the next plugin. If any
    /// plugin fails mid-chain, automatically invokes `DEL` in reverse order for all
    /// plugins that already succeeded before returning the original error.
    pub fn add(&self, inv: &CniInvocation) -> Result<CniResult, CniError> {
        let cfg = match self.discover_config() {
            Ok(c) => c,
            Err(err) => {
                record_cni_operation(CniMode::External, CniCommand::Add, false);
                return Err(err);
            }
        };

        let mut prev_result: Option<CniResult> = None;
        let mut applied_payloads: Vec<(String, Value)> = Vec::with_capacity(cfg.plugins.len());

        for plugin in &cfg.plugins {
            let (plugin_type, payload) =
                prepare_plugin_payload(&cfg, plugin, prev_result.as_ref(), &inv.runtime_config)?;
            match self.exec_plugin(&plugin_type, CniCommand::Add, Some(inv), Some(&payload)) {
                Ok(stdout) => {
                    let parsed: CniResult = match serde_json::from_slice(&stdout) {
                        Ok(r) => r,
                        Err(e) => {
                            // Rollback already-applied plugins plus this plugin.
                            let _ = self.exec_plugin(
                                &plugin_type,
                                CniCommand::Del,
                                Some(inv),
                                Some(&payload),
                            );
                            for (rb_type, rb_payload) in applied_payloads.iter().rev() {
                                let _ = self.exec_plugin(
                                    rb_type,
                                    CniCommand::Del,
                                    Some(inv),
                                    Some(rb_payload),
                                );
                            }
                            record_cni_operation(CniMode::External, CniCommand::Add, false);
                            return Err(CniError::Json(e));
                        }
                    };
                    applied_payloads.push((plugin_type, payload));
                    prev_result = Some(parsed);
                }
                Err(err) => {
                    // Best-effort reverse-order DEL rollback for every plugin that succeeded.
                    for (rb_type, rb_payload) in applied_payloads.iter().rev() {
                        let _ =
                            self.exec_plugin(rb_type, CniCommand::Del, Some(inv), Some(rb_payload));
                    }
                    record_cni_operation(CniMode::External, CniCommand::Add, false);
                    return Err(err);
                }
            }
        }

        record_cni_operation(CniMode::External, CniCommand::Add, true);
        Ok(prev_result.unwrap_or_else(|| CniResult {
            cni_version: cfg.cni_version,
            ..Default::default()
        }))
    }

    /// Runs `CHECK` across the discovered CNI plugin chain in forward order.
    pub fn check(&self, inv: &CniInvocation, prev_result: &CniResult) -> Result<(), CniError> {
        let cfg = match self.discover_config() {
            Ok(c) => c,
            Err(err) => {
                record_cni_operation(CniMode::External, CniCommand::Check, false);
                return Err(err);
            }
        };
        if cfg.disable_check {
            record_cni_operation(CniMode::External, CniCommand::Check, true);
            return Ok(());
        }
        for plugin in &cfg.plugins {
            let (plugin_type, payload) =
                prepare_plugin_payload(&cfg, plugin, Some(prev_result), &inv.runtime_config)?;
            if let Err(err) =
                self.exec_plugin(&plugin_type, CniCommand::Check, Some(inv), Some(&payload))
            {
                record_cni_operation(CniMode::External, CniCommand::Check, false);
                return Err(err);
            }
        }
        record_cni_operation(CniMode::External, CniCommand::Check, true);
        Ok(())
    }

    /// Runs `DEL` across the discovered CNI plugin chain in reverse order.
    pub fn del(
        &self,
        inv: &CniInvocation,
        prev_result: Option<&CniResult>,
    ) -> Result<(), CniError> {
        let cfg = match self.discover_config() {
            Ok(c) => c,
            Err(err) => {
                record_cni_operation(CniMode::External, CniCommand::Del, false);
                return Err(err);
            }
        };
        for plugin in cfg.plugins.iter().rev() {
            let (plugin_type, payload) =
                prepare_plugin_payload(&cfg, plugin, prev_result, &inv.runtime_config)?;
            if let Err(err) =
                self.exec_plugin(&plugin_type, CniCommand::Del, Some(inv), Some(&payload))
            {
                record_cni_operation(CniMode::External, CniCommand::Del, false);
                return Err(err);
            }
        }
        record_cni_operation(CniMode::External, CniCommand::Del, true);
        Ok(())
    }

    /// Queries a plugin binary's supported CNI versions via `CNI_COMMAND=VERSION`.
    pub fn version(&self, plugin_type: &str) -> Result<CniVersionResult, CniError> {
        let stdout = match self.exec_plugin(plugin_type, CniCommand::Version, None, None) {
            Ok(s) => s,
            Err(err) => {
                record_cni_operation(CniMode::External, CniCommand::Version, false);
                return Err(err);
            }
        };
        match serde_json::from_slice::<CniVersionResult>(&stdout) {
            Ok(v) => {
                record_cni_operation(CniMode::External, CniCommand::Version, true);
                Ok(v)
            }
            Err(e) => {
                record_cni_operation(CniMode::External, CniCommand::Version, false);
                Err(CniError::Json(e))
            }
        }
    }

    fn exec_plugin(
        &self,
        plugin_type: &str,
        cmd: CniCommand,
        inv: Option<&CniInvocation>,
        payload: Option<&Value>,
    ) -> Result<Vec<u8>, CniError> {
        if plugin_type.is_empty()
            || plugin_type.contains('/')
            || plugin_type.contains('\\')
            || plugin_type == "."
            || plugin_type == ".."
        {
            return Err(CniError::InvalidConfig(format!(
                "invalid CNI plugin type '{plugin_type}'"
            )));
        }
        let bin = self.bin_dir.join(plugin_type);
        if !bin.is_file() {
            return Err(CniError::PluginNotFound(bin));
        }

        let mut proc_cmd = Command::new(&bin);
        proc_cmd
            .env("CNI_COMMAND", cmd.as_str())
            .env("CNI_PATH", &self.bin_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(inv) = inv {
            proc_cmd
                .env("CNI_CONTAINERID", &inv.container_id)
                .env("CNI_NETNS", &inv.netns_path)
                .env("CNI_IFNAME", &inv.ifname);
            if let Some(cni_args) = inv.format_cni_args() {
                proc_cmd.env("CNI_ARGS", cni_args);
            }
        }

        let mut child = proc_cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take()
            && let Some(val) = payload
        {
            let bytes = serde_json::to_vec(val)?;
            stdin.write_all(&bytes)?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            if let Ok(structured) = serde_json::from_slice::<CniPluginError>(&output.stdout) {
                return Err(CniError::PluginStructuredError {
                    plugin: plugin_type.to_string(),
                    code: structured.code,
                    msg: structured.msg,
                    details: structured.details.unwrap_or_default(),
                });
            }
            let detail = if !output.stderr.is_empty() {
                String::from_utf8_lossy(&output.stderr).trim().to_string()
            } else {
                String::from_utf8_lossy(&output.stdout).trim().to_string()
            };
            return Err(CniError::PluginFailed(
                plugin_type.to_string(),
                output.status.code().unwrap_or(-1),
                detail,
            ));
        }

        Ok(output.stdout)
    }
}

fn parse_cni_config_value(path: PathBuf, value: Value) -> Option<CniLoadedConfig> {
    let obj = value.as_object()?;
    let cni_version = obj.get("cniVersion")?.as_str()?.trim().to_string();
    let name = obj.get("name")?.as_str()?.trim().to_string();
    if cni_version.is_empty() || name.is_empty() {
        return None;
    }
    let disable_check = obj
        .get("disableCheck")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if let Some(plugins_val) = obj.get("plugins") {
        let arr = plugins_val.as_array()?;
        if arr.is_empty() {
            return None;
        }
        for p in arr {
            let p_obj = p.as_object()?;
            let p_type = p_obj.get("type")?.as_str()?;
            if p_type.trim().is_empty() {
                return None;
            }
        }
        return Some(CniLoadedConfig {
            source_path: path,
            cni_version,
            name,
            disable_check,
            plugins: arr.clone(),
        });
    }

    let p_type = obj.get("type")?.as_str()?;
    if p_type.trim().is_empty() {
        return None;
    }
    Some(CniLoadedConfig {
        source_path: path,
        cni_version,
        name,
        disable_check,
        plugins: vec![value],
    })
}

fn prepare_plugin_payload(
    cfg: &CniLoadedConfig,
    plugin: &Value,
    prev_result: Option<&CniResult>,
    runtime_config: &CniRuntimeConfig,
) -> Result<(String, Value), CniError> {
    let mut obj = plugin
        .as_object()
        .cloned()
        .ok_or_else(|| CniError::InvalidConfig("plugin entry must be a JSON object".into()))?;
    let plugin_type = obj
        .get("type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CniError::InvalidConfig("plugin entry missing string 'type'".into()))?
        .to_string();

    obj.insert(
        "cniVersion".to_string(),
        Value::String(cfg.cni_version.clone()),
    );
    obj.insert("name".to_string(), Value::String(cfg.name.clone()));

    if let Some(prev) = prev_result {
        obj.insert("prevResult".to_string(), serde_json::to_value(prev)?);
    }

    let caps = obj.get("capabilities").and_then(Value::as_object);
    if let Some(rc_val) = runtime_config.to_filtered_value(caps) {
        obj.insert("runtimeConfig".to_string(), rc_val);
    }

    Ok((plugin_type, Value::Object(obj)))
}

// ---------------------------------------------------------------------------
// Built-in bridge helper & backward-compatible functions
// ---------------------------------------------------------------------------

/// Builds a standard CNI v1.0.0 bridge + host-local IPAM configuration JSON.
pub fn build_bridge_cni_config(name: &str, bridge: &str, ipam: &IpamAllocator) -> CniNetworkConfig {
    CniNetworkConfig {
        cni_version: "1.0.0".to_string(),
        name: name.to_string(),
        plugin_type: "bridge".to_string(),
        bridge: bridge.to_string(),
        is_gateway: true,
        ip_masq: true,
        ipam: CniIpamConfig {
            ipam_type: "host-local".to_string(),
            subnet: ipam.subnet_cidr(),
            gateway: ipam.gateway().to_string(),
        },
    }
}

/// Invokes a CNI v1.0.0 plugin binary under `cni_bin_dir` (default `/opt/cni/bin`).
pub fn invoke_cni_plugin(
    cni_bin_dir: &Path,
    cmd: CniCommand,
    container_id: &str,
    netns_path: &str,
    ifname: &str,
    config: &CniNetworkConfig,
) -> Result<Option<CniResult>, CniError> {
    let bin = cni_bin_dir.join(&config.plugin_type);
    if !bin.is_file() {
        return Err(CniError::PluginNotFound(bin));
    }
    let payload = serde_json::to_vec(config)?;
    let mut child = Command::new(&bin)
        .env("CNI_COMMAND", cmd.as_str())
        .env("CNI_CONTAINERID", container_id)
        .env("CNI_NETNS", netns_path)
        .env("CNI_IFNAME", ifname)
        .env("CNI_PATH", cni_bin_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&payload)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(CniError::PluginFailed(
            config.plugin_type.clone(),
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }
    if cmd == CniCommand::Del || output.stdout.is_empty() {
        return Ok(None);
    }
    let res: CniResult = serde_json::from_slice(&output.stdout)?;
    Ok(Some(res))
}

/// Sets up pod networking via CNI plugin when available, or falls back gracefully
/// to native IPAM allocation in rootless environments without `/opt/cni/bin`.
pub fn setup_pod_network(
    cni_bin_dir: &Path,
    container_id: &str,
    netns_path: &str,
    ipam: &IpamAllocator,
) -> Result<Ipv4Addr, CniError> {
    let cfg = build_bridge_cni_config("tachyk-net", "tachyk0", ipam);
    if cni_bin_dir.join(&cfg.plugin_type).is_file()
        && let Ok(Some(res)) = invoke_cni_plugin(
            cni_bin_dir,
            CniCommand::Add,
            container_id,
            netns_path,
            "eth0",
            &cfg,
        )
        && let Some(ip) = res.first_ipv4()
    {
        record_cni_operation(CniMode::Builtin, CniCommand::Add, true);
        return Ok(ip);
    }
    match ipam.allocate(container_id) {
        Ok(ip) => {
            record_cni_operation(CniMode::Builtin, CniCommand::Add, true);
            Ok(ip)
        }
        Err(err) => {
            record_cni_operation(CniMode::Builtin, CniCommand::Add, false);
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn cni_mode_parses_aliases_and_rejects_unknown() {
        assert_eq!("builtin".parse::<CniMode>().unwrap(), CniMode::Builtin);
        assert_eq!("tachyk-net".parse::<CniMode>().unwrap(), CniMode::Builtin);
        assert_eq!("".parse::<CniMode>().unwrap(), CniMode::Builtin);
        assert_eq!("external".parse::<CniMode>().unwrap(), CniMode::External);
        assert_eq!("byo".parse::<CniMode>().unwrap(), CniMode::External);
        assert_eq!("none".parse::<CniMode>().unwrap(), CniMode::External);
        assert!("invalid-cni".parse::<CniMode>().is_err());
    }

    #[test]
    fn ipam_allocates_deterministically_exhausts_and_releases() {
        // /30 has 4 addresses: .0 (net), .1 (gw), .2 (host), .3 (bcast) -> 1 usable pod IP
        let small = IpamAllocator::from_cidr("10.244.1.0/30").unwrap();
        assert_eq!(small.gateway(), Ipv4Addr::new(10, 244, 1, 1));
        let ip1 = small.allocate("pod-a").unwrap();
        assert_eq!(ip1, Ipv4Addr::new(10, 244, 1, 2));
        // Idempotent re-allocation for same container
        assert_eq!(small.allocate("pod-a").unwrap(), ip1);
        // Exhausted for new container
        assert!(matches!(
            small.allocate("pod-b"),
            Err(CniError::SubnetExhausted)
        ));
        // Release frees slot
        assert_eq!(small.release("pod-a"), Some(ip1));
        assert_eq!(small.allocate("pod-b").unwrap(), ip1);
    }

    #[test]
    fn discover_config_respects_lexicographical_order_and_skips_invalid_files() {
        let tmp = TempDir::new().unwrap();
        // Hidden file should be ignored even though '.' sorts before '0'.
        fs::write(
            tmp.path().join(".00-hidden.conf"),
            r#"{"cniVersion":"1.0.0","name":"hidden","type":"bridge"}"#,
        )
        .unwrap();
        // Malformed JSON should be skipped cleanly.
        fs::write(tmp.path().join("01-broken.conf"), "{not valid json").unwrap();
        // Non-CNI JSON (missing cniVersion/type) should be skipped cleanly.
        fs::write(tmp.path().join("02-other.json"), r#"{"hello":"world"}"#).unwrap();
        // Valid 05-cilium.conflist should win over 10-calico.conflist and 99-loopback.conf.
        fs::write(
            tmp.path().join("05-cilium.conflist"),
            r#"{"cniVersion":"1.0.0","name":"cilium","plugins":[{"type":"cilium-cni"}]}"#,
        )
        .unwrap();
        fs::write(
            tmp.path().join("10-calico.conflist"),
            r#"{"cniVersion":"1.0.0","name":"k8s-pod-network","plugins":[{"type":"calico"}]}"#,
        )
        .unwrap();
        fs::write(
            tmp.path().join("99-loopback.conf"),
            r#"{"cniVersion":"1.0.0","name":"lo","type":"loopback"}"#,
        )
        .unwrap();

        let runner = ExternalCniRunner::new(tmp.path(), tmp.path());
        let loaded = runner.discover_config().unwrap();
        assert_eq!(loaded.name, "cilium");
        assert_eq!(
            loaded.source_path.file_name().unwrap().to_str().unwrap(),
            "05-cilium.conflist"
        );
        assert_eq!(loaded.plugins.len(), 1);
    }

    #[test]
    fn runtime_config_filters_by_plugin_capabilities() {
        let rc = CniRuntimeConfig {
            port_mappings: vec![CniPortMapping {
                host_port: 8080,
                container_port: 80,
                protocol: "tcp".to_string(),
                host_ip: Some("0.0.0.0".to_string()),
            }],
            bandwidth: Some(CniBandwidth {
                ingress_rate: 1_000_000,
                ingress_burst: 256_000,
                egress_rate: 1_000_000,
                egress_burst: 256_000,
            }),
            ips: vec!["10.244.0.42".to_string()],
        };
        let mut caps = Map::new();
        caps.insert("portMappings".to_string(), Value::Bool(true));
        caps.insert("bandwidth".to_string(), Value::Bool(false));

        let filtered = rc.to_filtered_value(Some(&caps)).unwrap();
        let obj = filtered.as_object().unwrap();
        assert!(obj.contains_key("portMappings"));
        assert!(!obj.contains_key("bandwidth"));
        assert!(!obj.contains_key("ips"));
    }

    #[test]
    fn invocation_formats_k8s_cni_args_deterministically() {
        let inv = CniInvocation::for_k8s_pod(
            "cid-42",
            "/var/run/netns/cni-42",
            "eth0",
            "web-0",
            "prod",
            "uid-1234",
        );
        let formatted = inv.format_cni_args().unwrap();
        assert_eq!(
            formatted,
            "K8S_POD_INFRA_CONTAINER_ID=cid-42;K8S_POD_NAME=web-0;K8S_POD_NAMESPACE=prod;K8S_POD_UID=uid-1234"
        );
    }

    #[test]
    fn ipam_rotates_allocations_before_reusing_released_address() {
        // /29 has usable host addresses .2, .3, .4, .5, .6 (5 slots; .1 is gateway).
        let alloc = IpamAllocator::from_cidr("10.244.0.0/29").unwrap();
        let ip1 = alloc.allocate("pod-1").unwrap();
        assert_eq!(ip1, Ipv4Addr::new(10, 244, 0, 2));
        assert_eq!(alloc.lookup("pod-1"), Some(ip1));

        // Release pod-1 immediately; the next pod should receive .3 rather than
        // immediately colliding with the just-freed .2.
        assert_eq!(alloc.release("pod-1"), Some(ip1));
        assert_eq!(alloc.lookup("pod-1"), None);

        let ip2 = alloc.allocate("pod-2").unwrap();
        assert_eq!(ip2, Ipv4Addr::new(10, 244, 0, 3));
        assert_eq!(
            alloc.allocate("pod-3").unwrap(),
            Ipv4Addr::new(10, 244, 0, 4)
        );
        assert_eq!(
            alloc.allocate("pod-4").unwrap(),
            Ipv4Addr::new(10, 244, 0, 5)
        );
        assert_eq!(
            alloc.allocate("pod-5").unwrap(),
            Ipv4Addr::new(10, 244, 0, 6)
        );
        // Wrapping around reclaims .2 once all other slots are occupied.
        assert_eq!(
            alloc.allocate("pod-6").unwrap(),
            Ipv4Addr::new(10, 244, 0, 2)
        );
        assert!(matches!(
            alloc.allocate("pod-7"),
            Err(CniError::SubnetExhausted)
        ));
    }
}
