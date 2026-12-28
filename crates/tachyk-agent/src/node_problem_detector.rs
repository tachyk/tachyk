//! Built-in Node Problem Detector (NPD).
//!
//! Runs lightweight, pure-Rust continuous health checks on each node:
//! - Kernel / dmesg / OOM-kill / hung-task / filesystem read-only checks
//!   (parsing `/proc/mounts`, `/proc/vmstat`, `/dev/kmsg`, or injectable mock sources)
//! - Container runtime & CNI/network health checks
//! - Disk pressure (root & container image store thresholds), Memory pressure,
//!   PID pressure, and custom probe definitions
//!
//! Emits standard Kubernetes `NodeCondition` reports and `Event` records, and
//! exposes Prometheus counters (`tachyk_node_problems_total`).

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::CString;
use std::fmt::Write as _;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Store key prefix where Node-Agent publishes its latest `NodeProblemReport`.
pub const NODE_HEALTH_PREFIX: &str = "tachyk/node-health/";

/// Returns the store key for a node's health report.
pub fn node_health_key(node_name: &str) -> String {
    format!("{NODE_HEALTH_PREFIX}{node_name}")
}

/// Standard Kubernetes `NodeCondition` types emitted by the Node Problem Detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NodeConditionType {
    KernelDeadlock,
    ReadonlyFilesystem,
    FrequentOOM,
    ContainerRuntimeUnhealthy,
    NetworkUnavailable,
    DiskPressure,
    MemoryPressure,
    PIDPressure,
}

impl NodeConditionType {
    /// Canonical Kubernetes condition type string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KernelDeadlock => "KernelDeadlock",
            Self::ReadonlyFilesystem => "ReadonlyFilesystem",
            Self::FrequentOOM => "FrequentOOM",
            Self::ContainerRuntimeUnhealthy => "ContainerRuntimeUnhealthy",
            Self::NetworkUnavailable => "NetworkUnavailable",
            Self::DiskPressure => "DiskPressure",
            Self::MemoryPressure => "MemoryPressure",
            Self::PIDPressure => "PIDPressure",
        }
    }

    /// Default severity when this condition transitions to `True`.
    pub fn default_severity(&self) -> ProblemSeverity {
        match self {
            Self::KernelDeadlock
            | Self::ReadonlyFilesystem
            | Self::ContainerRuntimeUnhealthy
            | Self::NetworkUnavailable => ProblemSeverity::Critical,
            Self::FrequentOOM | Self::DiskPressure | Self::MemoryPressure | Self::PIDPressure => {
                ProblemSeverity::Warning
            }
        }
    }

    /// Returns true if this condition alone warrants marking the node unhealthy / triggering remediation.
    pub fn is_remediation_trigger(&self) -> bool {
        matches!(
            self,
            Self::KernelDeadlock
                | Self::ReadonlyFilesystem
                | Self::FrequentOOM
                | Self::ContainerRuntimeUnhealthy
                | Self::NetworkUnavailable
                | Self::DiskPressure
                | Self::MemoryPressure
                | Self::PIDPressure
        )
    }

    /// All built-in condition types in deterministic order.
    pub const ALL: [Self; 8] = [
        Self::KernelDeadlock,
        Self::ReadonlyFilesystem,
        Self::FrequentOOM,
        Self::ContainerRuntimeUnhealthy,
        Self::NetworkUnavailable,
        Self::DiskPressure,
        Self::MemoryPressure,
        Self::PIDPressure,
    ];
}

/// Severity classification of a detected node problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProblemSeverity {
    Normal,
    Warning,
    Critical,
}

impl ProblemSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// Kind of user-defined custom node health probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CustomProbeKind {
    /// Checks that a file exists and (optionally) contains a required substring.
    FileContains,
    /// Checks that a TCP socket accepts a connection within `timeout_ms`.
    TcpConnect,
}

/// Configurable custom health probe definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomProbeSpec {
    pub name: String,
    pub condition_type: String,
    pub kind: CustomProbeKind,
    pub target: String,
    #[serde(default)]
    pub expected: Option<String>,
    #[serde(default = "default_custom_probe_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub critical: bool,
}

fn default_custom_probe_timeout_ms() -> u64 {
    2000
}

/// Configuration for the built-in Node Problem Detector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProblemDetectorConfig {
    /// Whether the continuous Node Problem Detector loop is enabled.
    pub enabled: bool,
    /// Polling interval between health check passes.
    pub check_interval: Duration,
    /// Root filesystem usage percentage threshold for `DiskPressure` (0..=100).
    pub disk_pressure_threshold_pct: u8,
    /// Container image store usage percentage threshold for `DiskPressure` (0..=100).
    pub image_store_pressure_threshold_pct: u8,
    /// Host memory usage percentage threshold for `MemoryPressure` (0..=100).
    pub memory_pressure_threshold_pct: u8,
    /// Host PID usage percentage threshold for `PIDPressure` (0..=100).
    pub pid_pressure_threshold_pct: u8,
    /// Number of OOM kills within `oom_window` that triggers `FrequentOOM`.
    pub oom_burst_threshold: u64,
    /// Sliding time window for counting OOM kills.
    pub oom_window: Duration,
    /// Filesystem mount points monitored for read-only remounts and disk pressure.
    pub monitored_mount_paths: Vec<PathBuf>,
    /// Optional container image store path monitored for disk pressure.
    pub image_store_path: Option<PathBuf>,
    /// Optional container runtime socket or work directory path to probe.
    pub runtime_probe_path: Option<PathBuf>,
    /// Optional TCP address (e.g. control plane or DNS endpoint) for network reachability check.
    pub network_probe_addr: Option<String>,
    /// Custom user-defined probes.
    #[serde(default)]
    pub custom_probes: Vec<CustomProbeSpec>,
}

impl Default for NodeProblemDetectorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval: Duration::from_secs(30),
            disk_pressure_threshold_pct: 85,
            image_store_pressure_threshold_pct: 85,
            memory_pressure_threshold_pct: 90,
            pid_pressure_threshold_pct: 85,
            oom_burst_threshold: 3,
            oom_window: Duration::from_secs(300),
            monitored_mount_paths: vec![PathBuf::from("/")],
            image_store_path: None,
            runtime_probe_path: None,
            network_probe_addr: None,
            custom_probes: Vec::new(),
        }
    }
}

/// Disk utilization sample for a mount point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskUsageSample {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl DiskUsageSample {
    pub fn used_percent(&self) -> u8 {
        if self.total_bytes == 0 {
            return 0;
        }
        let used = self.total_bytes.saturating_sub(self.available_bytes);
        ((used as u128 * 100) / self.total_bytes as u128).min(100) as u8
    }
}

/// Host memory utilization sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryUsageSample {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl MemoryUsageSample {
    pub fn used_percent(&self) -> u8 {
        if self.total_bytes == 0 {
            return 0;
        }
        let used = self.total_bytes.saturating_sub(self.available_bytes);
        ((used as u128 * 100) / self.total_bytes as u128).min(100) as u8
    }
}

/// Host PID utilization sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PidUsageSample {
    pub active_pids: u64,
    pub max_pids: u64,
}

impl PidUsageSample {
    pub fn used_percent(&self) -> u8 {
        if self.max_pids == 0 {
            return 0;
        }
        ((self.active_pids as u128 * 100) / self.max_pids as u128).min(100) as u8
    }
}

/// A single Kubernetes `NodeCondition` entry generated by the detector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConditionReport {
    #[serde(rename = "type")]
    pub condition_type: String,
    /// `"True"` when the problem is active, `"False"` when healthy.
    pub status: String,
    pub reason: String,
    pub message: String,
    pub severity: ProblemSeverity,
    pub last_transition_time_ms: u64,
    pub last_heartbeat_time_ms: u64,
}

/// A Kubernetes `Event` emitted when a condition transitions or recurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProblemEvent {
    pub node_name: String,
    pub condition_type: String,
    /// `"Warning"` for problem activation, `"Normal"` for recovery.
    pub event_type: String,
    pub reason: String,
    pub message: String,
    pub timestamp_ms: u64,
}

/// Aggregated health report published by a node's Problem Detector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProblemReport {
    pub node_name: String,
    pub timestamp_ms: u64,
    pub healthy: bool,
    pub conditions: Vec<NodeConditionReport>,
    pub events: Vec<NodeProblemEvent>,
}

/// Injectable probe source trait so unit and integration tests can run
/// deterministically without relying on host `/proc` or `/dev/kmsg`.
pub trait ProblemProbeSource: Send + Sync {
    fn read_proc_mounts(&self) -> Option<String>;
    fn read_proc_vmstat(&self) -> Option<String>;
    fn read_kernel_messages(&self) -> Vec<String>;
    fn read_disk_usage(&self, path: &Path) -> Option<DiskUsageSample>;
    fn read_memory_usage(&self) -> Option<MemoryUsageSample>;
    fn read_pid_usage(&self) -> Option<PidUsageSample>;
    fn check_container_runtime(&self, probe_path: Option<&Path>) -> Result<(), String>;
    fn check_network_health(&self, probe_addr: Option<&str>) -> Result<(), String>;
    fn run_custom_probe(&self, spec: &CustomProbeSpec) -> Result<(), String>;
}

/// Real Linux host probe source reading `/proc`, `/dev/kmsg`, `statvfs`,
/// and checking local runtime/network health.
#[derive(Debug, Default, Clone)]
pub struct HostProblemProbeSource;

impl ProblemProbeSource for HostProblemProbeSource {
    fn read_proc_mounts(&self) -> Option<String> {
        std::fs::read_to_string("/proc/mounts").ok()
    }

    fn read_proc_vmstat(&self) -> Option<String> {
        std::fs::read_to_string("/proc/vmstat").ok()
    }

    fn read_kernel_messages(&self) -> Vec<String> {
        read_kmsg_nonblocking(64)
    }

    fn read_disk_usage(&self, path: &Path) -> Option<DiskUsageSample> {
        statvfs_disk_usage(path)
    }

    fn read_memory_usage(&self) -> Option<MemoryUsageSample> {
        let content = std::fs::read_to_string("/proc/meminfo").ok()?;
        parse_proc_meminfo(&content)
    }

    fn read_pid_usage(&self) -> Option<PidUsageSample> {
        let max_pids = std::fs::read_to_string("/proc/sys/kernel/pid_max")
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?;
        let loadavg = std::fs::read_to_string("/proc/loadavg").ok()?;
        let active_pids = parse_proc_loadavg_entities(&loadavg)?;
        Some(PidUsageSample {
            active_pids,
            max_pids,
        })
    }

    fn check_container_runtime(&self, probe_path: Option<&Path>) -> Result<(), String> {
        if let Some(p) = probe_path {
            if !p.exists() {
                return Err(format!(
                    "runtime probe path '{}' does not exist",
                    p.display()
                ));
            }
            if let Err(err) = std::fs::metadata(p) {
                return Err(format!(
                    "runtime probe path '{}' metadata error: {err}",
                    p.display()
                ));
            }
        }
        Ok(())
    }

    fn check_network_health(&self, probe_addr: Option<&str>) -> Result<(), String> {
        if let Some(addr_str) = probe_addr {
            let trimmed = addr_str.trim();
            if !trimmed.is_empty() {
                let sock_addr: SocketAddr = trimmed
                    .parse()
                    .map_err(|e| format!("invalid network probe address '{trimmed}': {e}"))?;
                TcpStream::connect_timeout(&sock_addr, Duration::from_secs(2))
                    .map_err(|e| format!("network probe to {trimmed} failed: {e}"))?;
            }
        }
        Ok(())
    }

    fn run_custom_probe(&self, spec: &CustomProbeSpec) -> Result<(), String> {
        match spec.kind {
            CustomProbeKind::FileContains => {
                let content = std::fs::read_to_string(&spec.target).map_err(|e| {
                    format!(
                        "custom probe '{}' failed reading '{}': {e}",
                        spec.name, spec.target
                    )
                })?;
                if let Some(ref needle) = spec.expected
                    && !content.contains(needle.as_str())
                {
                    return Err(format!(
                        "custom probe '{}' file '{}' missing expected pattern '{}'",
                        spec.name, spec.target, needle
                    ));
                }
                Ok(())
            }
            CustomProbeKind::TcpConnect => {
                let addr: SocketAddr = spec.target.parse().map_err(|e| {
                    format!(
                        "custom probe '{}' invalid socket '{}': {e}",
                        spec.name, spec.target
                    )
                })?;
                let timeout = Duration::from_millis(spec.timeout_ms.max(100));
                TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
                    format!(
                        "custom probe '{}' tcp connect to {} failed: {e}",
                        spec.name, spec.target
                    )
                })?;
                Ok(())
            }
        }
    }
}

/// Deterministic mock probe source for unit and integration testing.
#[derive(Debug, Clone)]
pub struct MockProblemProbeSource {
    pub proc_mounts: Option<String>,
    pub proc_vmstat: Option<String>,
    pub kernel_messages: Vec<String>,
    pub disk_usage: BTreeMap<PathBuf, DiskUsageSample>,
    pub memory_usage: Option<MemoryUsageSample>,
    pub pid_usage: Option<PidUsageSample>,
    pub runtime_health: Result<(), String>,
    pub network_health: Result<(), String>,
    pub custom_probe_results: BTreeMap<String, Result<(), String>>,
}

impl MockProblemProbeSource {
    /// Creates a healthy baseline mock source with normal host readings.
    pub fn healthy() -> Self {
        let mut disk_usage = BTreeMap::new();
        disk_usage.insert(
            PathBuf::from("/"),
            DiskUsageSample {
                total_bytes: 100 * 1024 * 1024 * 1024,
                available_bytes: 70 * 1024 * 1024 * 1024,
            },
        );
        Self {
            proc_mounts: Some(
                "/dev/vda1 / ext4 rw,relatime 0 0\ntmpfs /run tmpfs rw,nosuid 0 0\n".to_string(),
            ),
            proc_vmstat: Some("nr_free_pages 50000\noom_kill 0\n".to_string()),
            kernel_messages: Vec::new(),
            disk_usage,
            memory_usage: Some(MemoryUsageSample {
                total_bytes: 16 * 1024 * 1024 * 1024,
                available_bytes: 12 * 1024 * 1024 * 1024,
            }),
            pid_usage: Some(PidUsageSample {
                active_pids: 250,
                max_pids: 32768,
            }),
            runtime_health: Ok(()),
            network_health: Ok(()),
            custom_probe_results: BTreeMap::new(),
        }
    }
}

impl ProblemProbeSource for MockProblemProbeSource {
    fn read_proc_mounts(&self) -> Option<String> {
        self.proc_mounts.clone()
    }

    fn read_proc_vmstat(&self) -> Option<String> {
        self.proc_vmstat.clone()
    }

    fn read_kernel_messages(&self) -> Vec<String> {
        self.kernel_messages.clone()
    }

    fn read_disk_usage(&self, path: &Path) -> Option<DiskUsageSample> {
        self.disk_usage
            .get(path)
            .copied()
            .or_else(|| self.disk_usage.get(Path::new("/")).copied())
    }

    fn read_memory_usage(&self) -> Option<MemoryUsageSample> {
        self.memory_usage
    }

    fn read_pid_usage(&self) -> Option<PidUsageSample> {
        self.pid_usage
    }

    fn check_container_runtime(&self, _probe_path: Option<&Path>) -> Result<(), String> {
        self.runtime_health.clone()
    }

    fn check_network_health(&self, _probe_addr: Option<&str>) -> Result<(), String> {
        self.network_health.clone()
    }

    fn run_custom_probe(&self, spec: &CustomProbeSpec) -> Result<(), String> {
        self.custom_probe_results
            .get(&spec.name)
            .cloned()
            .unwrap_or(Ok(()))
    }
}

/// Parses `/proc/mounts` and returns any monitored mount points that are mounted read-only (`ro`).
pub fn detect_readonly_mounts(proc_mounts: &str, monitored: &[PathBuf]) -> Vec<String> {
    let mut readonly = Vec::new();
    for line in proc_mounts.lines() {
        let mut parts = line.split_whitespace();
        let _device = match parts.next() {
            Some(d) => d,
            None => continue,
        };
        let mount_point = match parts.next() {
            Some(m) => m,
            None => continue,
        };
        let _fstype = match parts.next() {
            Some(f) => f,
            None => continue,
        };
        let options = match parts.next() {
            Some(o) => o,
            None => continue,
        };
        let is_monitored = monitored.iter().any(|p| p.to_string_lossy() == mount_point);
        if is_monitored && options.split(',').any(|opt| opt == "ro") {
            readonly.push(mount_point.to_string());
        }
    }
    readonly
}

/// Parses `oom_kill` counter from `/proc/vmstat`.
pub fn parse_vmstat_oom_kills(proc_vmstat: &str) -> Option<u64> {
    for line in proc_vmstat.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("oom_kill")
            && let Some(val) = parts.next()
            && let Ok(n) = val.parse::<u64>()
        {
            return Some(n);
        }
    }
    None
}

/// Parses `MemTotal` and `MemAvailable` (falling back to `MemFree`) from `/proc/meminfo`.
pub fn parse_proc_meminfo(content: &str) -> Option<MemoryUsageSample> {
    let mut total_kib: Option<u64> = None;
    let mut avail_kib: Option<u64> = None;
    let mut free_kib: Option<u64> = None;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let key = parts.next()?;
        let val = parts.next().and_then(|v| v.parse::<u64>().ok());
        match key {
            "MemTotal:" => total_kib = val,
            "MemAvailable:" => avail_kib = val,
            "MemFree:" => free_kib = val,
            _ => {}
        }
    }
    let total = total_kib?.saturating_mul(1024);
    let avail = avail_kib.or(free_kib)?.saturating_mul(1024);
    Some(MemoryUsageSample {
        total_bytes: total,
        available_bytes: avail,
    })
}

/// Parses the total scheduling entities from `/proc/loadavg` (the `running/total` field).
pub fn parse_proc_loadavg_entities(content: &str) -> Option<u64> {
    let field = content.split_whitespace().nth(3)?;
    let (_, total) = field.split_once('/')?;
    total.parse::<u64>().ok()
}

/// Scans kernel log lines (`dmesg` / `/dev/kmsg`) for deadlock/hung-task,
/// read-only filesystem remount, and OOM-kill signatures.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KernelLogFindings {
    pub deadlock_message: Option<String>,
    pub readonly_fs_message: Option<String>,
    pub oom_events: u64,
}

pub fn analyze_kernel_messages(lines: &[String]) -> KernelLogFindings {
    let mut findings = KernelLogFindings::default();
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if findings.deadlock_message.is_none()
            && (lower.contains("blocked for more than")
                || lower.contains("soft lockup")
                || lower.contains("hard lockup")
                || lower.contains("rcu_sched detected stalls")
                || lower.contains("kernel panic")
                || lower.contains("hung_task_timeout_secs"))
        {
            findings.deadlock_message = Some(line.trim().to_string());
        }
        if findings.readonly_fs_message.is_none()
            && (lower.contains("remounting filesystem read-only")
                || lower.contains("read-only file system")
                || lower.contains("ext4-fs error")
                || lower.contains("xfs_force_shutdown"))
        {
            findings.readonly_fs_message = Some(line.trim().to_string());
        }
        if lower.contains("out of memory: killed process")
            || lower.contains("oom-killer")
            || lower.contains("memory cgroup out of memory")
        {
            findings.oom_events = findings.oom_events.saturating_add(1);
        }
    }
    findings
}

#[cfg(unix)]
fn statvfs_disk_usage(path: &Path) -> Option<DiskUsageSample> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    Some(DiskUsageSample {
        total_bytes: (stat.f_blocks as u64).saturating_mul(frsize),
        available_bytes: (stat.f_bavail as u64).saturating_mul(frsize),
    })
}

#[cfg(not(unix))]
fn statvfs_disk_usage(_path: &Path) -> Option<DiskUsageSample> {
    None
}

/// Non-blocking bounded read of recent lines from `/dev/kmsg` (returns empty when unprivileged).
#[cfg(target_os = "linux")]
fn read_kmsg_nonblocking(max_lines: usize) -> Vec<String> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/kmsg")
    else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    let mut buf = [0u8; 4096];
    for _ in 0..max_lines {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Ok(s) = std::str::from_utf8(&buf[..n]) {
                    let msg = s.split_once(';').map(|(_, body)| body).unwrap_or(s).trim();
                    if !msg.is_empty() {
                        lines.push(msg.to_string());
                    }
                }
            }
            Err(_) => break,
        }
    }
    lines
}

#[cfg(not(target_os = "linux"))]
fn read_kmsg_nonblocking(_max_lines: usize) -> Vec<String> {
    Vec::new()
}

/// Stateful per-node Problem Detector tracking condition transitions and OOM sliding windows.
pub struct NodeProblemDetector {
    node_name: String,
    config: NodeProblemDetectorConfig,
    /// Previous condition states keyed by condition type string.
    last_conditions: BTreeMap<String, NodeConditionReport>,
    /// Last observed `/proc/vmstat` `oom_kill` counter.
    last_vmstat_oom: Option<u64>,
    /// Sliding window of `(timestamp_ms, oom_delta)`.
    oom_history: VecDeque<(u64, u64)>,
}

impl NodeProblemDetector {
    pub fn new(node_name: impl Into<String>, config: NodeProblemDetectorConfig) -> Self {
        Self {
            node_name: node_name.into(),
            config,
            last_conditions: BTreeMap::new(),
            last_vmstat_oom: None,
            oom_history: VecDeque::new(),
        }
    }

    pub fn config(&self) -> &NodeProblemDetectorConfig {
        &self.config
    }

    /// Runs a full health evaluation pass against `source` at `now_ms`,
    /// returning the resulting `NodeProblemReport` and emitting transition events
    /// plus Prometheus counters.
    pub fn evaluate_at(
        &mut self,
        source: &dyn ProblemProbeSource,
        now_ms: u64,
    ) -> NodeProblemReport {
        let mut active: BTreeMap<String, (bool, String, String, ProblemSeverity)> = BTreeMap::new();

        // 1. Kernel messages (/dev/kmsg)
        let kmsg_lines = source.read_kernel_messages();
        let kmsg = analyze_kernel_messages(&kmsg_lines);

        if let Some(msg) = kmsg.deadlock_message {
            active.insert(
                NodeConditionType::KernelDeadlock.as_str().to_string(),
                (
                    true,
                    "KernelDeadlockDetected".to_string(),
                    msg,
                    ProblemSeverity::Critical,
                ),
            );
        } else {
            active.insert(
                NodeConditionType::KernelDeadlock.as_str().to_string(),
                (
                    false,
                    "KernelHasNoDeadlock".to_string(),
                    "kernel has no deadlock".to_string(),
                    ProblemSeverity::Normal,
                ),
            );
        }

        // 2. ReadonlyFilesystem (/proc/mounts + kmsg)
        let ro_mounts = source
            .read_proc_mounts()
            .map(|m| detect_readonly_mounts(&m, &self.config.monitored_mount_paths))
            .unwrap_or_default();
        if !ro_mounts.is_empty() {
            active.insert(
                NodeConditionType::ReadonlyFilesystem.as_str().to_string(),
                (
                    true,
                    "FilesystemIsReadOnly".to_string(),
                    format!(
                        "monitored mount(s) remounted read-only: {}",
                        ro_mounts.join(", ")
                    ),
                    ProblemSeverity::Critical,
                ),
            );
        } else if let Some(msg) = kmsg.readonly_fs_message {
            active.insert(
                NodeConditionType::ReadonlyFilesystem.as_str().to_string(),
                (
                    true,
                    "FilesystemErrorDetected".to_string(),
                    msg,
                    ProblemSeverity::Critical,
                ),
            );
        } else {
            active.insert(
                NodeConditionType::ReadonlyFilesystem.as_str().to_string(),
                (
                    false,
                    "FilesystemIsNotReadOnly".to_string(),
                    "Filesystem is not read-only".to_string(),
                    ProblemSeverity::Normal,
                ),
            );
        }

        // 3. FrequentOOM (/proc/vmstat delta + kmsg OOM events in sliding window)
        let mut oom_delta = kmsg.oom_events;
        if let Some(vmstat) = source.read_proc_vmstat()
            && let Some(current_oom) = parse_vmstat_oom_kills(&vmstat)
        {
            if let Some(prev) = self.last_vmstat_oom {
                if current_oom > prev {
                    oom_delta = oom_delta.saturating_add(current_oom - prev);
                }
            } else if current_oom >= self.config.oom_burst_threshold {
                // First observation already has a burst (useful for deterministic single-shot tests)
                oom_delta = oom_delta.saturating_add(current_oom);
            }
            self.last_vmstat_oom = Some(current_oom);
        }
        if oom_delta > 0 {
            self.oom_history.push_back((now_ms, oom_delta));
        }
        let window_ms = self.config.oom_window.as_millis() as u64;
        while let Some(&(ts, _)) = self.oom_history.front() {
            if now_ms.saturating_sub(ts) > window_ms {
                self.oom_history.pop_front();
            } else {
                break;
            }
        }
        let window_oom_total: u64 = self.oom_history.iter().map(|&(_, c)| c).sum();
        if window_oom_total >= self.config.oom_burst_threshold
            && self.config.oom_burst_threshold > 0
        {
            active.insert(
                NodeConditionType::FrequentOOM.as_str().to_string(),
                (
                    true,
                    "OOMKillingBurst".to_string(),
                    format!(
                        "{window_oom_total} OOM kills observed within {}s (threshold {})",
                        self.config.oom_window.as_secs(),
                        self.config.oom_burst_threshold
                    ),
                    ProblemSeverity::Warning,
                ),
            );
        } else {
            active.insert(
                NodeConditionType::FrequentOOM.as_str().to_string(),
                (
                    false,
                    "NoFrequentOOM".to_string(),
                    "node has no frequent OOM kills".to_string(),
                    ProblemSeverity::Normal,
                ),
            );
        }

        // 4. ContainerRuntimeUnhealthy
        match source.check_container_runtime(self.config.runtime_probe_path.as_deref()) {
            Ok(()) => {
                active.insert(
                    NodeConditionType::ContainerRuntimeUnhealthy
                        .as_str()
                        .to_string(),
                    (
                        false,
                        "ContainerRuntimeReady".to_string(),
                        "container runtime is responsive".to_string(),
                        ProblemSeverity::Normal,
                    ),
                );
            }
            Err(err) => {
                active.insert(
                    NodeConditionType::ContainerRuntimeUnhealthy
                        .as_str()
                        .to_string(),
                    (
                        true,
                        "ContainerRuntimeNotReady".to_string(),
                        err,
                        ProblemSeverity::Critical,
                    ),
                );
            }
        }

        // 5. NetworkUnavailable
        match source.check_network_health(self.config.network_probe_addr.as_deref()) {
            Ok(()) => {
                active.insert(
                    NodeConditionType::NetworkUnavailable.as_str().to_string(),
                    (
                        false,
                        "RouteCreated".to_string(),
                        "node networking and CNI are healthy".to_string(),
                        ProblemSeverity::Normal,
                    ),
                );
            }
            Err(err) => {
                active.insert(
                    NodeConditionType::NetworkUnavailable.as_str().to_string(),
                    (
                        true,
                        "NetworkProbeFailed".to_string(),
                        err,
                        ProblemSeverity::Critical,
                    ),
                );
            }
        }

        // 6. DiskPressure (root mounts + optional image store)
        let mut disk_breaches = Vec::new();
        for path in &self.config.monitored_mount_paths {
            if let Some(sample) = source.read_disk_usage(path) {
                let pct = sample.used_percent();
                if pct >= self.config.disk_pressure_threshold_pct {
                    disk_breaches.push(format!(
                        "{} at {}% (threshold {}%)",
                        path.display(),
                        pct,
                        self.config.disk_pressure_threshold_pct
                    ));
                }
            }
        }
        if let Some(ref img_path) = self.config.image_store_path
            && let Some(sample) = source.read_disk_usage(img_path)
        {
            let pct = sample.used_percent();
            if pct >= self.config.image_store_pressure_threshold_pct {
                disk_breaches.push(format!(
                    "image-store {} at {}% (threshold {}%)",
                    img_path.display(),
                    pct,
                    self.config.image_store_pressure_threshold_pct
                ));
            }
        }
        if !disk_breaches.is_empty() {
            active.insert(
                NodeConditionType::DiskPressure.as_str().to_string(),
                (
                    true,
                    "NodeHasDiskPressure".to_string(),
                    format!("disk pressure: {}", disk_breaches.join("; ")),
                    ProblemSeverity::Warning,
                ),
            );
        } else {
            active.insert(
                NodeConditionType::DiskPressure.as_str().to_string(),
                (
                    false,
                    "NodeHasNoDiskPressure".to_string(),
                    "node has no disk pressure".to_string(),
                    ProblemSeverity::Normal,
                ),
            );
        }

        // 7. MemoryPressure
        if let Some(mem) = source.read_memory_usage() {
            let pct = mem.used_percent();
            if pct >= self.config.memory_pressure_threshold_pct {
                active.insert(
                    NodeConditionType::MemoryPressure.as_str().to_string(),
                    (
                        true,
                        "NodeHasInsufficientMemory".to_string(),
                        format!(
                            "memory usage at {pct}% (threshold {}%)",
                            self.config.memory_pressure_threshold_pct
                        ),
                        ProblemSeverity::Warning,
                    ),
                );
            } else {
                active.insert(
                    NodeConditionType::MemoryPressure.as_str().to_string(),
                    (
                        false,
                        "NodeHasSufficientMemory".to_string(),
                        format!("memory usage healthy ({pct}%)"),
                        ProblemSeverity::Normal,
                    ),
                );
            }
        } else {
            active.insert(
                NodeConditionType::MemoryPressure.as_str().to_string(),
                (
                    false,
                    "NodeHasSufficientMemory".to_string(),
                    "memory usage healthy".to_string(),
                    ProblemSeverity::Normal,
                ),
            );
        }

        // 8. PIDPressure
        if let Some(pids) = source.read_pid_usage() {
            let pct = pids.used_percent();
            if pct >= self.config.pid_pressure_threshold_pct {
                active.insert(
                    NodeConditionType::PIDPressure.as_str().to_string(),
                    (
                        true,
                        "NodeHasPIDPressure".to_string(),
                        format!(
                            "PID usage at {pct}% ({}/{}, threshold {}%)",
                            pids.active_pids, pids.max_pids, self.config.pid_pressure_threshold_pct
                        ),
                        ProblemSeverity::Warning,
                    ),
                );
            } else {
                active.insert(
                    NodeConditionType::PIDPressure.as_str().to_string(),
                    (
                        false,
                        "NodeHasSufficientPID".to_string(),
                        format!("PID usage healthy ({pct}%)"),
                        ProblemSeverity::Normal,
                    ),
                );
            }
        } else {
            active.insert(
                NodeConditionType::PIDPressure.as_str().to_string(),
                (
                    false,
                    "NodeHasSufficientPID".to_string(),
                    "PID usage healthy".to_string(),
                    ProblemSeverity::Normal,
                ),
            );
        }

        // 9. Custom probes
        for probe in &self.config.custom_probes {
            match source.run_custom_probe(probe) {
                Ok(()) => {
                    active.insert(
                        probe.condition_type.clone(),
                        (
                            false,
                            format!("{}Healthy", probe.name),
                            format!("custom probe '{}' passed", probe.name),
                            ProblemSeverity::Normal,
                        ),
                    );
                }
                Err(err) => {
                    let sev = if probe.critical {
                        ProblemSeverity::Critical
                    } else {
                        ProblemSeverity::Warning
                    };
                    active.insert(
                        probe.condition_type.clone(),
                        (true, format!("{}Failed", probe.name), err, sev),
                    );
                }
            }
        }

        // Build NodeConditionReports and transition Events
        let mut conditions = Vec::with_capacity(active.len());
        let mut events = Vec::new();
        let mut all_healthy = true;

        for (cond_type, (is_problem, reason, message, severity)) in active {
            let status_str = if is_problem { "True" } else { "False" };
            if is_problem {
                all_healthy = false;
            }
            let prev = self.last_conditions.get(&cond_type);
            let transitioned = prev.map(|p| p.status.as_str()) != Some(status_str);
            let transition_ts = if transitioned {
                now_ms
            } else {
                prev.map(|p| p.last_transition_time_ms).unwrap_or(now_ms)
            };

            if is_problem && transitioned {
                record_node_problem_metric(&self.node_name, &cond_type, severity);
                events.push(NodeProblemEvent {
                    node_name: self.node_name.clone(),
                    condition_type: cond_type.clone(),
                    event_type: "Warning".to_string(),
                    reason: reason.clone(),
                    message: message.clone(),
                    timestamp_ms: now_ms,
                });
            } else if !is_problem && prev.is_some_and(|p| p.status == "True") {
                events.push(NodeProblemEvent {
                    node_name: self.node_name.clone(),
                    condition_type: cond_type.clone(),
                    event_type: "Normal".to_string(),
                    reason: format!("{cond_type}Recovered"),
                    message: message.clone(),
                    timestamp_ms: now_ms,
                });
            }

            let report = NodeConditionReport {
                condition_type: cond_type.clone(),
                status: status_str.to_string(),
                reason,
                message,
                severity,
                last_transition_time_ms: transition_ts,
                last_heartbeat_time_ms: now_ms,
            };
            self.last_conditions.insert(cond_type, report.clone());
            conditions.push(report);
        }

        NodeProblemReport {
            node_name: self.node_name.clone(),
            timestamp_ms: now_ms,
            healthy: all_healthy,
            conditions,
            events,
        }
    }

    /// Evaluates using the current wall-clock timestamp.
    pub fn evaluate(&mut self, source: &dyn ProblemProbeSource) -> NodeProblemReport {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        self.evaluate_at(source, now_ms)
    }
}

/// Global Prometheus counter store for `tachyk_node_problems_total`.
type ProblemCounterMap = BTreeMap<(String, String, String), u64>;

static NODE_PROBLEM_COUNTERS: LazyLock<Mutex<ProblemCounterMap>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// Increments `tachyk_node_problems_total{node,condition,severity}`.
pub fn record_node_problem_metric(node: &str, condition: &str, severity: ProblemSeverity) {
    let mut map = NODE_PROBLEM_COUNTERS.lock();
    let key = (
        node.to_string(),
        condition.to_string(),
        severity.as_str().to_string(),
    );
    *map.entry(key).or_insert(0) += 1;
}

/// Returns a snapshot of `tachyk_node_problems_total` counters.
pub fn node_problem_metrics_snapshot() -> BTreeMap<(String, String, String), u64> {
    NODE_PROBLEM_COUNTERS.lock().clone()
}

/// Renders `tachyk_node_problems_total` in Prometheus text exposition format.
pub fn render_prometheus_metrics() -> String {
    let mut out = String::new();
    out.push_str("# HELP tachyk_node_problems_total Cumulative node health problems detected by the built-in Node Problem Detector.
");
    out.push_str(
        "# TYPE tachyk_node_problems_total counter
",
    );
    let snap = node_problem_metrics_snapshot();
    for ((node, condition, severity), count) in snap {
        let _ = writeln!(
            out,
            r#"tachyk_node_problems_total{{node="{}",condition="{}",severity="{}"}} {}"#,
            escape_label(&node),
            escape_label(&condition),
            escape_label(&severity),
            count
        );
    }
    out
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_node_reports_all_conditions_false_and_no_warning_events() {
        let mut det = NodeProblemDetector::new("node-1", NodeProblemDetectorConfig::default());
        let src = MockProblemProbeSource::healthy();
        let report = det.evaluate_at(&src, 1_000);
        assert!(report.healthy);
        assert_eq!(report.conditions.len(), 8);
        assert!(report.conditions.iter().all(|c| c.status == "False"));
        assert!(report.events.is_empty());
    }

    #[test]
    fn readonly_filesystem_triggers_condition_and_clears_on_recovery() {
        let mut det = NodeProblemDetector::new("node-ro", NodeProblemDetectorConfig::default());
        let mut src = MockProblemProbeSource::healthy();
        src.proc_mounts = Some("/dev/vda1 / ext4 ro,relatime 0 0\n".to_string());

        let r1 = det.evaluate_at(&src, 1_000);
        assert!(!r1.healthy);
        let ro = r1
            .conditions
            .iter()
            .find(|c| c.condition_type == "ReadonlyFilesystem")
            .unwrap();
        assert_eq!(ro.status, "True");
        assert_eq!(ro.severity, ProblemSeverity::Critical);
        assert_eq!(r1.events.len(), 1);
        assert_eq!(r1.events[0].event_type, "Warning");
        assert_eq!(r1.events[0].condition_type, "ReadonlyFilesystem");

        // Second evaluation while still read-only does not duplicate warning event
        let r2 = det.evaluate_at(&src, 2_000);
        assert!(!r2.healthy);
        assert!(r2.events.is_empty());

        // Recovery clears condition and emits Normal recovery event
        src.proc_mounts = Some("/dev/vda1 / ext4 rw,relatime 0 0\n".to_string());
        let r3 = det.evaluate_at(&src, 3_000);
        assert!(r3.healthy);
        let ro3 = r3
            .conditions
            .iter()
            .find(|c| c.condition_type == "ReadonlyFilesystem")
            .unwrap();
        assert_eq!(ro3.status, "False");
        assert_eq!(r3.events.len(), 1);
        assert_eq!(r3.events[0].event_type, "Normal");
        assert_eq!(r3.events[0].reason, "ReadonlyFilesystemRecovered");
    }

    #[test]
    fn oom_burst_sliding_window_triggers_and_expires() {
        let cfg = NodeProblemDetectorConfig {
            oom_burst_threshold: 3,
            oom_window: Duration::from_secs(60),
            ..Default::default()
        };
        let mut det = NodeProblemDetector::new("node-oom", cfg);
        let mut src = MockProblemProbeSource::healthy();
        src.proc_vmstat = Some("oom_kill 1\n".to_string());
        let r1 = det.evaluate_at(&src, 10_000);
        assert!(r1.healthy);

        // +3 kills -> triggers FrequentOOM
        src.proc_vmstat = Some("oom_kill 4\n".to_string());
        let r2 = det.evaluate_at(&src, 20_000);
        assert!(!r2.healthy);
        let oom = r2
            .conditions
            .iter()
            .find(|c| c.condition_type == "FrequentOOM")
            .unwrap();
        assert_eq!(oom.status, "True");
        assert_eq!(r2.events.len(), 1);

        // After window expires (61s later) with no new OOMs, condition clears
        let r3 = det.evaluate_at(&src, 85_000);
        assert!(r3.healthy);
        assert_eq!(r3.events.len(), 1);
        assert_eq!(r3.events[0].event_type, "Normal");
    }

    #[test]
    fn disk_memory_pid_runtime_network_and_kmsg_deadlock_detection() {
        let cfg = NodeProblemDetectorConfig {
            disk_pressure_threshold_pct: 80,
            memory_pressure_threshold_pct: 85,
            pid_pressure_threshold_pct: 80,
            custom_probes: vec![CustomProbeSpec {
                name: "nvme-smart".to_string(),
                condition_type: "NVMeHealthy".to_string(),
                kind: CustomProbeKind::FileContains,
                target: "/tmp/smart".to_string(),
                expected: Some("PASSED".to_string()),
                timeout_ms: 1000,
                critical: true,
            }],
            ..Default::default()
        };
        let mut det = NodeProblemDetector::new("node-multi", cfg);
        let mut src = MockProblemProbeSource::healthy();
        src.kernel_messages =
            vec!["INFO: task containerd:1234 blocked for more than 120 seconds.".to_string()];
        src.disk_usage.insert(
            PathBuf::from("/"),
            DiskUsageSample {
                total_bytes: 1000,
                available_bytes: 100, // 90% used
            },
        );
        src.memory_usage = Some(MemoryUsageSample {
            total_bytes: 1000,
            available_bytes: 100, // 90% used
        });
        src.pid_usage = Some(PidUsageSample {
            active_pids: 900,
            max_pids: 1000, // 90% used
        });
        src.runtime_health = Err("containerd socket unreachable".to_string());
        src.network_health = Err("DNS probe failed".to_string());
        src.custom_probe_results.insert(
            "nvme-smart".to_string(),
            Err("SMART status FAILED".to_string()),
        );

        let report = det.evaluate_at(&src, 5_000);
        assert!(!report.healthy);
        for cond_name in [
            "KernelDeadlock",
            "DiskPressure",
            "MemoryPressure",
            "PIDPressure",
            "ContainerRuntimeUnhealthy",
            "NetworkUnavailable",
            "NVMeHealthy",
        ] {
            let c = report
                .conditions
                .iter()
                .find(|c| c.condition_type == cond_name)
                .unwrap_or_else(|| panic!("missing condition {cond_name}"));
            assert_eq!(c.status, "True", "expected {cond_name} to be True");
        }
        assert_eq!(report.events.len(), 7);
        let prom = render_prometheus_metrics();
        assert!(prom.contains(r#"tachyk_node_problems_total{node="node-multi",condition="KernelDeadlock",severity="critical"}"#));
    }
}
