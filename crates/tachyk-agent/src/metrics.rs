//! Lock-free side-channel metrics registry and Linux cgroup v2 / procfs sampler.
//!
//! Designed to stay completely off the `tachyk-store` hot path: background tasks
//! sample host/container CPU and memory usage into an in-memory `MetricsRegistry`
//! snapshot, which the `metrics.k8s.io/v1beta1` API and HPA controller read directly.

use parking_lot::RwLock;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// Instantaneous resource usage for a node or container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceUsage {
    /// CPU usage rate in nanocores (1 core = 1_000_000_000 nanocores, 1m = 1_000_000 nanocores).
    pub cpu_nanos: u64,
    /// Memory working-set usage in bytes.
    pub memory_bytes: u64,
}

/// Metrics sample for a single container within a pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerMetricSample {
    pub name: String,
    pub usage: ResourceUsage,
}

/// Origin of a metrics sample so background host collection does not overwrite
/// explicitly injected samples (e.g. from external agents or deterministic tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SampleSource {
    #[default]
    Collected,
    Injected,
}

/// Metrics sample for a Kubernetes Node (`metrics.k8s.io/v1beta1` `NodeMetrics`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeMetricSample {
    pub name: String,
    pub timestamp: String,
    pub window_seconds: u64,
    pub usage: ResourceUsage,
    pub source: SampleSource,
}

/// Metrics sample for a Kubernetes Pod (`metrics.k8s.io/v1beta1` `PodMetrics`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodMetricSample {
    pub namespace: String,
    pub name: String,
    pub timestamp: String,
    pub window_seconds: u64,
    pub containers: Vec<ContainerMetricSample>,
    pub source: SampleSource,
}

impl PodMetricSample {
    /// Returns the aggregated CPU (nanocores) and memory (bytes) across all containers.
    pub fn total_usage(&self) -> ResourceUsage {
        let mut cpu_nanos = 0u64;
        let mut memory_bytes = 0u64;
        for c in &self.containers {
            cpu_nanos = cpu_nanos.saturating_add(c.usage.cpu_nanos);
            memory_bytes = memory_bytes.saturating_add(c.usage.memory_bytes);
        }
        ResourceUsage {
            cpu_nanos,
            memory_bytes,
        }
    }
}

#[derive(Default)]
struct MetricsSnapshot {
    nodes: BTreeMap<String, NodeMetricSample>,
    pods: BTreeMap<(String, String), PodMetricSample>,
}

/// Thread-safe side-channel registry for live node and pod resource metrics.
#[derive(Default)]
pub struct MetricsRegistry {
    inner: RwLock<MetricsSnapshot>,
}

impl MetricsRegistry {
    /// Creates a new empty shared `MetricsRegistry`.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Records an explicitly provided node sample (marked `SampleSource::Injected`).
    pub fn record_node(&self, mut sample: NodeMetricSample) {
        sample.source = SampleSource::Injected;
        self.inner.write().nodes.insert(sample.name.clone(), sample);
    }

    /// Records a background-collected node sample unless an injected sample is present.
    pub fn record_collected_node(&self, mut sample: NodeMetricSample) {
        sample.source = SampleSource::Collected;
        let mut guard = self.inner.write();
        if guard
            .nodes
            .get(&sample.name)
            .is_some_and(|existing| existing.source == SampleSource::Injected)
        {
            return;
        }
        guard.nodes.insert(sample.name.clone(), sample);
    }

    /// Records an explicitly provided pod sample (marked `SampleSource::Injected`).
    pub fn record_pod(&self, mut sample: PodMetricSample) {
        sample.source = SampleSource::Injected;
        let key = (sample.namespace.clone(), sample.name.clone());
        self.inner.write().pods.insert(key, sample);
    }

    /// Records a background-collected pod sample unless an injected sample is present.
    pub fn record_collected_pod(&self, mut sample: PodMetricSample) {
        sample.source = SampleSource::Collected;
        let key = (sample.namespace.clone(), sample.name.clone());
        let mut guard = self.inner.write();
        if guard
            .pods
            .get(&key)
            .is_some_and(|existing| existing.source == SampleSource::Injected)
        {
            return;
        }
        guard.pods.insert(key, sample);
    }

    /// Removes a pod's metrics sample (e.g. when the pod is deleted or terminates).
    pub fn remove_pod(&self, namespace: &str, name: &str) {
        self.inner
            .write()
            .pods
            .remove(&(namespace.to_string(), name.to_string()));
    }

    /// Removes a node's metrics sample.
    pub fn remove_node(&self, name: &str) {
        self.inner.write().nodes.remove(name);
    }

    /// Looks up a single node's latest metrics sample.
    pub fn get_node(&self, name: &str) -> Option<NodeMetricSample> {
        self.inner.read().nodes.get(name).cloned()
    }

    /// Lists all node metrics samples in deterministic name order.
    pub fn list_nodes(&self) -> Vec<NodeMetricSample> {
        self.inner.read().nodes.values().cloned().collect()
    }

    /// Looks up a single pod's latest metrics sample.
    pub fn get_pod(&self, namespace: &str, name: &str) -> Option<PodMetricSample> {
        self.inner
            .read()
            .pods
            .get(&(namespace.to_string(), name.to_string()))
            .cloned()
    }

    /// Lists pod metrics samples, optionally filtered to a single namespace.
    pub fn list_pods(&self, namespace: Option<&str>) -> Vec<PodMetricSample> {
        let guard = self.inner.read();
        match namespace {
            Some(ns) => guard
                .pods
                .iter()
                .filter(|((pns, _), _)| pns == ns)
                .map(|(_, v)| v.clone())
                .collect(),
            None => guard.pods.values().cloned().collect(),
        }
    }

    /// Clears all node and pod metrics samples.
    pub fn clear(&self) {
        let mut guard = self.inner.write();
        guard.nodes.clear();
        guard.pods.clear();
    }
}

/// Formats CPU nanocores into a Kubernetes quantity string (`"0"`, `"250m"`, or `"125000000n"`).
pub fn format_cpu_quantity(nanos: u64) -> String {
    if nanos == 0 {
        return "0".to_string();
    }
    if nanos.is_multiple_of(1_000_000) {
        format!("{}m", nanos / 1_000_000)
    } else {
        format!("{nanos}n")
    }
}

/// Formats memory bytes into a Kubernetes quantity string (e.g. `"65536Ki"`).
pub fn format_memory_quantity(bytes: u64) -> String {
    if bytes == 0 {
        return "0".to_string();
    }
    let kib = bytes.div_ceil(1024);
    format!("{kib}Ki")
}

/// Parses a Kubernetes CPU quantity string into nanocores.
///
/// Supports `n` (nanocores), `u` (microcores), `m` (millicores), and decimal/integer cores.
pub fn parse_quantity_cpu_nanos(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(v) = trimmed.strip_suffix('n') {
        return v.parse::<u64>().ok();
    }
    if let Some(v) = trimmed.strip_suffix('u') {
        return v.parse::<u64>().ok().map(|n| n.saturating_mul(1_000));
    }
    if let Some(v) = trimmed.strip_suffix('m') {
        return v.parse::<u64>().ok().map(|n| n.saturating_mul(1_000_000));
    }
    let cores: f64 = trimmed.parse().ok()?;
    if !cores.is_finite() || cores < 0.0 {
        return None;
    }
    Some((cores * 1_000_000_000.0).round() as u64)
}

/// Parses a Kubernetes memory quantity string into bytes.
///
/// Supports binary suffixes (`Ki`, `Mi`, `Gi`, `Ti`), decimal suffixes (`K`, `M`, `G`, `T`, `k`),
/// and plain integer byte counts.
pub fn parse_quantity_memory_bytes(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (num_str, mult): (&str, f64) = if let Some(v) = trimmed.strip_suffix("Ti") {
        (v, (1024.0_f64).powi(4))
    } else if let Some(v) = trimmed.strip_suffix("Gi") {
        (v, (1024.0_f64).powi(3))
    } else if let Some(v) = trimmed.strip_suffix("Mi") {
        (v, (1024.0_f64).powi(2))
    } else if let Some(v) = trimmed.strip_suffix("Ki") {
        (v, 1024.0)
    } else if let Some(v) = trimmed.strip_suffix('T') {
        (v, 1e12)
    } else if let Some(v) = trimmed.strip_suffix('G') {
        (v, 1e9)
    } else if let Some(v) = trimmed.strip_suffix('M') {
        (v, 1e6)
    } else if let Some(v) = trimmed
        .strip_suffix('K')
        .or_else(|| trimmed.strip_suffix('k'))
    {
        (v, 1e3)
    } else {
        (trimmed, 1.0)
    };
    let n: f64 = num_str.parse().ok()?;
    if !n.is_finite() || n < 0.0 {
        return None;
    }
    Some((n * mult).round() as u64)
}

/// Parses `usage_usec <N>` from a Linux cgroup v2 `cpu.stat` file.
pub fn parse_cgroup_v2_cpu_stat(content: &str) -> Option<u64> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("usage_usec")
            && let Some(val) = parts.next()
            && let Ok(usec) = val.parse::<u64>()
        {
            return Some(usec);
        }
    }
    None
}

/// Parses byte count from a Linux cgroup v2 `memory.current` file.
pub fn parse_cgroup_v2_memory_current(content: &str) -> Option<u64> {
    content.trim().parse::<u64>().ok()
}

/// Computes working-set memory from cgroup v2 `memory.current` and `memory.stat`.
///
/// Mirrors kubelet/cAdvisor: `working_set = memory.current - inactive_file`.
pub fn parse_cgroup_v2_memory_stat_working_set(current_bytes: u64, stat_content: &str) -> u64 {
    for line in stat_content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("inactive_file")
            && let Some(val) = parts.next()
            && let Ok(inactive) = val.parse::<u64>()
        {
            return current_bytes.saturating_sub(inactive);
        }
    }
    current_bytes
}

/// Parses cumulative busy CPU ticks from the aggregate `cpu ` line in `/proc/stat`.
///
/// Sums `user + nice + system + irq + softirq + steal` (excluding `idle` and `iowait`).
pub fn parse_proc_stat_cpu_ticks(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let fields: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|s| s.parse::<u64>().ok())
                .collect();
            if fields.len() >= 4 {
                let user = fields[0];
                let nice = fields[1];
                let system = fields[2];
                // fields[3] is idle, fields[4] is iowait
                let irq = fields.get(5).copied().unwrap_or(0);
                let softirq = fields.get(6).copied().unwrap_or(0);
                let steal = fields.get(7).copied().unwrap_or(0);
                return Some(
                    user.saturating_add(nice)
                        .saturating_add(system)
                        .saturating_add(irq)
                        .saturating_add(softirq)
                        .saturating_add(steal),
                );
            }
        }
    }
    None
}

/// Parses used host memory in bytes from `/proc/meminfo`.
///
/// Uses `MemTotal - MemAvailable` when available, falling back to
/// `MemTotal - (MemFree + Buffers + Cached)`.
pub fn parse_proc_meminfo_used_bytes(content: &str) -> Option<u64> {
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_avail_kb: Option<u64> = None;
    let mut mem_free_kb: u64 = 0;
    let mut buffers_kb: u64 = 0;
    let mut cached_kb: u64 = 0;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(val) = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
        else {
            continue;
        };
        match key {
            "MemTotal" => mem_total_kb = Some(val),
            "MemAvailable" => mem_avail_kb = Some(val),
            "MemFree" => mem_free_kb = val,
            "Buffers" => buffers_kb = val,
            "Cached" => cached_kb = val,
            _ => {}
        }
    }

    let total_kb = mem_total_kb?;
    let avail_kb = mem_avail_kb.unwrap_or_else(|| {
        mem_free_kb
            .saturating_add(buffers_kb)
            .saturating_add(cached_kb)
    });
    Some(total_kb.saturating_sub(avail_kb).saturating_mul(1024))
}

/// Parses cumulative process CPU ticks (`utime + stime`) from `/proc/<pid>/stat`.
pub fn parse_proc_pid_stat_cpu_ticks(content: &str) -> Option<u64> {
    // Process comm field is enclosed in parentheses and may contain spaces or ')'.
    let rparen = content.rfind(')')?;
    let after = content.get(rparen + 1..)?.trim();
    let fields: Vec<&str> = after.split_whitespace().collect();
    // After ')': field 0 is state (field 3 overall), field 11 is utime (14), field 12 is stime (15).
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

/// Parses resident set size (`VmRSS`) in bytes from `/proc/<pid>/status`.
pub fn parse_proc_pid_status_rss_bytes(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:")
            && let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
        {
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
struct PrevCpuSample {
    cpu_ns: u64,
    at: Instant,
}

/// Stateful host and container metrics collector using Linux cgroup v2 and `/proc`.
///
/// Maintains previous cumulative CPU counters to compute nanocore usage rates
/// over each sampling window. On non-Linux hosts or when procfs/cgroup files
/// are unavailable, degrades cleanly to zero usage without panicking.
pub struct HostMetricsCollector {
    prev_cpu: HashMap<String, PrevCpuSample>,
    clk_tck: u64,
}

impl Default for HostMetricsCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl HostMetricsCollector {
    /// Creates a new collector, probing the system clock tick rate (`SC_CLK_TCK`).
    pub fn new() -> Self {
        #[cfg(target_os = "linux")]
        let clk_tck = {
            let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            if hz > 0 { hz as u64 } else { 100 }
        };
        #[cfg(not(target_os = "linux"))]
        let clk_tck = 100;

        Self {
            prev_cpu: HashMap::new(),
            clk_tck,
        }
    }

    fn compute_cpu_rate_nanos(&mut self, key: &str, cumulative_cpu_ns: u64, now: Instant) -> u64 {
        let rate = if let Some(prev) = self.prev_cpu.get(key) {
            let elapsed_ns = now.saturating_duration_since(prev.at).as_nanos() as u64;
            if elapsed_ns > 0 && cumulative_cpu_ns >= prev.cpu_ns {
                let delta_cpu_ns = cumulative_cpu_ns - prev.cpu_ns;
                ((delta_cpu_ns as u128).saturating_mul(1_000_000_000) / (elapsed_ns as u128)) as u64
            } else {
                0
            }
        } else {
            0
        };
        self.prev_cpu.insert(
            key.to_string(),
            PrevCpuSample {
                cpu_ns: cumulative_cpu_ns,
                at: now,
            },
        );
        rate
    }

    fn ticks_to_ns(&self, ticks: u64) -> u64 {
        ((ticks as u128).saturating_mul(1_000_000_000) / (self.clk_tck.max(1) as u128)) as u64
    }

    /// Samples a cgroup v2 directory containing `cpu.stat` and `memory.current`.
    pub fn sample_cgroup_dir(&mut self, key: &str, cgroup_dir: &Path) -> Option<ResourceUsage> {
        let cpu_raw = std::fs::read_to_string(cgroup_dir.join("cpu.stat")).ok()?;
        let cpu_usec = parse_cgroup_v2_cpu_stat(&cpu_raw)?;
        let mem_raw = std::fs::read_to_string(cgroup_dir.join("memory.current")).ok()?;
        let mem_current = parse_cgroup_v2_memory_current(&mem_raw)?;
        let memory_bytes = std::fs::read_to_string(cgroup_dir.join("memory.stat"))
            .map(|stat| parse_cgroup_v2_memory_stat_working_set(mem_current, &stat))
            .unwrap_or(mem_current);
        let cpu_nanos =
            self.compute_cpu_rate_nanos(key, cpu_usec.saturating_mul(1_000), Instant::now());
        Some(ResourceUsage {
            cpu_nanos,
            memory_bytes,
        })
    }

    /// Samples a running Linux process via `/proc/<pid>/stat` and `/proc/<pid>/status`.
    pub fn sample_pid(&mut self, key: &str, pid: u32) -> Option<ResourceUsage> {
        let stat_raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let ticks = parse_proc_pid_stat_cpu_ticks(&stat_raw)?;
        let status_raw = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let memory_bytes = parse_proc_pid_status_rss_bytes(&status_raw).unwrap_or(0);
        let cpu_nanos = self.compute_cpu_rate_nanos(key, self.ticks_to_ns(ticks), Instant::now());
        Some(ResourceUsage {
            cpu_nanos,
            memory_bytes,
        })
    }

    /// Samples host node CPU and memory usage from `/proc/stat` + `/proc/meminfo`
    /// (with cgroup v2 root fallback if inside a container).
    pub fn sample_node_host(
        &mut self,
        node_name: &str,
        timestamp: &str,
        window_seconds: u64,
    ) -> NodeMetricSample {
        let key = format!("node:{node_name}");
        let usage = self.sample_host_usage(&key);
        NodeMetricSample {
            name: node_name.to_string(),
            timestamp: timestamp.to_string(),
            window_seconds: window_seconds.max(1),
            usage,
            source: SampleSource::Collected,
        }
    }

    fn sample_host_usage(&mut self, key: &str) -> ResourceUsage {
        // Prefer cgroup v2 root when running inside a cgroup-constrained container,
        // otherwise read /proc/stat + /proc/meminfo.
        if let Ok(proc_stat) = std::fs::read_to_string("/proc/stat")
            && let Some(ticks) = parse_proc_stat_cpu_ticks(&proc_stat)
        {
            let cpu_nanos =
                self.compute_cpu_rate_nanos(key, self.ticks_to_ns(ticks), Instant::now());
            let memory_bytes = std::fs::read_to_string("/proc/meminfo")
                .ok()
                .and_then(|m| parse_proc_meminfo_used_bytes(&m))
                .unwrap_or(0);
            return ResourceUsage {
                cpu_nanos,
                memory_bytes,
            };
        }
        if let Some(cg) = self.sample_cgroup_dir(key, Path::new("/sys/fs/cgroup")) {
            return cg;
        }
        ResourceUsage::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cgroup_v2_cpu_and_memory_working_set() {
        let cpu_stat = "usage_usec 12345678
user_usec 10000000
system_usec 2345678
";
        assert_eq!(parse_cgroup_v2_cpu_stat(cpu_stat), Some(12_345_678));

        let mem_cur = "104857600
";
        let current = parse_cgroup_v2_memory_current(mem_cur).unwrap();
        assert_eq!(current, 104_857_600);

        let mem_stat = "anon 80000000
file 24857600
inactive_file 4857600
";
        assert_eq!(
            parse_cgroup_v2_memory_stat_working_set(current, mem_stat),
            100_000_000
        );
    }

    #[test]
    fn parses_proc_stat_meminfo_and_pid_files() {
        let proc_stat = "cpu  1000 50 500 9000 100 10 20 5 0 0
cpu0 500 25 250 4500 50 5 10 2 0 0
";
        assert_eq!(parse_proc_stat_cpu_ticks(proc_stat), Some(1585));

        let meminfo = "MemTotal:       16384000 kB
MemFree:         2000000 kB
MemAvailable:    8192000 kB
";
        assert_eq!(
            parse_proc_meminfo_used_bytes(meminfo),
            Some((16_384_000 - 8_192_000) * 1024)
        );

        let pid_stat = "4242 (my worker (1)) S 1 4242 4242 0 -1 4194304 100 0 0 0 350 150 0 0 20 0 1 0 1000 100000 500
";
        assert_eq!(parse_proc_pid_stat_cpu_ticks(pid_stat), Some(500));

        let pid_status = "Name:	worker
Pid:	4242
VmSize:	  120000 kB
VmRSS:	   65536 kB
";
        assert_eq!(
            parse_proc_pid_status_rss_bytes(pid_status),
            Some(65536 * 1024)
        );
    }

    #[test]
    fn quantity_format_and_parse_round_trip() {
        assert_eq!(format_cpu_quantity(0), "0");
        assert_eq!(format_cpu_quantity(250_000_000), "250m");
        assert_eq!(format_cpu_quantity(123_456_789), "123456789n");
        assert_eq!(parse_quantity_cpu_nanos("250m"), Some(250_000_000));
        assert_eq!(parse_quantity_cpu_nanos("0.5"), Some(500_000_000));
        assert_eq!(parse_quantity_cpu_nanos("125000000n"), Some(125_000_000));

        assert_eq!(format_memory_quantity(64 * 1024 * 1024), "65536Ki");
        assert_eq!(
            parse_quantity_memory_bytes("128Mi"),
            Some(128 * 1024 * 1024)
        );
        assert_eq!(
            parse_quantity_memory_bytes("2Gi"),
            Some(2 * 1024 * 1024 * 1024)
        );
    }

    #[test]
    fn sample_cgroup_dir_computes_rate_and_working_set() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("cpu.stat"),
            "usage_usec 100000
",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("memory.current"),
            "52428800
",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("memory.stat"),
            "inactive_file 2428800
",
        )
        .unwrap();

        let mut collector = HostMetricsCollector::new();
        let first = collector.sample_cgroup_dir("c1", dir.path()).unwrap();
        assert_eq!(first.cpu_nanos, 0);
        assert_eq!(first.memory_bytes, 50_000_000);

        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(
            dir.path().join("cpu.stat"),
            "usage_usec 120000
",
        )
        .unwrap();
        let second = collector.sample_cgroup_dir("c1", dir.path()).unwrap();
        assert!(second.cpu_nanos > 0, "expected positive CPU rate");
        assert_eq!(second.memory_bytes, 50_000_000);
    }

    #[test]
    fn registry_preserves_injected_samples_over_collected() {
        let reg = MetricsRegistry::new();
        reg.record_node(NodeMetricSample {
            name: "node-1".to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            window_seconds: 15,
            usage: ResourceUsage {
                cpu_nanos: 500_000_000,
                memory_bytes: 256 * 1024 * 1024,
            },
            source: SampleSource::Injected,
        });
        reg.record_collected_node(NodeMetricSample {
            name: "node-1".to_string(),
            timestamp: "2026-01-01T00:00:15Z".to_string(),
            window_seconds: 15,
            usage: ResourceUsage {
                cpu_nanos: 10_000_000,
                memory_bytes: 1024,
            },
            source: SampleSource::Collected,
        });
        let got = reg.get_node("node-1").unwrap();
        assert_eq!(got.usage.cpu_nanos, 500_000_000);
        assert_eq!(got.source, SampleSource::Injected);
    }
}

/// Parsed Linux Pressure Stall Information (PSI) line from `/proc/pressure/*`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PsiLine {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    pub total_us: u64,
}

/// Parsed `some` and optional `full` pressure lines for a single PSI resource.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PsiMetrics {
    pub some: Option<PsiLine>,
    pub full: Option<PsiLine>,
}

/// Snapshot of host-level Linux PSI across CPU, memory, and I/O.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct NodePsiSnapshot {
    pub cpu: Option<PsiMetrics>,
    pub memory: Option<PsiMetrics>,
    pub io: Option<PsiMetrics>,
}

/// Parses a single PSI line such as
/// `some avg10=0.04 avg60=0.63 avg300=2.02 total=3505111412`.
fn parse_psi_fields(rest: &str) -> Option<PsiLine> {
    let mut avg10 = None;
    let mut avg60 = None;
    let mut avg300 = None;
    let mut total_us = None;
    for token in rest.split_whitespace() {
        let Some((k, v)) = token.split_once('=') else {
            continue;
        };
        match k {
            "avg10" => avg10 = v.parse::<f64>().ok(),
            "avg60" => avg60 = v.parse::<f64>().ok(),
            "avg300" => avg300 = v.parse::<f64>().ok(),
            "total" => total_us = v.parse::<u64>().ok(),
            _ => {}
        }
    }
    Some(PsiLine {
        avg10: avg10?,
        avg60: avg60?,
        avg300: avg300?,
        total_us: total_us?,
    })
}

/// Parses `/proc/pressure/{cpu,memory,io}` or cgroup v2 `*.pressure` file contents.
pub fn parse_psi(content: &str) -> PsiMetrics {
    let mut out = PsiMetrics::default();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("some ") {
            out.some = parse_psi_fields(rest);
        } else if let Some(rest) = trimmed.strip_prefix("full ") {
            out.full = parse_psi_fields(rest);
        }
    }
    out
}

/// Probes whether Linux PSI (`/proc/pressure/cpu`) is readable on this host.
pub fn probe_psi_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/pressure/cpu")
            .ok()
            .is_some_and(|s| parse_psi(&s).some.is_some())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Samples host-level Linux PSI from `/proc/pressure/{cpu,memory,io}`.
/// Degrades cleanly to `None` per resource when unavailable.
pub fn sample_node_psi() -> NodePsiSnapshot {
    #[cfg(target_os = "linux")]
    {
        let read_one = |p: &str| {
            std::fs::read_to_string(p).ok().and_then(|s| {
                let parsed = parse_psi(&s);
                if parsed.some.is_some() || parsed.full.is_some() {
                    Some(parsed)
                } else {
                    None
                }
            })
        };
        NodePsiSnapshot {
            cpu: read_one("/proc/pressure/cpu"),
            memory: read_one("/proc/pressure/memory"),
            io: read_one("/proc/pressure/io"),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        NodePsiSnapshot::default()
    }
}

/// Detailed counters parsed from Linux cgroup v2 `cpu.stat`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupCpuStat {
    pub usage_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

/// Parses `usage_usec`, `nr_periods`, `nr_throttled`, and `throttled_usec`
/// from a cgroup v2 `cpu.stat` file.
pub fn parse_cgroup_v2_cpu_stat_details(content: &str) -> CgroupCpuStat {
    let mut out = CgroupCpuStat::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "usage_usec" => out.usage_usec = val,
            "nr_periods" => out.nr_periods = val,
            "nr_throttled" => out.nr_throttled = val,
            "throttled_usec" => out.throttled_usec = val,
            _ => {}
        }
    }
    out
}

/// Counters parsed from Linux cgroup v2 `memory.events`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupMemoryEvents {
    pub low: u64,
    pub high: u64,
    pub max: u64,
    pub oom: u64,
    pub oom_kill: u64,
}

/// Parses `low`, `high`, `max`, `oom`, and `oom_kill` from cgroup v2 `memory.events`.
pub fn parse_cgroup_v2_memory_events(content: &str) -> CgroupMemoryEvents {
    let mut out = CgroupMemoryEvents::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "low" => out.low = val,
            "high" => out.high = val,
            "max" => out.max = val,
            "oom" => out.oom = val,
            "oom_kill" => out.oom_kill = val,
            _ => {}
        }
    }
    out
}

/// Aggregated (low-cardinality) read/write bytes across all block devices in cgroup v2 `io.stat`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupIoStat {
    pub rbytes: u64,
    pub wbytes: u64,
}

/// Parses cgroup v2 `io.stat`, summing `rbytes` and `wbytes` across all devices
/// to maintain strict low-cardinality Prometheus metrics.
pub fn parse_cgroup_v2_io_stat(content: &str) -> CgroupIoStat {
    let mut out = CgroupIoStat::default();
    for line in content.lines() {
        for token in line.split_whitespace().skip(1) {
            let Some((k, v)) = token.split_once('=') else {
                continue;
            };
            let Ok(val) = v.parse::<u64>() else {
                continue;
            };
            match k {
                "rbytes" => out.rbytes = out.rbytes.saturating_add(val),
                "wbytes" => out.wbytes = out.wbytes.saturating_add(val),
                _ => {}
            }
        }
    }
    out
}

/// Snapshot of cgroup v2 CPU throttling, memory events/bytes, and aggregated I/O bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupDetailSnapshot {
    pub cpu_stat: CgroupCpuStat,
    pub memory_events: CgroupMemoryEvents,
    pub memory_current_bytes: u64,
    pub memory_working_set_bytes: u64,
    pub io_stat: CgroupIoStat,
}

/// Samples detailed cgroup v2 counters from `cgroup_dir`, degrading cleanly on missing files.
pub fn sample_cgroup_v2_details(cgroup_dir: &Path) -> CgroupDetailSnapshot {
    let cpu_stat = std::fs::read_to_string(cgroup_dir.join("cpu.stat"))
        .map(|s| parse_cgroup_v2_cpu_stat_details(&s))
        .unwrap_or_default();
    let memory_events = std::fs::read_to_string(cgroup_dir.join("memory.events"))
        .map(|s| parse_cgroup_v2_memory_events(&s))
        .unwrap_or_default();
    let memory_current_bytes = std::fs::read_to_string(cgroup_dir.join("memory.current"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let memory_working_set_bytes = std::fs::read_to_string(cgroup_dir.join("memory.stat"))
        .map(|s| parse_cgroup_v2_memory_stat_working_set(memory_current_bytes, &s))
        .unwrap_or(memory_current_bytes);
    let io_stat = std::fs::read_to_string(cgroup_dir.join("io.stat"))
        .map(|s| parse_cgroup_v2_io_stat(&s))
        .unwrap_or_default();

    CgroupDetailSnapshot {
        cpu_stat,
        memory_events,
        memory_current_bytes,
        memory_working_set_bytes,
        io_stat,
    }
}

/// Resident memory and open file descriptor count for the current process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessSelfMetrics {
    pub resident_memory_bytes: u64,
    pub open_fds: u64,
}

/// Samples current process RSS (`/proc/self/status` `VmRSS`) and open FD count (`/proc/self/fd`).
pub fn sample_process_self_metrics() -> ProcessSelfMetrics {
    #[cfg(target_os = "linux")]
    {
        let resident_memory_bytes = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| parse_proc_pid_status_rss_bytes(&s))
            .unwrap_or(0);
        let open_fds = std::fs::read_dir("/proc/self/fd")
            .map(|rd| rd.count() as u64)
            .unwrap_or(0);
        ProcessSelfMetrics {
            resident_memory_bytes,
            open_fds,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        ProcessSelfMetrics::default()
    }
}

#[derive(Debug, Clone, Copy)]
struct AgentKernelProbeCache {
    psi: bool,
    cgroups_v2: bool,
    overlayfs: bool,
    overlayfs_metacopy: bool,
    erofs: bool,
    fsverity: bool,
    composefs: bool,
    pidfd: bool,
    landlock_abi: u32,
    seccomp: bool,
    tcp_fastopen: bool,
    splice: bool,
}

static AGENT_KERNEL_PROBES: std::sync::OnceLock<AgentKernelProbeCache> = std::sync::OnceLock::new();

fn cached_agent_kernel_probes() -> AgentKernelProbeCache {
    *AGENT_KERNEL_PROBES.get_or_init(|| {
        let rt = crate::runtime::RuntimeCapabilities::probe();
        let cfs = crate::composefs::probe_composefs_capabilities(None);
        AgentKernelProbeCache {
            psi: probe_psi_available(),
            cgroups_v2: rt.cgroups_v2_mounted,
            overlayfs: rt.overlayfs_supported,
            overlayfs_metacopy: cfs.overlayfs_metacopy,
            erofs: cfs.erofs_supported,
            fsverity: cfs.fsverity_supported,
            composefs: cfs.composefs_mount_ready,
            pidfd: crate::runtime::probe_pidfd_supported(),
            landlock_abi: tachyk_api::kernel_tune::probe_landlock_abi_version(),
            seccomp: tachyk_api::probe_seccomp_available(),
            tcp_fastopen: tachyk_api::probe_tcp_fastopen_available(),
            splice: tachyk_net::probe_splice_available(),
        }
    })
}

/// Renders low-cardinality Prometheus text exposition (`0.0.4`) for `tachyk-agent`.
pub use tachyk_api::kernel_tune::{
    is_agent_landlock_enforced, is_serve_landlock_enforced, landlock_workload_enforcement_totals,
    probe_landlock_abi_version, probe_tcp_fastopen_available,
};
pub use tachyk_api::seccomp::{
    is_agent_seccomp_enforced, is_serve_seccomp_enforced, probe_seccomp_available,
};

pub fn render_agent_prometheus(registry: &MetricsRegistry, cgroup_dir: Option<&Path>) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(2048);
    let probes = cached_agent_kernel_probes();
    let self_metrics = sample_process_self_metrics();
    let psi = sample_node_psi();

    out.push_str("# HELP tachyk_kernel_feature_enabled Runtime-probed Linux kernel feature availability (1=enabled, 0=disabled).
");
    out.push_str(
        "# TYPE tachyk_kernel_feature_enabled gauge
",
    );
    let features = [
        ("psi", probes.psi),
        ("cgroups_v2", probes.cgroups_v2),
        ("overlayfs", probes.overlayfs),
        ("overlayfs_metacopy", probes.overlayfs_metacopy),
        ("erofs", probes.erofs),
        ("fsverity", probes.fsverity),
        ("composefs", probes.composefs),
        ("pidfd", probes.pidfd),
        ("landlock", probes.landlock_abi > 0),
        ("seccomp", probes.seccomp),
        ("tcp_fastopen", probes.tcp_fastopen),
        ("splice", probes.splice),
        ("idmap", crate::idmap::probe_idmapped_mounts_available()),
    ];
    for (name, enabled) in features {
        let v = u8::from(enabled);
        let _ = writeln!(
            out,
            "tachyk_kernel_feature_enabled{{feature=\"{name}\"}} {v}"
        );
    }

    out.push_str(
        "# HELP tachyk_landlock_abi_version Linux Landlock LSM ABI version (0 when unavailable).
",
    );
    out.push_str(
        "# TYPE tachyk_landlock_abi_version gauge
",
    );
    let _ = writeln!(out, "tachyk_landlock_abi_version {}", probes.landlock_abi);
    out.push_str("# HELP tachyk_landlock_enforced Whether Linux Landlock self-sandboxing is actively enforced (1=enforced, 0=disabled).\n");
    out.push_str("# TYPE tachyk_landlock_enforced gauge\n");
    let _ = writeln!(
        out,
        "tachyk_landlock_enforced{{component=\"agent\"}} {}",
        u8::from(tachyk_api::is_agent_landlock_enforced())
    );
    out.push_str("# HELP tachyk_seccomp_enforced Whether Linux Seccomp-BPF syscall filtering is actively enforced (1=enforced, 0=disabled).\n");
    out.push_str("# TYPE tachyk_seccomp_enforced gauge\n");
    let _ = writeln!(
        out,
        "tachyk_seccomp_enforced{{component=\"agent\"}} {}",
        u8::from(tachyk_api::is_agent_seccomp_enforced())
    );
    let (ll_ok, ll_fb) = tachyk_api::landlock_workload_enforcement_totals();
    out.push_str("# HELP tachyk_landlock_enforcements_total Cumulative per-workload Landlock LSM confinement operations by outcome.\n");
    out.push_str("# TYPE tachyk_landlock_enforcements_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_landlock_enforcements_total{{result=\"enforced\"}} {ll_ok}"
    );
    let _ = writeln!(
        out,
        "tachyk_landlock_enforcements_total{{result=\"fallback\"}} {ll_fb}"
    );
    let (cg_ok, cg_fb) = crate::cgroup::cgroup_enforcement_totals();
    out.push_str("# HELP tachyk_cgroup_enforcements_total Cumulative cgroup v2 resource limit enforcement operations by outcome.\n");
    out.push_str("# TYPE tachyk_cgroup_enforcements_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_cgroup_enforcements_total{{result=\"enforced\"}} {cg_ok}"
    );
    let _ = writeln!(
        out,
        "tachyk_cgroup_enforcements_total{{result=\"fallback\"}} {cg_fb}"
    );
    let (idmap_ok, idmap_chown) = crate::idmap::volume_idmap_metrics();
    out.push_str("# HELP tachyk_volume_idmap_total Cumulative volume fsGroup ownership operations by method.\n");
    out.push_str("# TYPE tachyk_volume_idmap_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_volume_idmap_total{{result=\"idmap\"}} {idmap_ok}"
    );
    let _ = writeln!(
        out,
        "tachyk_volume_idmap_total{{result=\"chown\"}} {idmap_chown}"
    );

    let img_m = crate::composefs::image_store_metrics_snapshot();
    out.push_str("# HELP tachyk_image_store_objects_ingested_total Total unique content-addressed SHA-256 backing objects stored.\n");
    out.push_str("# TYPE tachyk_image_store_objects_ingested_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_image_store_objects_ingested_total {}",
        img_m.objects_ingested_total
    );
    out.push_str("# HELP tachyk_image_store_dedup_hits_total Total backing file ingestions satisfied via content-addressed deduplication.\n");
    out.push_str("# TYPE tachyk_image_store_dedup_hits_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_image_store_dedup_hits_total {}",
        img_m.dedup_hits_total
    );
    out.push_str("# HELP tachyk_image_store_dedup_saved_bytes_total Cumulative bytes saved by SHA-256 backing file deduplication.\n");
    out.push_str("# TYPE tachyk_image_store_dedup_saved_bytes_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_image_store_dedup_saved_bytes_total {}",
        img_m.dedup_saved_bytes_total
    );
    out.push_str("# HELP tachyk_image_store_fsverity_files_total Cumulative backing files processed for Linux fs-verity verification.\n");
    out.push_str("# TYPE tachyk_image_store_fsverity_files_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_image_store_fsverity_files_total{{result=\"verified\"}} {}",
        img_m.fsverity_verified_files_total
    );
    let _ = writeln!(
        out,
        "tachyk_image_store_fsverity_files_total{{result=\"fallback\"}} {}",
        img_m.fsverity_fallback_files_total
    );
    out.push_str("# HELP tachyk_image_store_mounts_total Cumulative per-pod rootfs mount outcomes by image store backend.\n");
    out.push_str("# TYPE tachyk_image_store_mounts_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_image_store_mounts_total{{backend=\"composefs\",result=\"mounted\"}} {}",
        img_m.composefs_mounts_ok_total
    );
    let _ = writeln!(
        out,
        "tachyk_image_store_mounts_total{{backend=\"composefs\",result=\"fallback\"}} {}",
        img_m.composefs_mounts_fallback_total
    );
    let _ = writeln!(
        out,
        "tachyk_image_store_mounts_total{{backend=\"overlayfs\",result=\"mounted\"}} {}",
        img_m.overlayfs_mounts_ok_total
    );
    let _ = writeln!(
        out,
        "tachyk_image_store_mounts_total{{backend=\"overlayfs\",result=\"fallback\"}} {}",
        img_m.overlayfs_mounts_fallback_total
    );

    out.push_str(
        "# HELP tachyk_process_resident_memory_bytes Resident memory size (VmRSS) in bytes.
",
    );
    out.push_str(
        "# TYPE tachyk_process_resident_memory_bytes gauge
",
    );
    let _ = writeln!(
        out,
        "tachyk_process_resident_memory_bytes {}",
        self_metrics.resident_memory_bytes
    );

    out.push_str(
        "# HELP tachyk_process_open_fds Number of open file descriptors.
",
    );
    out.push_str(
        "# TYPE tachyk_process_open_fds gauge
",
    );
    let _ = writeln!(out, "tachyk_process_open_fds {}", self_metrics.open_fds);

    out.push_str(
        "# HELP tachyk_pidfd_exits_total Total process exits observed via pidfd_open.
",
    );
    out.push_str(
        "# TYPE tachyk_pidfd_exits_total counter
",
    );
    let _ = writeln!(
        out,
        "tachyk_pidfd_exits_total {}",
        crate::runtime::pidfd_exits_total()
    );

    let psi_entries = [("cpu", psi.cpu), ("memory", psi.memory), ("io", psi.io)];
    for (res, maybe_psi) in psi_entries {
        if let Some(m) = maybe_psi {
            if let Some(some) = m.some {
                let _ = writeln!(
                    out,
                    "# HELP tachyk_node_pressure_{res}_some_avg10 Linux PSI {res} some 10-second average (%)."
                );
                let _ = writeln!(out, "# TYPE tachyk_node_pressure_{res}_some_avg10 gauge");
                let _ = writeln!(
                    out,
                    "tachyk_node_pressure_{res}_some_avg10 {:.4}",
                    some.avg10
                );
                let _ = writeln!(
                    out,
                    "# TYPE tachyk_node_pressure_{res}_some_total_usec counter"
                );
                let _ = writeln!(
                    out,
                    "tachyk_node_pressure_{res}_some_total_usec {}",
                    some.total_us
                );
            }
            if let Some(full) = m.full {
                let _ = writeln!(
                    out,
                    "# HELP tachyk_node_pressure_{res}_full_avg10 Linux PSI {res} full 10-second average (%)."
                );
                let _ = writeln!(out, "# TYPE tachyk_node_pressure_{res}_full_avg10 gauge");
                let _ = writeln!(
                    out,
                    "tachyk_node_pressure_{res}_full_avg10 {:.4}",
                    full.avg10
                );
                let _ = writeln!(
                    out,
                    "# TYPE tachyk_node_pressure_{res}_full_total_usec counter"
                );
                let _ = writeln!(
                    out,
                    "tachyk_node_pressure_{res}_full_total_usec {}",
                    full.total_us
                );
            }
        }
    }

    if let Some(dir) = cgroup_dir {
        let cg = sample_cgroup_v2_details(dir);
        let throttled_secs = cg.cpu_stat.throttled_usec as f64 / 1_000_000.0;
        out.push_str("# HELP tachyk_cgroup_cpu_throttled_seconds_total Cumulative cgroup v2 CPU throttled time in seconds.
");
        out.push_str(
            "# TYPE tachyk_cgroup_cpu_throttled_seconds_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_cgroup_cpu_throttled_seconds_total {throttled_secs:.6}"
        );
        out.push_str(
            "# HELP tachyk_cgroup_cpu_periods_total Total cgroup v2 CPU enforcement periods.
",
        );
        out.push_str(
            "# TYPE tachyk_cgroup_cpu_periods_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_cgroup_cpu_periods_total {}",
            cg.cpu_stat.nr_periods
        );
        out.push_str(
            "# HELP tachyk_cgroup_cpu_throttled_periods_total Throttled cgroup v2 CPU periods.
",
        );
        out.push_str(
            "# TYPE tachyk_cgroup_cpu_throttled_periods_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_cgroup_cpu_throttled_periods_total {}",
            cg.cpu_stat.nr_throttled
        );

        out.push_str(
            "# HELP tachyk_cgroup_memory_events_total Cumulative cgroup v2 memory.events counts.
",
        );
        out.push_str(
            "# TYPE tachyk_cgroup_memory_events_total counter
",
        );
        for (ev, val) in [
            ("low", cg.memory_events.low),
            ("high", cg.memory_events.high),
            ("max", cg.memory_events.max),
            ("oom", cg.memory_events.oom),
            ("oom_kill", cg.memory_events.oom_kill),
        ] {
            let _ = writeln!(
                out,
                "tachyk_cgroup_memory_events_total{{event=\"{ev}\"}} {val}"
            );
        }

        out.push_str(
            "# HELP tachyk_cgroup_memory_bytes Cgroup v2 memory usage in bytes.
",
        );
        out.push_str(
            "# TYPE tachyk_cgroup_memory_bytes gauge
",
        );
        let _ = writeln!(
            out,
            "tachyk_cgroup_memory_bytes{{kind=\"current\"}} {}",
            cg.memory_current_bytes
        );
        let _ = writeln!(
            out,
            "tachyk_cgroup_memory_bytes{{kind=\"working_set\"}} {}",
            cg.memory_working_set_bytes
        );

        out.push_str("# HELP tachyk_cgroup_io_bytes_total Aggregated cgroup v2 block I/O bytes across devices.
");
        out.push_str(
            "# TYPE tachyk_cgroup_io_bytes_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_cgroup_io_bytes_total{{op=\"read\"}} {}",
            cg.io_stat.rbytes
        );
        let _ = writeln!(
            out,
            "tachyk_cgroup_io_bytes_total{{op=\"write\"}} {}",
            cg.io_stat.wbytes
        );
    }

    let tracked_nodes = registry.list_nodes().len();
    let tracked_pods = registry.list_pods(None).len();
    out.push_str(
        "# HELP tachyk_agent_tracked_nodes Number of nodes tracked in the agent metrics registry.
",
    );
    out.push_str(
        "# TYPE tachyk_agent_tracked_nodes gauge
",
    );
    let _ = writeln!(out, "tachyk_agent_tracked_nodes {tracked_nodes}");
    out.push_str(
        "# HELP tachyk_agent_tracked_pods Number of pods tracked in the agent metrics registry.
",
    );
    out.push_str(
        "# TYPE tachyk_agent_tracked_pods gauge
",
    );
    let _ = writeln!(out, "tachyk_agent_tracked_pods {tracked_pods}");

    out
}

/// Lightweight built-in HTTP/1.1 `/metrics` and `/healthz` server for `tachyk-agent`.
pub struct AgentMetricsServer {
    listener: tokio::net::TcpListener,
    local_addr: std::net::SocketAddr,
    registry: Arc<MetricsRegistry>,
    cgroup_dir: Option<std::path::PathBuf>,
}

impl AgentMetricsServer {
    /// Binds an agent Prometheus `/metrics` HTTP listener on `addr`.
    pub async fn bind(
        addr: std::net::SocketAddr,
        registry: Arc<MetricsRegistry>,
        cgroup_dir: Option<std::path::PathBuf>,
    ) -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            registry,
            cgroup_dir,
        })
    }

    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }

    /// Serves `GET /metrics` and `GET /healthz` until `shutdown` resolves.
    pub async fn serve<F>(self, shutdown: F) -> std::io::Result<()>
    where
        F: std::future::Future<Output = ()>,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break,
                res = self.listener.accept() => {
                    let Ok((mut sock, _)) = res else {
                        continue;
                    };
                    let reg = Arc::clone(&self.registry);
                    let cg = self.cgroup_dir.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let Ok(Ok(n)) = tokio::time::timeout(
                            std::time::Duration::from_secs(2),
                            sock.read(&mut buf),
                        )
                        .await
                        else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        let req_line = std::str::from_utf8(&buf[..n])
                            .unwrap_or("")
                            .lines()
                            .next()
                            .unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");

                        let (status, content_type, body) = match (method, path) {
                            ("GET", "/metrics") => (
                                "200 OK",
                                "text/plain; version=0.0.4; charset=utf-8",
                                render_agent_prometheus(&reg, cg.as_deref()),
                            ),
                            ("GET", "/healthz") => (
                                "200 OK",
                                "text/plain; charset=utf-8",
                                "ok\n".to_string(),
                            ),
                            _ => (
                                "404 Not Found",
                                "text/plain; charset=utf-8",
                                "not found\n".to_string(),
                            ),
                        };

                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod kernel_telemetry_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parses_psi_cpu_memory_and_io_fixtures() {
        let cpu_fixture = "some avg10=0.04 avg60=0.63 avg300=2.02 total=3505111412\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        let cpu = parse_psi(cpu_fixture);
        let some = cpu.some.unwrap();
        assert!((some.avg10 - 0.04).abs() < 1e-6);
        assert!((some.avg60 - 0.63).abs() < 1e-6);
        assert!((some.avg300 - 2.02).abs() < 1e-6);
        assert_eq!(some.total_us, 3_505_111_412);
        let full = cpu.full.unwrap();
        assert_eq!(full.total_us, 0);

        let partial = parse_psi("some avg10=1.25 avg60=0.50 avg300=0.10 total=42000\n");
        assert!(partial.some.is_some());
        assert!(partial.full.is_none());
    }

    #[test]
    fn parses_cgroup_v2_cpu_stat_memory_events_and_io_stat_fixtures() {
        let cpu_stat = parse_cgroup_v2_cpu_stat_details(
            "usage_usec 987654\nuser_usec 600000\nsystem_usec 387654\nnr_periods 1200\nnr_throttled 45\nthrottled_usec 250000\n",
        );
        assert_eq!(cpu_stat.usage_usec, 987_654);
        assert_eq!(cpu_stat.nr_periods, 1200);
        assert_eq!(cpu_stat.nr_throttled, 45);
        assert_eq!(cpu_stat.throttled_usec, 250_000);

        let mem_ev = parse_cgroup_v2_memory_events(
            "low 1\nhigh 2\nmax 3\noom 4\noom_kill 5\noom_group_kill 0\n",
        );
        assert_eq!(
            mem_ev,
            CgroupMemoryEvents {
                low: 1,
                high: 2,
                max: 3,
                oom: 4,
                oom_kill: 5,
            }
        );

        let io_stat = parse_cgroup_v2_io_stat(
            "259:0 rbytes=1048576 wbytes=2097152 rios=10 wios=20 dbytes=0 dios=0\n8:0 rbytes=512 wbytes=1024 rios=1 wios=2\n",
        );
        assert_eq!(io_stat.rbytes, 1_048_576 + 512);
        assert_eq!(io_stat.wbytes, 2_097_152 + 1024);
    }

    #[test]
    fn sample_process_self_metrics_reports_rss_and_fds_on_linux() {
        let m = sample_process_self_metrics();
        #[cfg(target_os = "linux")]
        {
            assert!(m.resident_memory_bytes > 0);
            assert!(m.open_fds > 0);
        }
    }

    #[tokio::test]
    async fn agent_metrics_http_server_serves_prometheus_exposition() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("cpu.stat"),
            "usage_usec 500000\nnr_periods 100\nnr_throttled 7\nthrottled_usec 350000\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("memory.events"),
            "low 0\nhigh 3\nmax 2\noom 1\noom_kill 1\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("memory.current"), "67108864\n").unwrap();
        std::fs::write(dir.path().join("memory.stat"), "inactive_file 4194304\n").unwrap();
        std::fs::write(
            dir.path().join("io.stat"),
            "259:0 rbytes=4096 wbytes=8192 rios=2 wios=4\n",
        )
        .unwrap();

        let reg = MetricsRegistry::new();
        let srv = AgentMetricsServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&reg),
            Some(dir.path().to_path_buf()),
        )
        .await
        .unwrap();
        let addr = srv.local_addr();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = srv
                .serve(async {
                    let _ = rx.await;
                })
                .await;
        });

        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        sock.read_to_string(&mut resp).await.unwrap();

        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("text/plain; version=0.0.4"));
        assert!(resp.contains("tachyk_kernel_feature_enabled{feature=\"splice\"}"));
        assert!(resp.contains("tachyk_landlock_abi_version "));
        assert!(resp.contains("tachyk_process_resident_memory_bytes "));
        assert!(resp.contains("tachyk_process_open_fds "));
        assert!(resp.contains("tachyk_cgroup_cpu_throttled_seconds_total 0.350000"));
        assert!(resp.contains("tachyk_cgroup_cpu_periods_total 100"));
        assert!(resp.contains("tachyk_cgroup_memory_events_total{event=\"oom_kill\"} 1"));
        assert!(resp.contains("tachyk_cgroup_memory_bytes{kind=\"current\"} 67108864"));
        assert!(resp.contains("tachyk_cgroup_memory_bytes{kind=\"working_set\"} 62914560"));
        assert!(resp.contains("tachyk_cgroup_io_bytes_total{op=\"read\"} 4096"));
        assert!(resp.contains("tachyk_cgroup_io_bytes_total{op=\"write\"} 8192"));
        assert!(resp.contains("tachyk_pidfd_exits_total "));

        let _ = tx.send(());
        let _ = handle.await;
    }
}
