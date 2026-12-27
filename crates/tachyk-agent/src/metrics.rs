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
