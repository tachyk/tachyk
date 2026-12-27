//! Pure-Rust Linux cgroup v2 resource enforcement and live usage reader.
//!
//! Writes `memory.high`, `memory.max`, `cpu.max`, and `pids.max` directly
//! to a cgroup v2 directory without external helpers, and reads live
//! `memory.current`, `cpu.stat`, and `pids.current` counters. When running
//! unprivileged or without writable cgroupfs, degrades cleanly to a recorded
//! fallback without panicking.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static CGROUP_ENFORCEMENTS_SUCCEEDED: AtomicU64 = AtomicU64::new(0);
static CGROUP_ENFORCEMENTS_FALLBACK: AtomicU64 = AtomicU64::new(0);

/// Returns `(enforced_total, fallback_total)` counters for Prometheus exposition.
pub fn cgroup_enforcement_totals() -> (u64, u64) {
    (
        CGROUP_ENFORCEMENTS_SUCCEEDED.load(Ordering::Relaxed),
        CGROUP_ENFORCEMENTS_FALLBACK.load(Ordering::Relaxed),
    )
}

/// Desired cgroup v2 resource limits for a pod or container.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupLimits {
    /// Soft memory throttling threshold (`memory.high`) in bytes.
    pub memory_high_bytes: Option<u64>,
    /// Hard memory OOM ceiling (`memory.max`) in bytes.
    pub memory_max_bytes: Option<u64>,
    /// CPU CFS quota in microseconds per `cpu_period_us` (`cpu.max`).
    pub cpu_quota_us: Option<u64>,
    /// CPU CFS period in microseconds (defaults to 100_000 = 100 ms).
    pub cpu_period_us: u64,
    /// Maximum number of processes/threads (`pids.max`).
    pub pids_max: Option<u64>,
}

impl CgroupLimits {
    pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;

    /// Converts Kubernetes-style resource limits (CPU millicores, memory bytes, max PIDs)
    /// into cgroup v2 controller values. Sets `memory.high` to 85% of `memory.max`
    /// so the kernel reclaims/throttles smoothly before triggering an OOM kill.
    pub fn from_k8s_resources(
        cpu_millis: Option<u64>,
        memory_max_bytes: Option<u64>,
        pids_max: Option<u64>,
    ) -> Self {
        let cpu_period_us = Self::DEFAULT_CPU_PERIOD_US;
        let cpu_quota_us = cpu_millis.map(|m| {
            let raw = m.saturating_mul(cpu_period_us) / 1_000;
            raw.max(1_000)
        });
        let memory_high_bytes = memory_max_bytes.map(|max_b| (max_b.saturating_mul(85)) / 100);
        Self {
            memory_high_bytes,
            memory_max_bytes,
            cpu_quota_us,
            cpu_period_us,
            pids_max,
        }
    }

    /// Formats the `cpu.max` control file payload (`"<quota> <period>"` or `"max <period>"`).
    pub fn format_cpu_max(&self) -> String {
        let period = if self.cpu_period_us == 0 {
            Self::DEFAULT_CPU_PERIOD_US
        } else {
            self.cpu_period_us
        };
        match self.cpu_quota_us {
            Some(quota) => format!("{quota} {period}\n"),
            None => format!("max {period}\n"),
        }
    }
}

/// Live cgroup v2 usage and active limits snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupUsage {
    pub memory_current_bytes: u64,
    pub memory_high_bytes: Option<u64>,
    pub memory_max_bytes: Option<u64>,
    pub cpu_usage_usec: u64,
    pub cpu_throttled_usec: u64,
    pub cpu_nr_throttled: u64,
    pub pids_current: u64,
    pub pids_max: Option<u64>,
}

/// Result of attempting to enforce cgroup v2 limits on a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupEnforcementReport {
    pub cgroup_dir: PathBuf,
    pub enforced: bool,
    pub applied_controllers: Vec<&'static str>,
    pub fallback_reason: Option<String>,
}

/// Pure-Rust cgroup v2 controller writer and live reader.
pub struct CgroupV2Manager;

impl CgroupV2Manager {
    /// Applies `limits` to `cgroup_dir`, writing `memory.high`, `memory.max`,
    /// `cpu.max`, and `pids.max`. Degrades cleanly on permission or missing-file errors.
    pub fn apply_limits(cgroup_dir: &Path, limits: &CgroupLimits) -> CgroupEnforcementReport {
        let mut applied = Vec::new();
        let mut first_error: Option<String> = None;

        if let Some(high) = limits.memory_high_bytes {
            match std::fs::write(cgroup_dir.join("memory.high"), format!("{high}\n")) {
                Ok(()) => applied.push("memory.high"),
                Err(e) => {
                    let _ = first_error.get_or_insert_with(|| format!("memory.high: {e}"));
                }
            }
        }

        if let Some(max_b) = limits.memory_max_bytes {
            match std::fs::write(cgroup_dir.join("memory.max"), format!("{max_b}\n")) {
                Ok(()) => applied.push("memory.max"),
                Err(e) => {
                    let _ = first_error.get_or_insert_with(|| format!("memory.max: {e}"));
                }
            }
        }

        if limits.cpu_quota_us.is_some() {
            match std::fs::write(cgroup_dir.join("cpu.max"), limits.format_cpu_max()) {
                Ok(()) => applied.push("cpu.max"),
                Err(e) => {
                    let _ = first_error.get_or_insert_with(|| format!("cpu.max: {e}"));
                }
            }
        }

        if let Some(pids) = limits.pids_max {
            match std::fs::write(cgroup_dir.join("pids.max"), format!("{pids}\n")) {
                Ok(()) => applied.push("pids.max"),
                Err(e) => {
                    let _ = first_error.get_or_insert_with(|| format!("pids.max: {e}"));
                }
            }
        }

        let enforced = !applied.is_empty() && first_error.is_none();
        if enforced {
            CGROUP_ENFORCEMENTS_SUCCEEDED.fetch_add(1, Ordering::Relaxed);
        } else {
            CGROUP_ENFORCEMENTS_FALLBACK.fetch_add(1, Ordering::Relaxed);
        }

        CgroupEnforcementReport {
            cgroup_dir: cgroup_dir.to_path_buf(),
            enforced,
            applied_controllers: applied,
            fallback_reason: first_error,
        }
    }

    /// Creates `<root>/<namespace>/<pod_name>` (sanitized against path traversal)
    /// and applies `limits`, falling back cleanly when unprivileged.
    pub fn ensure_pod_cgroup(
        root: &Path,
        namespace: &str,
        pod_name: &str,
        limits: &CgroupLimits,
    ) -> CgroupEnforcementReport {
        let ns = sanitize_segment(namespace);
        let pod = sanitize_segment(pod_name);
        let dir = root.join(ns).join(pod);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            CGROUP_ENFORCEMENTS_FALLBACK.fetch_add(1, Ordering::Relaxed);
            return CgroupEnforcementReport {
                cgroup_dir: dir,
                enforced: false,
                applied_controllers: Vec::new(),
                fallback_reason: Some(format!("create_dir_all: {e}")),
            };
        }
        Self::apply_limits(&dir, limits)
    }

    /// Default root directory under cgroupfs for tachyk pod cgroups.
    pub fn default_cgroup_root() -> PathBuf {
        PathBuf::from("/sys/fs/cgroup/tachyk")
    }

    /// Best-effort removes an empty pod cgroup directory after its workload exits.
    /// Uses `remove_dir` (safe on cgroupfs; ignores missing/busy/permission errors).
    pub fn remove_pod_cgroup(cgroup_dir: &Path) {
        let _ = std::fs::remove_dir(cgroup_dir);
    }

    /// Moves a running process `pid` into `cgroup_dir` by writing to `cgroup.procs`.
    pub fn attach_pid(cgroup_dir: &Path, pid: u32) -> io::Result<()> {
        std::fs::write(cgroup_dir.join("cgroup.procs"), format!("{pid}\n"))
    }

    /// Reads live `memory.current`, `memory.high`, `memory.max`, `cpu.stat`,
    /// `pids.current`, and `pids.max` from `cgroup_dir`. Missing files degrade to 0/None.
    pub fn read_usage(cgroup_dir: &Path) -> CgroupUsage {
        let memory_current_bytes = read_u64_file(&cgroup_dir.join("memory.current")).unwrap_or(0);
        let memory_high_bytes = read_limit_file(&cgroup_dir.join("memory.high"));
        let memory_max_bytes = read_limit_file(&cgroup_dir.join("memory.max"));
        let pids_current = read_u64_file(&cgroup_dir.join("pids.current")).unwrap_or(0);
        let pids_max = read_limit_file(&cgroup_dir.join("pids.max"));

        let (cpu_usage_usec, cpu_throttled_usec, cpu_nr_throttled) =
            std::fs::read_to_string(cgroup_dir.join("cpu.stat"))
                .map(|s| parse_cpu_stat(&s))
                .unwrap_or((0, 0, 0));

        CgroupUsage {
            memory_current_bytes,
            memory_high_bytes,
            memory_max_bytes,
            cpu_usage_usec,
            cpu_throttled_usec,
            cpu_nr_throttled,
            pids_current,
            pids_max,
        }
    }

    /// Resolves the current process cgroup v2 directory from `/proc/self/cgroup`.
    pub fn current_process_cgroup_dir() -> Option<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            let content = std::fs::read_to_string("/proc/self/cgroup").ok()?;
            for line in content.lines() {
                if let Some(rel) = line.strip_prefix("0::") {
                    let trimmed = rel.trim().trim_start_matches('/');
                    let path = if trimmed.is_empty() {
                        PathBuf::from("/sys/fs/cgroup")
                    } else {
                        PathBuf::from("/sys/fs/cgroup").join(trimmed)
                    };
                    if path.exists() {
                        return Some(path);
                    }
                }
            }
            None
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }
}

fn sanitize_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "default".to_string()
    } else {
        cleaned
    }
}

fn read_u64_file(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

fn read_limit_file(path: &Path) -> Option<u64> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed == "max" || trimmed.is_empty() {
        None
    } else {
        trimmed.parse::<u64>().ok()
    }
}

fn parse_cpu_stat(content: &str) -> (u64, u64, u64) {
    let mut usage_usec = 0;
    let mut throttled_usec = 0;
    let mut nr_throttled = 0;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(k) = parts.next() else { continue };
        let Some(v) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        match k {
            "usage_usec" => usage_usec = v,
            "throttled_usec" => throttled_usec = v,
            "nr_throttled" => nr_throttled = v,
            _ => {}
        }
    }
    (usage_usec, throttled_usec, nr_throttled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_k8s_resources_computes_memory_high_and_cpu_max() {
        let limits =
            CgroupLimits::from_k8s_resources(Some(500), Some(100 * 1024 * 1024), Some(256));
        assert_eq!(limits.cpu_quota_us, Some(50_000));
        assert_eq!(limits.cpu_period_us, 100_000);
        assert_eq!(limits.format_cpu_max(), "50000 100000\n");
        assert_eq!(limits.memory_max_bytes, Some(104_857_600));
        assert_eq!(limits.memory_high_bytes, Some(89_128_960));
        assert_eq!(limits.pids_max, Some(256));
    }

    #[test]
    fn apply_limits_and_read_usage_round_trip_on_mock_cgroup_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let limits = CgroupLimits::from_k8s_resources(Some(250), Some(64 * 1024 * 1024), Some(128));
        let report = CgroupV2Manager::ensure_pod_cgroup(tmp.path(), "prod", "api-0", &limits);
        assert!(report.enforced, "report={report:?}");
        assert_eq!(
            report.applied_controllers,
            vec!["memory.high", "memory.max", "cpu.max", "pids.max"]
        );

        std::fs::write(report.cgroup_dir.join("memory.current"), "12345678\n").unwrap();
        std::fs::write(report.cgroup_dir.join("pids.current"), "7\n").unwrap();
        std::fs::write(
            report.cgroup_dir.join("cpu.stat"),
            "usage_usec 987654\nuser_usec 500000\nsystem_usec 487654\nnr_throttled 3\nthrottled_usec 42000\n",
        )
        .unwrap();
        CgroupV2Manager::attach_pid(&report.cgroup_dir, 4242).unwrap();
        assert_eq!(
            std::fs::read_to_string(report.cgroup_dir.join("cgroup.procs")).unwrap(),
            "4242\n"
        );

        let usage = CgroupV2Manager::read_usage(&report.cgroup_dir);
        assert_eq!(usage.memory_current_bytes, 12_345_678);
        assert_eq!(usage.memory_max_bytes, Some(64 * 1024 * 1024));
        assert_eq!(usage.memory_high_bytes, Some((64 * 1024 * 1024 * 85) / 100));
        assert_eq!(usage.cpu_usage_usec, 987_654);
        assert_eq!(usage.cpu_throttled_usec, 42_000);
        assert_eq!(usage.cpu_nr_throttled, 3);
        assert_eq!(usage.pids_current, 7);
        assert_eq!(usage.pids_max, Some(128));
    }

    #[test]
    fn apply_limits_degrades_gracefully_when_directory_missing() {
        let missing = PathBuf::from("/nonexistent-tachyk-cgroup-test/pod-0");
        let limits = CgroupLimits::from_k8s_resources(Some(100), Some(1024 * 1024), Some(16));
        let report = CgroupV2Manager::apply_limits(&missing, &limits);
        assert!(!report.enforced);
        assert!(report.fallback_reason.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_linux_self_cgroup_v2_read_usage() {
        if let Some(dir) = CgroupV2Manager::current_process_cgroup_dir() {
            let usage = CgroupV2Manager::read_usage(&dir);
            if dir.join("pids.current").exists() {
                assert!(usage.pids_current >= 1, "expected >= 1 pid in {dir:?}");
            }
            if dir.join("memory.current").exists() {
                assert!(
                    usage.memory_current_bytes > 0,
                    "expected non-zero memory.current in {dir:?}"
                );
            }
        }
    }
}
