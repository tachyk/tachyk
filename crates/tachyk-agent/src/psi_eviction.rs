//! Linux PSI-triggered eviction policy and scheduler pressure hint generator.
//!
//! Evaluates sustained CPU, memory, and I/O stall ratios from `/proc/pressure/*`
//! with hysteresis so a single transient spike never triggers pod eviction.
//! Also supports registering real Linux kernel PSI poll triggers (`POLLPRI`)
//! and ordering eviction victims deterministically by Kubernetes QoS class.

use crate::metrics::NodePsiSnapshot;
use std::collections::BTreeMap;

/// Node label keys published for PSI-aware scheduling in `tachyk-scheduler`.
pub const LABEL_PSI_PRESSURE_LEVEL: &str = "tachyk.dev/psi-pressure-level";
pub const LABEL_PSI_CPU_SOME_AVG10: &str = "tachyk.dev/psi-cpu-some-avg10";
pub const LABEL_PSI_MEM_SOME_AVG10: &str = "tachyk.dev/psi-mem-some-avg10";
pub const LABEL_PSI_IO_SOME_AVG10: &str = "tachyk.dev/psi-io-some-avg10";

/// Kubernetes-style pod Quality of Service class used to order eviction victims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PodQosClass {
    /// Evicted first under sustained node pressure.
    BestEffort = 0,
    /// Evicted after BestEffort pods.
    Burstable = 1,
    /// Evicted last under critical pressure.
    Guaranteed = 2,
}

/// Candidate pod considered for PSI-triggered eviction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvictionCandidate {
    pub pod_key: String,
    pub qos: PodQosClass,
    pub priority: i32,
    pub memory_bytes: u64,
}

/// Sustained node pressure level derived from Linux PSI metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodePressureLevel {
    Normal,
    Elevated,
    Critical,
}

impl NodePressureLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Elevated => "elevated",
            Self::Critical => "critical",
        }
    }
}

/// Thresholds and hysteresis parameters for PSI-triggered eviction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PsiEvictionConfig {
    /// Memory `some.avg10` percentage above which node pressure is `Elevated`.
    pub mem_some_warn_avg10: f64,
    /// Memory `some.avg10` percentage above which node pressure is `Critical`.
    pub mem_some_crit_avg10: f64,
    /// Memory `full.avg10` percentage above which node pressure is `Critical`.
    pub mem_full_crit_avg10: f64,
    /// I/O `full.avg10` percentage above which node pressure is `Critical`.
    pub io_full_crit_avg10: f64,
    /// CPU `some.avg10` percentage above which node pressure is `Elevated`.
    pub cpu_some_warn_avg10: f64,
    /// CPU `some.avg10` percentage above which node pressure is `Critical`.
    pub cpu_some_crit_avg10: f64,
    /// Consecutive critical samples required before setting `should_evict = true`.
    pub sustained_critical_samples: usize,
    /// Consecutive normal samples required before clearing an active pressure level.
    pub recovery_samples: usize,
}

impl Default for PsiEvictionConfig {
    fn default() -> Self {
        Self {
            mem_some_warn_avg10: 15.0,
            mem_some_crit_avg10: 40.0,
            mem_full_crit_avg10: 15.0,
            io_full_crit_avg10: 25.0,
            cpu_some_warn_avg10: 25.0,
            cpu_some_crit_avg10: 60.0,
            sustained_critical_samples: 3,
            recovery_samples: 2,
        }
    }
}

/// Output of evaluating a single `NodePsiSnapshot` through `PsiEvictionMonitor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsiPressureDecision {
    pub level: NodePressureLevel,
    pub should_evict: bool,
    pub consecutive_critical: usize,
    pub reason: Option<&'static str>,
    pub scheduler_hint_labels: BTreeMap<String, String>,
}

/// Stateful sustained-pressure evaluator that prevents single-spike evictions.
#[derive(Debug, Clone)]
pub struct PsiEvictionMonitor {
    config: PsiEvictionConfig,
    current_level: NodePressureLevel,
    consecutive_critical: usize,
    consecutive_normal: usize,
}

impl PsiEvictionMonitor {
    pub fn new(config: PsiEvictionConfig) -> Self {
        Self {
            config,
            current_level: NodePressureLevel::Normal,
            consecutive_critical: 0,
            consecutive_normal: 0,
        }
    }

    pub fn current_level(&self) -> NodePressureLevel {
        self.current_level
    }

    /// Evaluates the latest host PSI snapshot and returns the sustained pressure level,
    /// whether eviction should fire, and the node labels to publish for `tachyk-scheduler`.
    pub fn evaluate(&mut self, snap: &NodePsiSnapshot) -> PsiPressureDecision {
        let cpu_some = snap
            .cpu
            .as_ref()
            .and_then(|m| m.some)
            .map_or(0.0, |l| l.avg10);
        let mem_some = snap
            .memory
            .as_ref()
            .and_then(|m| m.some)
            .map_or(0.0, |l| l.avg10);
        let mem_full = snap
            .memory
            .as_ref()
            .and_then(|m| m.full)
            .map_or(0.0, |l| l.avg10);
        let io_some = snap
            .io
            .as_ref()
            .and_then(|m| m.some)
            .map_or(0.0, |l| l.avg10);
        let io_full = snap
            .io
            .as_ref()
            .and_then(|m| m.full)
            .map_or(0.0, |l| l.avg10);

        let (instant_level, reason) = if mem_full >= self.config.mem_full_crit_avg10 {
            (NodePressureLevel::Critical, Some("memory_full_psi"))
        } else if mem_some >= self.config.mem_some_crit_avg10 {
            (NodePressureLevel::Critical, Some("memory_some_psi"))
        } else if io_full >= self.config.io_full_crit_avg10 {
            (NodePressureLevel::Critical, Some("io_full_psi"))
        } else if cpu_some >= self.config.cpu_some_crit_avg10 {
            (NodePressureLevel::Critical, Some("cpu_some_psi"))
        } else if mem_some >= self.config.mem_some_warn_avg10 {
            (NodePressureLevel::Elevated, Some("memory_some_warn"))
        } else if cpu_some >= self.config.cpu_some_warn_avg10 {
            (NodePressureLevel::Elevated, Some("cpu_some_warn"))
        } else {
            (NodePressureLevel::Normal, None)
        };

        let required_crit = self.config.sustained_critical_samples.max(1);
        let required_rec = self.config.recovery_samples.max(1);

        match instant_level {
            NodePressureLevel::Critical => {
                self.consecutive_critical += 1;
                self.consecutive_normal = 0;
                if self.consecutive_critical >= required_crit {
                    self.current_level = NodePressureLevel::Critical;
                } else {
                    self.current_level = NodePressureLevel::Elevated;
                }
            }
            NodePressureLevel::Elevated => {
                self.consecutive_critical = 0;
                self.consecutive_normal = 0;
                self.current_level = NodePressureLevel::Elevated;
            }
            NodePressureLevel::Normal => {
                self.consecutive_critical = 0;
                self.consecutive_normal += 1;
                if self.current_level == NodePressureLevel::Normal
                    || self.consecutive_normal >= required_rec
                {
                    self.current_level = NodePressureLevel::Normal;
                }
            }
        }

        let should_evict = self.current_level == NodePressureLevel::Critical
            && self.consecutive_critical >= required_crit;

        let mut labels = BTreeMap::new();
        labels.insert(
            LABEL_PSI_PRESSURE_LEVEL.to_string(),
            self.current_level.as_str().to_string(),
        );
        labels.insert(
            LABEL_PSI_CPU_SOME_AVG10.to_string(),
            format_avg10_x100(cpu_some),
        );
        labels.insert(
            LABEL_PSI_MEM_SOME_AVG10.to_string(),
            format_avg10_x100(mem_some),
        );
        labels.insert(
            LABEL_PSI_IO_SOME_AVG10.to_string(),
            format_avg10_x100(io_some),
        );

        PsiPressureDecision {
            level: self.current_level,
            should_evict,
            consecutive_critical: self.consecutive_critical,
            reason,
            scheduler_hint_labels: labels,
        }
    }
}

fn format_avg10_x100(v: f64) -> String {
    let clamped = v.clamp(0.0, 100.0);
    ((clamped * 100.0).round() as u32).to_string()
}

/// Deterministically selects up to `max_evictions` pods to evict under sustained PSI pressure.
///
/// Ordering: `BestEffort` -> `Burstable` -> `Guaranteed`, then lowest pod priority,
/// then highest resident memory usage, then `pod_key` lexicographically.
pub fn select_eviction_victims(
    candidates: &[EvictionCandidate],
    max_evictions: usize,
) -> Vec<String> {
    if max_evictions == 0 || candidates.is_empty() {
        return Vec::new();
    }
    let mut sorted: Vec<&EvictionCandidate> = candidates.iter().collect();
    sorted.sort_by(|a, b| {
        a.qos
            .cmp(&b.qos)
            .then_with(|| a.priority.cmp(&b.priority))
            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
            .then_with(|| a.pod_key.cmp(&b.pod_key))
    });
    sorted
        .into_iter()
        .take(max_evictions)
        .map(|c| c.pod_key.clone())
        .collect()
}

/// Linux kernel PSI unprivileged/privileged `poll(POLLPRI)` trigger handle on
/// `/proc/pressure/{memory,io,cpu}`.
pub struct PsiKernelTrigger {
    #[cfg(target_os = "linux")]
    fd: std::os::fd::RawFd,
}

impl PsiKernelTrigger {
    /// Registers a kernel PSI stall trigger on `/proc/pressure/{resource}`
    /// (e.g. `resource = "memory"`, `kind = "some"`, `stall_us = 150_000`, `window_us = 1_000_000`).
    ///
    /// Returns `Err` cleanly on non-Linux hosts or when the kernel/container forbids
    /// writing PSI triggers (`EACCES`/`EPERM`/`EINVAL`).
    pub fn register(
        resource: &str,
        kind: &str,
        stall_us: u64,
        window_us: u64,
    ) -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            if !matches!(resource, "cpu" | "memory" | "io") || !matches!(kind, "some" | "full") {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid PSI resource or kind",
                ));
            }
            let path = format!("/proc/pressure/{resource}");
            let cpath = CString::new(path).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path")
            })?;
            // SAFETY: Valid NUL-terminated procfs path.
            let fd = unsafe {
                libc::open(
                    cpath.as_ptr(),
                    libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let trigger = format!("{kind} {stall_us} {window_us}\0");
            // SAFETY: `fd` is an open /proc/pressure/* descriptor and `trigger` is valid.
            let written =
                unsafe { libc::write(fd, trigger.as_ptr().cast::<libc::c_void>(), trigger.len()) };
            if written < 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err);
            }
            Ok(Self { fd })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (resource, kind, stall_us, window_us);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "PSI triggers are only supported on Linux",
            ))
        }
    }

    /// Polls the registered kernel PSI trigger for `timeout_ms` milliseconds, returning
    /// `Ok(true)` if `POLLPRI` fired (stall threshold exceeded within window).
    pub fn poll_triggered(&self, timeout_ms: i32) -> std::io::Result<bool> {
        #[cfg(target_os = "linux")]
        {
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLPRI,
                revents: 0,
            };
            // SAFETY: `pfd` points to a single valid pollfd struct.
            let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(rc > 0 && (pfd.revents & libc::POLLPRI) != 0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = timeout_ms;
            Ok(false)
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for PsiKernelTrigger {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is an owned file descriptor.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::{PsiLine, PsiMetrics};

    fn snap(cpu_some: f64, mem_some: f64, mem_full: f64, io_full: f64) -> NodePsiSnapshot {
        NodePsiSnapshot {
            cpu: Some(PsiMetrics {
                some: Some(PsiLine {
                    avg10: cpu_some,
                    avg60: cpu_some,
                    avg300: cpu_some,
                    total_us: 0,
                }),
                full: None,
            }),
            memory: Some(PsiMetrics {
                some: Some(PsiLine {
                    avg10: mem_some,
                    avg60: mem_some,
                    avg300: mem_some,
                    total_us: 0,
                }),
                full: Some(PsiLine {
                    avg10: mem_full,
                    avg60: mem_full,
                    avg300: mem_full,
                    total_us: 0,
                }),
            }),
            io: Some(PsiMetrics {
                some: Some(PsiLine {
                    avg10: io_full,
                    avg60: io_full,
                    avg300: io_full,
                    total_us: 0,
                }),
                full: Some(PsiLine {
                    avg10: io_full,
                    avg60: io_full,
                    avg300: io_full,
                    total_us: 0,
                }),
            }),
        }
    }

    #[test]
    fn single_psi_spike_never_triggers_eviction() {
        let mut mon = PsiEvictionMonitor::new(PsiEvictionConfig::default());
        // Single critical spike -> Elevated, should_evict = false.
        let d1 = mon.evaluate(&snap(5.0, 55.0, 20.0, 0.0));
        assert_eq!(d1.level, NodePressureLevel::Elevated);
        assert!(!d1.should_evict);

        // Next sample returns to normal -> recovery hysteresis kicks in, never evicted.
        let d2 = mon.evaluate(&snap(2.0, 3.0, 0.0, 0.0));
        assert!(!d2.should_evict);
        let d3 = mon.evaluate(&snap(2.0, 3.0, 0.0, 0.0));
        assert_eq!(d3.level, NodePressureLevel::Normal);
        assert!(!d3.should_evict);
    }

    #[test]
    fn sustained_critical_psi_triggers_eviction_and_publishes_scheduler_labels() {
        let mut mon = PsiEvictionMonitor::new(PsiEvictionConfig::default());
        assert!(!mon.evaluate(&snap(5.0, 50.0, 18.0, 0.0)).should_evict);
        assert!(!mon.evaluate(&snap(5.0, 52.0, 19.0, 0.0)).should_evict);
        let d3 = mon.evaluate(&snap(5.0, 55.0, 21.0, 0.0));
        assert_eq!(d3.level, NodePressureLevel::Critical);
        assert!(d3.should_evict);
        assert_eq!(
            d3.scheduler_hint_labels
                .get(LABEL_PSI_PRESSURE_LEVEL)
                .map(String::as_str),
            Some("critical")
        );
        assert_eq!(
            d3.scheduler_hint_labels
                .get(LABEL_PSI_MEM_SOME_AVG10)
                .map(String::as_str),
            Some("5500")
        );
    }

    #[test]
    fn eviction_victim_selection_respects_qos_priority_and_memory() {
        let victims = select_eviction_victims(
            &[
                EvictionCandidate {
                    pod_key: "pods/default/guaranteed-big".into(),
                    qos: PodQosClass::Guaranteed,
                    priority: 0,
                    memory_bytes: 2_000_000_000,
                },
                EvictionCandidate {
                    pod_key: "pods/default/burstable-big".into(),
                    qos: PodQosClass::Burstable,
                    priority: 0,
                    memory_bytes: 1_000_000_000,
                },
                EvictionCandidate {
                    pod_key: "pods/default/besteffort-small".into(),
                    qos: PodQosClass::BestEffort,
                    priority: 0,
                    memory_bytes: 100_000_000,
                },
                EvictionCandidate {
                    pod_key: "pods/default/besteffort-large".into(),
                    qos: PodQosClass::BestEffort,
                    priority: 0,
                    memory_bytes: 500_000_000,
                },
            ],
            3,
        );
        assert_eq!(
            victims,
            vec![
                "pods/default/besteffort-large",
                "pods/default/besteffort-small",
                "pods/default/burstable-big",
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn psi_kernel_trigger_registration_is_non_fatal() {
        // On Linux 5.2+ with PSI enabled, registering a trigger either succeeds or
        // returns EACCES/EPERM in unprivileged sandboxes — must never panic.
        if let Ok(trigger) = PsiKernelTrigger::register("memory", "some", 500_000, 1_000_000) {
            let _ = trigger.poll_triggered(1);
        }
    }
}
