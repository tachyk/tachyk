//! Operational pre-flight checks for `tachyk upgrade preflight` and `tachyk upgrade apply`.
//!
//! Inspects live cluster state (pods, nodes, PodDisruptionBudgets, scheduler
//! leases, `kube-system` objects, local store disk headroom, and Cell targets)
//! and returns structured findings so risky upgrades fail closed before any
//! binary or node is mutated.

use crate::cell_cli::list_cell_names;
use crate::upgrade::{NodeProbe, UPGRADE_TAINT_KEY};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tachyk_api::{Client, Endpoint};
use tachyk_scheduler::{NODES_PREFIX, Node, PODS_PREFIX, Pod, PodPhase};

const K8S_PODS_PREFIX: &[u8] = b"k8s/v1/pods/";
const K8S_PDB_PREFIX: &[u8] = b"k8s/policy/v1/poddisruptionbudgets/";
const K8S_LEASES_PREFIX: &[u8] = b"k8s/coordination.k8s.io/v1/leases/";
const KUBE_SYSTEM_PREFIXES: &[&[u8]] = &[
    b"k8s/v1/configmaps/kube-system/",
    b"k8s/v1/services/kube-system/",
    b"k8s/apps/v1/deployments/kube-system/",
    b"k8s/apps/v1/daemonsets/kube-system/",
    b"k8s/v1/serviceaccounts/kube-system/",
];

/// Detected cluster topology for upgrade planning and drain behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterTopology {
    SingleNode,
    MultiNodeHa,
}

/// Severity of an operational pre-flight finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Warning,
    Critical,
}

/// One structured operational pre-flight finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightFinding {
    pub id: String,
    pub severity: FindingSeverity,
    pub resource: String,
    pub message: String,
    pub remediation: String,
}

/// Disk-headroom thresholds for pre-flight evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreflightThresholds {
    pub min_free_disk_mib_critical: u64,
    pub min_free_disk_mib_warning: u64,
    pub min_free_disk_pct_critical: u8,
    pub min_free_disk_pct_warning: u8,
}

impl Default for PreflightThresholds {
    fn default() -> Self {
        Self {
            min_free_disk_mib_critical: 256,
            min_free_disk_mib_warning: 1024,
            min_free_disk_pct_critical: 5,
            min_free_disk_pct_warning: 15,
        }
    }
}

/// Structured output of `tachyk upgrade preflight`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub passed: bool,
    pub cluster_topology: ClusterTopology,
    pub quorum_healthy: bool,
    pub healthy_control_plane: usize,
    pub total_control_plane: usize,
    pub total_workers: usize,
    #[serde(default)]
    pub excluded_cells: Vec<String>,
    #[serde(default)]
    pub suspended_cells: Vec<String>,
    pub critical_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub findings: Vec<PreflightFinding>,
}

/// Raw snapshot of cluster resources inspected by pre-flight checks.
#[derive(Debug, Clone, Default)]
pub struct PreflightSnapshot {
    pub nodes: Vec<Node>,
    pub scheduler_pods: Vec<Pod>,
    pub k8s_pods: Vec<Value>,
    pub pdbs: Vec<Value>,
    pub leases: Vec<Value>,
    pub kube_system_objects: Vec<Value>,
    /// Optional `(available_bytes, total_bytes)` on the store/data volume.
    pub disk_space: Option<(u64, u64)>,
    /// Optional list of initialized Cell names discovered under `<data_dir>/cells`.
    pub known_cells: Option<Vec<String>>,
}

/// Determines whether the cluster is a single-node deployment (1 control-plane
/// node with 0 separate peer workers or a combined single node) or multi-node HA.
pub fn detect_cluster_topology(probes: &[NodeProbe], workers: &[String]) -> ClusterTopology {
    if probes.len() <= 1 && workers.len() <= 1 {
        ClusterTopology::SingleNode
    } else {
        ClusterTopology::MultiNodeHa
    }
}

/// Queries `(available_bytes, total_bytes)` for the filesystem containing `path`.
#[cfg(unix)]
pub fn query_disk_space(path: &Path) -> Option<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let mut candidate = path;
    while !candidate.exists() {
        candidate = candidate.parent()?;
    }
    let c_path = CString::new(candidate.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statvfs` initializes the output struct on success.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is valid writable memory.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let frag = stat.f_frsize as u64;
    #[allow(clippy::unnecessary_cast)]
    let total = (stat.f_blocks as u64).saturating_mul(frag);
    #[allow(clippy::unnecessary_cast)]
    let avail = (stat.f_bavail as u64).saturating_mul(frag);
    Some((avail, total))
}

#[cfg(not(unix))]
pub fn query_disk_space(_path: &Path) -> Option<(u64, u64)> {
    None
}

/// Evaluates disk headroom against `thresholds` and returns a finding if low.
pub fn evaluate_disk_space(
    avail_bytes: u64,
    total_bytes: u64,
    thresholds: PreflightThresholds,
    resource_label: &str,
) -> Option<PreflightFinding> {
    let mib = 1024 * 1024;
    let avail_mib = avail_bytes / mib;
    let total_mib = total_bytes / mib;
    let free_pct = if total_bytes > 0 {
        ((avail_bytes as u128 * 100) / total_bytes as u128) as u8
    } else {
        100
    };

    if avail_mib < thresholds.min_free_disk_mib_critical
        || free_pct < thresholds.min_free_disk_pct_critical
    {
        Some(PreflightFinding {
            id: "low_disk_space".to_string(),
            severity: FindingSeverity::Critical,
            resource: resource_label.to_string(),
            message: format!(
                "store volume has critically low free space: {avail_mib} MiB free of {total_mib} MiB ({free_pct}%)"
            ),
            remediation: "Free disk space or expand the store volume before taking pre-upgrade snapshots and staging binaries.".to_string(),
        })
    } else if avail_mib < thresholds.min_free_disk_mib_warning
        || free_pct < thresholds.min_free_disk_pct_warning
    {
        Some(PreflightFinding {
            id: "low_disk_space".to_string(),
            severity: FindingSeverity::Warning,
            resource: resource_label.to_string(),
            message: format!(
                "store volume free space is low: {avail_mib} MiB free of {total_mib} MiB ({free_pct}%)"
            ),
            remediation: "Ensure enough free space remains for Raft snapshots, WAL segments, and binary backups.".to_string(),
        })
    } else {
        None
    }
}

fn json_str<'a>(val: &'a Value, ptr: &str) -> Option<&'a str> {
    val.pointer(ptr).and_then(Value::as_str)
}

fn is_k8s_pod_terminated(pod: &Value) -> bool {
    matches!(json_str(pod, "/status/phase"), Some("Succeeded" | "Failed"))
}

fn pod_labels_match(
    pod_labels: &BTreeMap<String, String>,
    selector: &BTreeMap<String, String>,
) -> bool {
    !selector.is_empty()
        && selector
            .iter()
            .all(|(k, v)| pod_labels.get(k).is_some_and(|pv| pv == v))
}

fn extract_string_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}

/// Pure, deterministic evaluation of all operational pre-flight checks.
pub fn evaluate_preflight(
    probes: &[NodeProbe],
    workers: &[String],
    snapshot: &PreflightSnapshot,
    thresholds: PreflightThresholds,
    data_dir_label: Option<&str>,
    exclude_cells: &[String],
    suspend_cells: &[String],
) -> PreflightReport {
    let total_cp = probes.len();
    let healthy_cp = probes.iter().filter(|p| p.reachable).count();
    let quorum_needed = if total_cp == 0 { 0 } else { (total_cp / 2) + 1 };
    let has_leader = probes.iter().any(|p| {
        p.reachable
            && p.status
                .as_ref()
                .is_some_and(|s| s.role == "leader" || s.mode != "raft")
    });
    let quorum_healthy = total_cp > 0 && healthy_cp >= quorum_needed && has_leader;
    let topology = detect_cluster_topology(probes, workers);

    let mut findings = Vec::new();

    // 0. Quorum & single-node transparency
    if !quorum_healthy {
        findings.push(PreflightFinding {
            id: "quorum_unhealthy".to_string(),
            severity: FindingSeverity::Critical,
            resource: "cluster/raft".to_string(),
            message: format!(
                "control-plane quorum unhealthy: {healthy_cp}/{total_cp} reachable (need >= {quorum_needed}), leader_present={has_leader}"
            ),
            remediation: "Restore control-plane reachability and Raft leader election before upgrading.".to_string(),
        });
    }
    if topology == ClusterTopology::SingleNode {
        findings.push(PreflightFinding {
            id: "single_node_restart_window".to_string(),
            severity: FindingSeverity::Info,
            resource: "cluster/topology".to_string(),
            message: "Single-node cluster detected: no Raft follower failover is available; expect a brief API restart window during binary swap.".to_string(),
            remediation: "Schedule the upgrade during a maintenance window or add control-plane peers for zero-downtime HA.".to_string(),
        });
    }

    // 1. Pods with hostPath / emptyDir / hostname pin / custom schedulerName / single-node topologySpreadConstraints
    let mut hostname_pinned_seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut spread_seen: BTreeSet<(String, String)> = BTreeSet::new();

    // Track scheduled pod labels per namespace for PDB matching
    let mut scheduled_pod_labels: Vec<(String, String, String, BTreeMap<String, String>)> =
        Vec::new();
    let mut scheduled_seen: BTreeSet<(String, String)> = BTreeSet::new();

    for pod in &snapshot.k8s_pods {
        if is_k8s_pod_terminated(pod) {
            continue;
        }
        let ns = json_str(pod, "/metadata/namespace").unwrap_or("default");
        let name = json_str(pod, "/metadata/name").unwrap_or("unknown");
        let res = format!("pod/{ns}/{name}");
        let node_name = json_str(pod, "/spec/nodeName").map(str::to_string);

        if let Some(ref nn) = node_name {
            let labels = extract_string_map(pod.pointer("/metadata/labels"));
            scheduled_pod_labels.push((ns.to_string(), name.to_string(), nn.clone(), labels));
            scheduled_seen.insert((ns.to_string(), name.to_string()));
        }

        if let Some(vols) = pod.pointer("/spec/volumes").and_then(Value::as_array) {
            for vol in vols {
                let vol_name = vol.get("name").and_then(Value::as_str).unwrap_or("unnamed");
                if let Some(hp) = vol.get("hostPath") {
                    let path = hp
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("<unknown>");
                    findings.push(PreflightFinding {
                        id: "pod_hostpath_volume".to_string(),
                        severity: FindingSeverity::Critical,
                        resource: res.clone(),
                        message: format!(
                            "pod mounts hostPath volume '{vol_name}' ({path}){}; data-loss risk during worker drain or node replacement",
                            node_name
                                .as_deref()
                                .map_or_else(String::new, |n| format!(" on node '{n}'"))
                        ),
                        remediation: "Migrate stateful data to a replicated PersistentVolumeClaim or back up the hostPath directory before draining.".to_string(),
                    });
                }
                if vol.get("emptyDir").is_some() {
                    findings.push(PreflightFinding {
                        id: "pod_emptydir_volume".to_string(),
                        severity: FindingSeverity::Warning,
                        resource: res.clone(),
                        message: format!(
                            "pod mounts ephemeral emptyDir volume '{vol_name}'; contents will be lost when the pod is evicted during drain"
                        ),
                        remediation: "Verify the workload tolerates emptyDir reset on reschedule or move durable state to a PVC.".to_string(),
                    });
                }
            }
        }

        if let Some(pinned_host) = pod
            .pointer("/spec/nodeSelector")
            .and_then(Value::as_object)
            .and_then(|m| m.get("kubernetes.io/hostname"))
            .and_then(Value::as_str)
        {
            hostname_pinned_seen.insert((ns.to_string(), name.to_string()));
            findings.push(PreflightFinding {
                id: "pod_hostname_pinned".to_string(),
                severity: FindingSeverity::Critical,
                resource: res.clone(),
                message: format!(
                    "pod is pinned via nodeSelector[kubernetes.io/hostname]={pinned_host} and cannot reschedule onto another worker during drain"
                ),
                remediation: "Remove the kubernetes.io/hostname pin or migrate the workload before draining the node.".to_string(),
            });
        }

        if let Some(sched) = json_str(pod, "/spec/schedulerName")
            && !sched.is_empty()
            && sched != "default-scheduler"
            && sched != "tachyk-scheduler"
        {
            findings.push(PreflightFinding {
                id: "custom_pod_scheduler".to_string(),
                severity: FindingSeverity::Warning,
                resource: res.clone(),
                message: format!(
                    "pod uses custom schedulerName '{sched}' instead of default/tachyk scheduler"
                ),
                remediation: "Ensure the external scheduler remains healthy and compatible across the upgrade.".to_string(),
            });
        }

        if topology == ClusterTopology::SingleNode
            && pod
                .pointer("/spec/topologySpreadConstraints")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
        {
            spread_seen.insert((ns.to_string(), name.to_string()));
            findings.push(PreflightFinding {
                id: "single_node_topology_spread".to_string(),
                severity: FindingSeverity::Info,
                resource: res,
                message: "pod defines topologySpreadConstraints on a single-node cluster; upgrade will perform in-place swap without peer drain.".to_string(),
                remediation: "No action required for single-node in-place upgrades; add nodes if multi-zone spread is needed.".to_string(),
            });
        }
    }

    for pod in &snapshot.scheduler_pods {
        if matches!(pod.phase, PodPhase::Succeeded | PodPhase::Failed) {
            continue;
        }
        let key = (pod.namespace.clone(), pod.name.clone());
        let res = format!("pod/{}/{}", pod.namespace, pod.name);

        if let Some(ref nn) = pod.node_name
            && !scheduled_seen.contains(&key)
        {
            scheduled_pod_labels.push((
                pod.namespace.clone(),
                pod.name.clone(),
                nn.clone(),
                pod.labels.clone(),
            ));
            scheduled_seen.insert(key.clone());
        }

        if !hostname_pinned_seen.contains(&key)
            && let Some(pinned_host) = pod.node_selector.get("kubernetes.io/hostname")
        {
            hostname_pinned_seen.insert(key.clone());
            findings.push(PreflightFinding {
                id: "pod_hostname_pinned".to_string(),
                severity: FindingSeverity::Critical,
                resource: res.clone(),
                message: format!(
                    "pod is pinned via nodeSelector[kubernetes.io/hostname]={pinned_host} and cannot reschedule onto another worker during drain"
                ),
                remediation: "Remove the kubernetes.io/hostname pin or migrate the workload before draining the node.".to_string(),
            });
        }

        if topology == ClusterTopology::SingleNode
            && !pod.topology_spread_constraints.is_empty()
            && !spread_seen.contains(&key)
        {
            spread_seen.insert(key);
            findings.push(PreflightFinding {
                id: "single_node_topology_spread".to_string(),
                severity: FindingSeverity::Info,
                resource: res,
                message: "pod defines topologySpreadConstraints on a single-node cluster; upgrade will perform in-place swap without peer drain.".to_string(),
                remediation: "No action required for single-node in-place upgrades; add nodes if multi-zone spread is needed.".to_string(),
            });
        }
    }

    // 2. Low free disk / store space
    if let Some((avail, total)) = snapshot.disk_space {
        let label = data_dir_label.unwrap_or("store/data-dir");
        if let Some(f) = evaluate_disk_space(avail, total, thresholds, label) {
            findings.push(f);
        }
    }

    // 3. Worker drain capacity headroom
    let ready_workers: Vec<&Node> = snapshot
        .nodes
        .iter()
        .filter(|n| n.ready && !n.taints.iter().any(|t| t.key == UPGRADE_TAINT_KEY))
        .collect();

    if ready_workers.len() >= 2 {
        let mut used_cpu: BTreeMap<&str, u64> = BTreeMap::new();
        let mut used_mem: BTreeMap<&str, u64> = BTreeMap::new();
        for pod in &snapshot.scheduler_pods {
            if matches!(pod.phase, PodPhase::Succeeded | PodPhase::Failed) {
                continue;
            }
            if let Some(ref nn) = pod.node_name {
                *used_cpu.entry(nn.as_str()).or_insert(0) += pod.cpu_millis;
                *used_mem.entry(nn.as_str()).or_insert(0) += pod.mem_mib;
            }
        }

        for w in &ready_workers {
            let w_cpu = used_cpu.get(w.name.as_str()).copied().unwrap_or(0);
            let w_mem = used_mem.get(w.name.as_str()).copied().unwrap_or(0);
            if w_cpu == 0 && w_mem == 0 {
                continue;
            }
            let mut other_alloc_cpu = 0u64;
            let mut other_alloc_mem = 0u64;
            let mut other_free_cpu = 0u64;
            let mut other_free_mem = 0u64;
            for other in &ready_workers {
                if other.name == w.name {
                    continue;
                }
                let oc = used_cpu.get(other.name.as_str()).copied().unwrap_or(0);
                let om = used_mem.get(other.name.as_str()).copied().unwrap_or(0);
                other_alloc_cpu = other_alloc_cpu.saturating_add(other.cpu_allocatable_millis);
                other_alloc_mem = other_alloc_mem.saturating_add(other.mem_allocatable_mib);
                other_free_cpu =
                    other_free_cpu.saturating_add(other.cpu_allocatable_millis.saturating_sub(oc));
                other_free_mem =
                    other_free_mem.saturating_add(other.mem_allocatable_mib.saturating_sub(om));
            }

            if other_free_cpu < w_cpu || other_free_mem < w_mem {
                findings.push(PreflightFinding {
                    id: "insufficient_drain_headroom".to_string(),
                    severity: FindingSeverity::Critical,
                    resource: format!("node/{}", w.name),
                    message: format!(
                        "draining worker '{}' requires {w_cpu}m CPU / {w_mem} MiB RAM, but remaining workers only have {other_free_cpu}m CPU / {other_free_mem} MiB free",
                        w.name
                    ),
                    remediation: "Add a worker node (+1 node headroom) or scale down non-critical workloads before draining.".to_string(),
                });
            } else {
                let rem_cpu = other_free_cpu.saturating_sub(w_cpu);
                let rem_mem = other_free_mem.saturating_sub(w_mem);
                let tight_cpu = other_alloc_cpu > 0 && rem_cpu * 100 < other_alloc_cpu * 15;
                let tight_mem = other_alloc_mem > 0 && rem_mem * 100 < other_alloc_mem * 15;
                if tight_cpu || tight_mem {
                    findings.push(PreflightFinding {
                        id: "tight_drain_headroom".to_string(),
                        severity: FindingSeverity::Warning,
                        resource: format!("node/{}", w.name),
                        message: format!(
                            "draining worker '{}' leaves <15% headroom on remaining workers ({rem_cpu}m CPU / {rem_mem} MiB free after drain)",
                            w.name
                        ),
                        remediation: "Consider adding buffer capacity before starting a rolling worker drain.".to_string(),
                    });
                }
            }
        }
    } else if ready_workers.len() == 1 && topology == ClusterTopology::MultiNodeHa {
        findings.push(PreflightFinding {
            id: "single_worker_no_drain_target".to_string(),
            severity: FindingSeverity::Warning,
            resource: format!("node/{}", ready_workers[0].name),
            message: format!(
                "only one ready worker node ('{}') exists; evicted pods will wait until this worker returns",
                ready_workers[0].name
            ),
            remediation: "Add at least one peer worker node for zero-downtime workload rescheduling during worker upgrades.".to_string(),
        });
    }

    // 4. Blocking PodDisruptionBudgets
    for pdb in &snapshot.pdbs {
        let ns = json_str(pdb, "/metadata/namespace").unwrap_or("default");
        let name = json_str(pdb, "/metadata/name").unwrap_or("unknown");
        let selector = extract_string_map(pdb.pointer("/spec/selector/matchLabels"));

        let matched: Vec<&(String, String, String, BTreeMap<String, String>)> =
            scheduled_pod_labels
                .iter()
                .filter(|(pns, _, _, labels)| pns == ns && pod_labels_match(labels, &selector))
                .collect();

        let status_disruptions = pdb
            .pointer("/status/disruptionsAllowed")
            .and_then(Value::as_i64);
        let status_healthy = pdb
            .pointer("/status/currentHealthy")
            .and_then(Value::as_i64)
            .unwrap_or(0);

        let is_blocking = if let Some(allowed) = status_disruptions {
            allowed == 0 && (!matched.is_empty() || status_healthy > 0)
        } else if !matched.is_empty() {
            let max_unavail_zero = pdb.pointer("/spec/maxUnavailable").is_some_and(|v| {
                v.as_i64() == Some(0) || v.as_str() == Some("0%") || v.as_str() == Some("0")
            });
            let min_avail_blocks = pdb
                .pointer("/spec/minAvailable")
                .and_then(Value::as_i64)
                .is_some_and(|min_a| (matched.len() as i64) <= min_a);
            max_unavail_zero || min_avail_blocks
        } else {
            false
        };

        if is_blocking {
            let affected_nodes: BTreeSet<&str> =
                matched.iter().map(|(_, _, nn, _)| nn.as_str()).collect();
            let node_note = if affected_nodes.is_empty() {
                String::new()
            } else {
                format!(
                    " affecting {} pod(s) on node(s): {}",
                    matched.len(),
                    affected_nodes.into_iter().collect::<Vec<_>>().join(", ")
                )
            };
            findings.push(PreflightFinding {
                id: "blocking_pdb".to_string(),
                severity: FindingSeverity::Critical,
                resource: format!("pdb/{ns}/{name}"),
                message: format!(
                    "PodDisruptionBudget allows 0 disruptions (disruptionsAllowed=0){node_note}; worker drain will be blocked"
                ),
                remediation: "Scale up protected replicas or temporarily relax minAvailable/maxUnavailable so disruptionsAllowed >= 1.".to_string(),
            });
        }
    }

    // 5. Non-default / third-party scheduler leases
    for lease in &snapshot.leases {
        let ns = json_str(lease, "/metadata/namespace").unwrap_or("kube-system");
        let name = json_str(lease, "/metadata/name").unwrap_or("");
        if name != "kube-scheduler" && !name.contains("scheduler") {
            continue;
        }
        if let Some(holder) = json_str(lease, "/spec/holderIdentity")
            && !holder.is_empty()
            && !holder.to_ascii_lowercase().contains("tachyk")
        {
            findings.push(PreflightFinding {
                id: "third_party_scheduler_lease".to_string(),
                severity: FindingSeverity::Warning,
                resource: format!("lease/{ns}/{name}"),
                message: format!(
                    "scheduler lease is held by non-default identity '{holder}'"
                ),
                remediation: "Verify the external scheduler is compatible with the target version or pause it during control-plane rotation.".to_string(),
            });
        }
    }

    // 6. Manual edits / drift on system-managed objects in kube-system
    for obj in &snapshot.kube_system_objects {
        let kind = json_str(obj, "/kind").unwrap_or("Object");
        let ns = json_str(obj, "/metadata/namespace").unwrap_or("kube-system");
        let name = json_str(obj, "/metadata/name").unwrap_or("unknown");
        let annotations = extract_string_map(obj.pointer("/metadata/annotations"));
        let labels = extract_string_map(obj.pointer("/metadata/labels"));

        let mut drift_reasons = Vec::new();
        if annotations.contains_key("kubectl.kubernetes.io/last-applied-configuration") {
            drift_reasons.push("annotation kubectl.kubernetes.io/last-applied-configuration");
        }
        if annotations.contains_key("tachyk.dev/manual-override")
            || labels.contains_key("tachyk.dev/manual-override")
        {
            drift_reasons.push("tachyk.dev/manual-override");
        }
        if annotations.contains_key("tachyk.dev/unmanaged")
            || labels.contains_key("tachyk.dev/unmanaged")
        {
            drift_reasons.push("tachyk.dev/unmanaged");
        }
        if annotations
            .get("tachyk.dev/drift")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            drift_reasons.push("annotation tachyk.dev/drift=true");
        }
        if labels
            .get("app.kubernetes.io/managed-by")
            .is_some_and(|v| v.eq_ignore_ascii_case("manual"))
        {
            drift_reasons.push("label app.kubernetes.io/managed-by=manual");
        }

        if !drift_reasons.is_empty() {
            findings.push(PreflightFinding {
                id: "system_object_manual_drift".to_string(),
                severity: FindingSeverity::Warning,
                resource: format!("{}/{}/{}", kind.to_ascii_lowercase(), ns, name),
                message: format!(
                    "system-managed object in kube-system shows manual override/drift ({})",
                    drift_reasons.join(", ")
                ),
                remediation: "Back up or reconcile manual kube-system customizations before upgrading so they are not overwritten.".to_string(),
            });
        }
    }

    // 7. Cell-aware flag validation (--exclude-cell / --suspend-cell)
    let excl_set: BTreeSet<&str> = exclude_cells.iter().map(String::as_str).collect();
    let susp_set: BTreeSet<&str> = suspend_cells.iter().map(String::as_str).collect();
    for both in excl_set.intersection(&susp_set) {
        findings.push(PreflightFinding {
            id: "cell_flag_conflict".to_string(),
            severity: FindingSeverity::Critical,
            resource: format!("cell/{both}"),
            message: format!("cell '{both}' is listed in both --exclude-cell and --suspend-cell"),
            remediation: "Specify each cell in either --exclude-cell or --suspend-cell, not both."
                .to_string(),
        });
    }
    if let Some(ref known) = snapshot.known_cells {
        let known_set: BTreeSet<&str> = known.iter().map(String::as_str).collect();
        for c in &susp_set {
            if !known_set.contains(c) {
                findings.push(PreflightFinding {
                    id: "cell_not_found".to_string(),
                    severity: FindingSeverity::Critical,
                    resource: format!("cell/{c}"),
                    message: format!("cell '{c}' requested for --suspend-cell does not exist under data-dir/cells"),
                    remediation: "Verify the cell name with `tachyk cell ls` before running upgrade.".to_string(),
                });
            }
        }
        for c in &excl_set {
            if !known_set.contains(c) {
                findings.push(PreflightFinding {
                    id: "excluded_cell_not_found".to_string(),
                    severity: FindingSeverity::Warning,
                    resource: format!("cell/{c}"),
                    message: format!(
                        "cell '{c}' listed in --exclude-cell was not found under data-dir/cells"
                    ),
                    remediation: "Check `tachyk cell ls` to confirm the cell name.".to_string(),
                });
            }
        }
    }

    // Deterministic ordering: critical first, then warning, then info, then id/resource
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.resource.cmp(&b.resource))
    });

    let critical_count = findings
        .iter()
        .filter(|f| f.severity == FindingSeverity::Critical)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == FindingSeverity::Warning)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == FindingSeverity::Info)
        .count();

    let mut excluded_sorted = exclude_cells.to_vec();
    excluded_sorted.sort();
    excluded_sorted.dedup();
    let mut suspended_sorted = suspend_cells.to_vec();
    suspended_sorted.sort();
    suspended_sorted.dedup();

    PreflightReport {
        passed: critical_count == 0,
        cluster_topology: topology,
        quorum_healthy,
        healthy_control_plane: healthy_cp,
        total_control_plane: total_cp,
        total_workers: workers.len(),
        excluded_cells: excluded_sorted,
        suspended_cells: suspended_sorted,
        critical_count,
        warning_count,
        info_count,
        findings,
    }
}

/// Collects live cluster state from the first reachable control-plane endpoint
/// and runs all operational pre-flight checks.
pub async fn run_preflight_checks(
    endpoints: &[String],
    probes: &[NodeProbe],
    workers: &[String],
    data_dir: Option<&Path>,
    thresholds: PreflightThresholds,
    exclude_cells: &[String],
    suspend_cells: &[String],
) -> PreflightReport {
    let mut snapshot = PreflightSnapshot {
        disk_space: data_dir.and_then(query_disk_space),
        known_cells: data_dir.map(list_cell_names),
        ..PreflightSnapshot::default()
    };

    for ep_str in endpoints {
        let Ok(ep) = Endpoint::parse(ep_str) else {
            continue;
        };
        let Ok(mut cli) = crate::upgrade::connect_upgrade_client(&ep).await else {
            continue;
        };
        if let Ok(entries) = cli.list_prefix(NODES_PREFIX).await {
            snapshot.nodes = entries
                .into_iter()
                .filter_map(|e| Node::decode(&e.value).ok())
                .collect();
        }
        if let Ok(entries) = cli.list_prefix(PODS_PREFIX).await {
            snapshot.scheduler_pods = entries
                .into_iter()
                .filter_map(|e| Pod::decode(&e.value).ok())
                .collect();
        }
        if let Ok(entries) = cli.list_prefix(K8S_PODS_PREFIX).await {
            snapshot.k8s_pods = entries
                .into_iter()
                .filter_map(|e| serde_json::from_slice::<Value>(&e.value).ok())
                .collect();
        }
        if let Ok(entries) = cli.list_prefix(K8S_PDB_PREFIX).await {
            snapshot.pdbs = entries
                .into_iter()
                .filter_map(|e| serde_json::from_slice::<Value>(&e.value).ok())
                .collect();
        }
        if let Ok(entries) = cli.list_prefix(K8S_LEASES_PREFIX).await {
            snapshot.leases = entries
                .into_iter()
                .filter_map(|e| serde_json::from_slice::<Value>(&e.value).ok())
                .collect();
        }
        for prefix in KUBE_SYSTEM_PREFIXES {
            if let Ok(entries) = cli.list_prefix(prefix).await {
                for e in entries {
                    if let Ok(v) = serde_json::from_slice::<Value>(&e.value) {
                        snapshot.kube_system_objects.push(v);
                    }
                }
            }
        }
        break;
    }

    let label = data_dir.map(|p| format!("disk/{}", p.display()));
    evaluate_preflight(
        probes,
        workers,
        &snapshot,
        thresholds,
        label.as_deref(),
        exclude_cells,
        suspend_cells,
    )
}

/// Prints a human-readable pre-flight report to stdout.
pub fn print_preflight_text(report: &PreflightReport) {
    let topo = match report.cluster_topology {
        ClusterTopology::SingleNode => "single_node",
        ClusterTopology::MultiNodeHa => "multi_node_ha",
    };
    let verdict = if report.passed { "PASS" } else { "FAIL" };
    println!(
        "tachyk upgrade preflight | {verdict} | topology={topo} | quorum_healthy={} ({}/{}) | workers={}",
        report.quorum_healthy,
        report.healthy_control_plane,
        report.total_control_plane,
        report.total_workers
    );
    println!(
        "  findings: critical={} warning={} info={}",
        report.critical_count, report.warning_count, report.info_count
    );
    if !report.excluded_cells.is_empty() {
        println!("  excluded_cells:  {}", report.excluded_cells.join(", "));
    }
    if !report.suspended_cells.is_empty() {
        println!("  suspended_cells: {}", report.suspended_cells.join(", "));
    }
    for f in &report.findings {
        let sev = match f.severity {
            FindingSeverity::Critical => "CRITICAL",
            FindingSeverity::Warning => "WARNING",
            FindingSeverity::Info => "INFO",
        };
        println!("  [{sev}] {} ({}): {}", f.id, f.resource, f.message);
        println!("       remediation: {}", f.remediation);
    }
}
