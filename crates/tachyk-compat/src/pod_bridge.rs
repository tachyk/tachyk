//! Bridges Kubernetes HTTP-shim Pods (`k8s/v1/pods/<ns>/<name>`) with cluster
//! node scheduling and the native `tachyk-agent` binary store (`pods/<ns>/<name>`).

use crate::auth_review::TokenSigner;
use crate::bootstrap::{cluster_root_ca_pem, detect_local_node_ip, now_rfc3339};
use crate::policy_resources::{parse_cpu_millicores, parse_memory_bytes};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tachyk_scheduler::{
    PODS_PREFIX, Pod, PodPhase, PodRuntimeSpec, RestartPolicy, now_ns, pod_key,
};
use tachyk_store::{Store, WatchEventKind};
use tokio::sync::oneshot;

const SA_MOUNT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
use tachyk_security::spiffe::{AUTO_SPIFFE_VOLUME_NAME, SPIFFE_ANNOTATION_KEY, SPIFFE_MOUNT_PATH};

fn node_internal_ip(store: &Store, node_name: Option<&str>) -> String {
    if let Some(nn) = node_name.filter(|s| !s.is_empty()) {
        let key = format!("k8s/v1/nodes/_cluster/{nn}");
        if let Some(entry) = store.get(key.as_bytes())
            && let Ok(node) = serde_json::from_slice::<Value>(&entry.value)
            && let Some(addrs) = node
                .get("status")
                .and_then(|st| st.get("addresses"))
                .and_then(Value::as_array)
        {
            for addr in addrs {
                if addr.get("type").and_then(Value::as_str) == Some("InternalIP")
                    && let Some(ip) = addr.get("address").and_then(Value::as_str)
                    && !ip.is_empty()
                {
                    return ip.to_string();
                }
            }
        }
    }
    detect_local_node_ip()
}

const AUTO_SA_VOLUME_NAME: &str = "kube-api-access";
pub(crate) const POD_CONTAINERS_PREFIX: &str = "pod_containers/";
pub(crate) const POD_EPHEMERAL_SPECS_PREFIX: &str = "pod_ephemeral_specs/";
pub(crate) const POD_EPHEMERAL_STATUSES_PREFIX: &str = "pod_ephemeral_statuses/";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MaterializedFile {
    pub path: String,
    pub content_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MaterializedVolume {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub medium: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_path_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_pull_policy: Option<String>,
    #[serde(default)]
    pub files: Vec<MaterializedFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ResolvedVolumeMount {
    pub name: String,
    pub mount_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_path: Option<String>,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ResolvedContainerSpec {
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub volume_mounts: Vec<ResolvedVolumeMount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AgentContainerLastTerminated {
    pub exit_code: i32,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default)]
    pub finished_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AgentContainerStatus {
    pub name: String,
    pub image: String,
    pub state: String,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub started: bool,
    #[serde(default)]
    pub restart_count: u32,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default)]
    pub finished_at_ms: u64,
    #[serde(default)]
    pub log_path: Option<String>,
    #[serde(default)]
    pub oci_binary: Option<String>,
    #[serde(default)]
    pub oci_container_id: Option<String>,
    #[serde(default)]
    pub oci_root: Option<String>,
    #[serde(default)]
    pub last_terminated: Option<AgentContainerLastTerminated>,
}

pub(crate) fn pod_containers_key(ns: &str, name: &str) -> String {
    format!("{POD_CONTAINERS_PREFIX}{ns}/{name}")
}

pub(crate) fn pod_ephemeral_specs_key(ns: &str, name: &str) -> String {
    format!("{POD_EPHEMERAL_SPECS_PREFIX}{ns}/{name}")
}

pub(crate) fn pod_ephemeral_statuses_key(ns: &str, name: &str) -> String {
    format!("{POD_EPHEMERAL_STATUSES_PREFIX}{ns}/{name}")
}

pub(crate) fn pod_init_statuses_key(ns: &str, name: &str) -> String {
    format!("pod_init_statuses/{ns}/{name}")
}

/// Resolves `spec.ephemeralContainers` into agent-executable `ResolvedContainerSpec` entries
/// and stores them under `pod_ephemeral_specs/<ns>/<name>` for `tachyk-agent` to run.
pub(crate) fn sync_ephemeral_container_specs(
    store: &Store,
    ns: &str,
    name: &str,
    pod: &Value,
    api_port: u16,
) {
    let Some(ecs) = pod
        .get("spec")
        .and_then(|s| s.get("ephemeralContainers"))
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    else {
        return;
    };
    let automount_sa = pod
        .get("spec")
        .and_then(|s| s.get("automountServiceAccountToken"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let enable_service_links = pod
        .get("spec")
        .and_then(|s| s.get("enableServiceLinks"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let svc_env = if enable_service_links {
        collect_service_link_env(store, ns)
    } else {
        BTreeMap::new()
    };

    let mut resolved = Vec::with_capacity(ecs.len());
    for ec in ecs {
        let mut c_env =
            resolve_container_env(store, ns, name, pod, ec, api_port).unwrap_or_default();
        for (k, v) in &svc_env {
            c_env.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if let Some(sc) = resolve_effective_security_context(pod, ec)
            && let Ok(sc_json) = serde_json::to_string(&sc)
        {
            c_env.insert("TACHYK_SECURITY_CONTEXT_JSON".to_string(), sc_json);
        }
        if let Some(tp) = ec
            .get("terminationMessagePath")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            c_env.insert("TACHYK_TERM_MSG_PATH".to_string(), tp.to_string());
        }
        if let Some(tpol) = ec
            .get("terminationMessagePolicy")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            c_env.insert("TACHYK_TERM_MSG_POLICY".to_string(), tpol.to_string());
        }
        let c_mounts =
            resolve_container_mounts(ec, &c_env, automount_sa, false).unwrap_or_default();
        let c_cmd: Vec<String> = ec
            .get("command")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| expand_k8s_vars(s, &c_env))
                    .collect()
            })
            .unwrap_or_default();
        let c_args: Vec<String> = ec
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| expand_k8s_vars(s, &c_env))
                    .collect()
            })
            .unwrap_or_default();
        let c_name = ec
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("debug")
            .to_string();
        let c_image = ec
            .get("image")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let c_workdir = ec
            .get("workingDir")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        resolved.push(ResolvedContainerSpec {
            name: c_name,
            image: c_image,
            command: c_cmd,
            args: c_args,
            env: c_env,
            working_dir: c_workdir,
            volume_mounts: c_mounts,
            restart_policy: None,
        });
    }
    if let Ok(raw) = serde_json::to_vec(&resolved) {
        let key = pod_ephemeral_specs_key(ns, name);
        let _ = store.put(key.into_bytes(), raw);
    }
}

const NODE_HEARTBEAT_STALE_MS: u64 = 15_000;

fn is_node_heartbeat_fresh(store: &Store, node_name: &str) -> bool {
    let key = format!("nodes/{node_name}");
    let Some(entry) = store.get(key.as_bytes()) else {
        return true;
    };
    let Ok(native) = tachyk_scheduler::Node::decode(&entry.value) else {
        return true;
    };
    if !native.ready {
        return false;
    }
    let Some(hb_ms) = native
        .labels
        .get("tachyk.io/heartbeat-ms")
        .and_then(|v| v.parse::<u64>().ok())
    else {
        return true;
    };
    let now_ms = (now_ns() / 1_000_000) as u64;
    now_ms.saturating_sub(hb_ms) <= NODE_HEARTBEAT_STALE_MS
}

/// Evicts controller-owned pods stuck on nodes whose agent heartbeat has expired
/// (> `NODE_HEARTBEAT_STALE_MS`) whenever at least one healthy node remains, allowing
/// owning controllers (ReplicaSet/Deployment/StatefulSet) to recreate them on live nodes.
fn evict_pods_on_stale_nodes(
    store: &Store,
    endpoint_registry: &tachyk_net::EndpointRegistry,
    token_signer: &TokenSigner,
    api_port: u16,
) {
    let now_ms = (now_ns() / 1_000_000) as u64;
    let mut stale_nodes = std::collections::HashSet::new();
    let mut live_nodes = 0usize;
    for entry in store.list_prefix(b"nodes/") {
        let Ok(native) = tachyk_scheduler::Node::decode(&entry.value) else {
            continue;
        };
        let Some(hb_ms) = native
            .labels
            .get("tachyk.io/heartbeat-ms")
            .and_then(|v| v.parse::<u64>().ok())
        else {
            continue;
        };
        if native.ready && now_ms.saturating_sub(hb_ms) <= NODE_HEARTBEAT_STALE_MS {
            live_nodes += 1;
        } else if now_ms.saturating_sub(hb_ms) > NODE_HEARTBEAT_STALE_MS {
            stale_nodes.insert(native.name);
        }
    }
    if stale_nodes.is_empty() || live_nodes == 0 {
        return;
    }

    let ts = now_rfc3339();
    let mut evicted_any = false;
    for entry in store.list_prefix(b"k8s/v1/pods/") {
        let Ok(pod) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        if pod.pointer("/metadata/deletionTimestamp").is_some() {
            continue;
        }
        let phase = pod
            .pointer("/status/phase")
            .and_then(Value::as_str)
            .unwrap_or("");
        if matches!(phase, "Succeeded" | "Failed") {
            continue;
        }
        let Some(node_name) = pod.pointer("/spec/nodeName").and_then(Value::as_str) else {
            continue;
        };
        if !stale_nodes.contains(node_name) {
            continue;
        }
        let has_controller = pod
            .pointer("/metadata/ownerReferences")
            .and_then(Value::as_array)
            .is_some_and(|refs| {
                refs.iter()
                    .any(|r| r.get("controller").and_then(Value::as_bool) == Some(true))
            });
        if !has_controller {
            continue;
        }
        let Some(ns) = pod.pointer("/metadata/namespace").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = pod.pointer("/metadata/name").and_then(Value::as_str) else {
            continue;
        };
        let _ = store.delete(&entry.key);
        delete_bridged_native_pod(store, ns, name);
        crate::networking::on_pod_deleted(store, endpoint_registry, ns, name, &ts);
        crate::controllers::reconcile_on_pod_deleted(store, endpoint_registry, ns, &pod, &ts);
        evicted_any = true;
    }
    if evicted_any {
        schedule_pending_pods(store, token_signer, api_port);
    }
}

fn is_node_ready_and_schedulable(node: &Value) -> bool {
    if node
        .get("spec")
        .and_then(|s| s.get("unschedulable"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return false;
    }
    node.get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some("Ready")
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

fn node_matches_selector(node: &Value, pod: &Value) -> bool {
    let Some(sel) = pod
        .get("spec")
        .and_then(|s| s.get("nodeSelector"))
        .and_then(Value::as_object)
    else {
        return true;
    };
    if sel.is_empty() {
        return true;
    }
    let Some(labels) = node
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    sel.iter().all(|(k, v)| labels.get(k) == Some(v))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostPortClaim {
    host_ip: String,
    host_port: i64,
    protocol: String,
}

impl HostPortClaim {
    fn conflicts_with(&self, other: &Self) -> bool {
        if self.host_port != other.host_port {
            return false;
        }
        if !self.protocol.eq_ignore_ascii_case(&other.protocol) {
            return false;
        }
        self.host_ip == "0.0.0.0" || other.host_ip == "0.0.0.0" || self.host_ip == other.host_ip
    }
}

fn extract_pod_host_ports(pod: &Value) -> Vec<HostPortClaim> {
    let mut out = Vec::new();
    let Some(spec) = pod.get("spec") else {
        return out;
    };
    for field in ["containers", "initContainers"] {
        let Some(containers) = spec.get(field).and_then(Value::as_array) else {
            continue;
        };
        for c in containers {
            let Some(ports) = c.get("ports").and_then(Value::as_array) else {
                continue;
            };
            for p in ports {
                let hp = p.get("hostPort").and_then(Value::as_i64).unwrap_or(0);
                if hp <= 0 {
                    continue;
                }
                let host_ip = p
                    .get("hostIP")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("0.0.0.0")
                    .to_string();
                let protocol = p
                    .get("protocol")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("TCP")
                    .to_ascii_uppercase();
                out.push(HostPortClaim {
                    host_ip,
                    host_port: hp,
                    protocol,
                });
            }
        }
    }
    out
}

fn pod_effective_resource_requests(pod: &Value) -> (u64, u64) {
    let Some(spec) = pod.get("spec") else {
        return (0, 0);
    };
    let mut sum_cpu = 0u64;
    let mut sum_mem = 0u64;
    if let Some(containers) = spec.get("containers").and_then(Value::as_array) {
        for c in containers {
            if let Some(req) = c.get("resources").and_then(|r| r.get("requests")) {
                if let Some(v) = req
                    .get("cpu")
                    .and_then(Value::as_str)
                    .and_then(parse_cpu_millicores)
                {
                    sum_cpu = sum_cpu.saturating_add(v);
                }
                if let Some(v) = req
                    .get("memory")
                    .and_then(Value::as_str)
                    .and_then(parse_memory_bytes)
                {
                    sum_mem = sum_mem.saturating_add(v);
                }
            }
        }
    }
    if let Some(inits) = spec.get("initContainers").and_then(Value::as_array) {
        for c in inits {
            if let Some(req) = c.get("resources").and_then(|r| r.get("requests")) {
                if let Some(v) = req
                    .get("cpu")
                    .and_then(Value::as_str)
                    .and_then(parse_cpu_millicores)
                {
                    sum_cpu = sum_cpu.max(v);
                }
                if let Some(v) = req
                    .get("memory")
                    .and_then(Value::as_str)
                    .and_then(parse_memory_bytes)
                {
                    sum_mem = sum_mem.max(v);
                }
            }
        }
    }
    (sum_cpu, sum_mem)
}

fn is_standard_k8s_resource(name: &str) -> bool {
    matches!(name, "cpu" | "memory" | "pods" | "ephemeral-storage")
        || name.starts_with("hugepages-")
}

/// Parses a Kubernetes scalar extended resource `Quantity` into whole units.
/// Supports plain integers (`"200"`), DecimalSI suffixes (`"1k"` -> 1000, `"2M"`, `"1G"`, ...),
/// BinarySI suffixes (`"1Ki"` -> 1024, `"2Mi"`, ...), and scientific notation (`"1e3"`).
fn parse_extended_resource_qty(val: &Value) -> Option<u64> {
    match val {
        Value::Number(n) => n.as_u64(),
        Value::String(raw) => {
            let s = raw.trim();
            if s.is_empty() {
                return None;
            }
            if let Ok(v) = s.parse::<u64>() {
                return Some(v);
            }
            // BinarySI suffixes (Ki, Mi, Gi, Ti, Pi, Ei)
            let binary_suffixes: [(&str, u64); 6] = [
                ("Ki", 1u64 << 10),
                ("Mi", 1u64 << 20),
                ("Gi", 1u64 << 30),
                ("Ti", 1u64 << 40),
                ("Pi", 1u64 << 50),
                ("Ei", 1u64 << 60),
            ];
            for (suf, mult) in binary_suffixes {
                if let Some(num) = s.strip_suffix(suf) {
                    return num.trim().parse::<u64>().ok()?.checked_mul(mult);
                }
            }
            // DecimalSI suffixes (k, M, G, T, P, E)
            let decimal_suffixes: [(&str, u64); 6] = [
                ("k", 1_000),
                ("M", 1_000_000),
                ("G", 1_000_000_000),
                ("T", 1_000_000_000_000),
                ("P", 1_000_000_000_000_000),
                ("E", 1_000_000_000_000_000_000),
            ];
            for (suf, mult) in decimal_suffixes {
                if let Some(num) = s.strip_suffix(suf) {
                    return num.trim().parse::<u64>().ok()?.checked_mul(mult);
                }
            }
            // Scientific notation (e.g. "1e3", "2E+3")
            if let Some((base_s, exp_s)) = s.split_once(['e', 'E']) {
                let base = base_s.trim().parse::<u64>().ok()?;
                let exp: u32 = exp_s.trim().trim_start_matches('+').parse::<u32>().ok()?;
                let mult = 10u64.checked_pow(exp)?;
                return base.checked_mul(mult);
            }
            None
        }
        _ => None,
    }
}

pub(crate) fn pod_effective_extended_resources(pod: &Value) -> BTreeMap<String, u64> {
    let Some(spec) = pod.get("spec") else {
        return BTreeMap::new();
    };
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    if let Some(containers) = spec.get("containers").and_then(Value::as_array) {
        for c in containers {
            let Some(res) = c.get("resources") else {
                continue;
            };
            let mut per_container: BTreeMap<String, u64> = BTreeMap::new();
            for field in ["requests", "limits"] {
                if let Some(map) = res.get(field).and_then(Value::as_object) {
                    for (k, v) in map {
                        if !is_standard_k8s_resource(k)
                            && let Some(qty) = parse_extended_resource_qty(v)
                            && qty > 0
                        {
                            let slot = per_container.entry(k.clone()).or_insert(0);
                            *slot = (*slot).max(qty);
                        }
                    }
                }
            }
            for (k, qty) in per_container {
                *totals.entry(k).or_insert(0) =
                    totals.get(&k).copied().unwrap_or(0).saturating_add(qty);
            }
        }
    }
    if let Some(init_containers) = spec.get("initContainers").and_then(Value::as_array) {
        for ic in init_containers {
            let Some(res) = ic.get("resources") else {
                continue;
            };
            for field in ["requests", "limits"] {
                if let Some(map) = res.get(field).and_then(Value::as_object) {
                    for (k, v) in map {
                        if !is_standard_k8s_resource(k)
                            && let Some(qty) = parse_extended_resource_qty(v)
                            && qty > 0
                        {
                            let slot = totals.entry(k.clone()).or_insert(0);
                            *slot = (*slot).max(qty);
                        }
                    }
                }
            }
        }
    }
    totals
}

#[derive(Debug, Clone, Default)]
struct NodeAllocatable {
    cpu: Option<u64>,
    mem: Option<u64>,
    pods: Option<u64>,
    extended: BTreeMap<String, u64>,
}

fn node_allocatable_limits(node: &Value) -> NodeAllocatable {
    let alloc = node.get("status").and_then(|s| s.get("allocatable"));
    let cpu = alloc
        .and_then(|a| a.get("cpu"))
        .and_then(Value::as_str)
        .and_then(parse_cpu_millicores)
        .filter(|&v| v > 0);
    let mem = alloc
        .and_then(|a| a.get("memory"))
        .and_then(Value::as_str)
        .and_then(parse_memory_bytes)
        .filter(|&v| v > 0);
    let pods = alloc
        .and_then(|a| a.get("pods"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v > 0);
    let mut extended = BTreeMap::new();
    if let Some(map) = alloc.and_then(Value::as_object) {
        for (k, v) in map {
            if !is_standard_k8s_resource(k)
                && let Some(qty) = parse_extended_resource_qty(v)
                && qty > 0
            {
                extended.insert(k.clone(), qty);
            }
        }
    }
    if let Some(cap_map) = node
        .get("status")
        .and_then(|s| s.get("capacity"))
        .and_then(Value::as_object)
    {
        for (k, v) in cap_map {
            if !is_standard_k8s_resource(k)
                && !extended.contains_key(k)
                && let Some(qty) = parse_extended_resource_qty(v)
                && qty > 0
            {
                extended.insert(k.clone(), qty);
            }
        }
    }
    NodeAllocatable {
        cpu,
        mem,
        pods,
        extended,
    }
}

fn node_matches_required_affinity(node: &Value, pod: &Value) -> bool {
    let Some(terms) = pod
        .get("spec")
        .and_then(|s| s.get("affinity"))
        .and_then(|a| a.get("nodeAffinity"))
        .and_then(|na| na.get("requiredDuringSchedulingIgnoredDuringExecution"))
        .and_then(|r| r.get("nodeSelectorTerms"))
        .and_then(Value::as_array)
    else {
        return true;
    };
    if terms.is_empty() {
        return true;
    }
    let labels = node
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object);
    terms.iter().any(|term| {
        let exprs = term
            .get("matchExpressions")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        exprs.iter().all(|expr| {
            let Some(key) = expr.get("key").and_then(Value::as_str) else {
                return true;
            };
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            let vals: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let actual = labels.and_then(|m| m.get(key)).and_then(Value::as_str);
            match op {
                "In" => actual.is_some_and(|v| vals.contains(&v)),
                "NotIn" => actual.is_none_or(|v| !vals.contains(&v)),
                "Exists" => actual.is_some(),
                "DoesNotExist" => actual.is_none(),
                "Gt" => actual
                    .and_then(|v| v.parse::<i64>().ok())
                    .zip(vals.first().and_then(|v| v.parse::<i64>().ok()))
                    .is_some_and(|(a, b)| a > b),
                "Lt" => actual
                    .and_then(|v| v.parse::<i64>().ok())
                    .zip(vals.first().and_then(|v| v.parse::<i64>().ok()))
                    .is_some_and(|(a, b)| a < b),
                _ => false,
            }
        })
    })
}

fn pod_tolerates_node_taints(node: &Value, pod: &Value) -> bool {
    let Some(taints) = node
        .get("spec")
        .and_then(|s| s.get("taints"))
        .and_then(Value::as_array)
    else {
        return true;
    };
    let tolerations = pod
        .get("spec")
        .and_then(|s| s.get("tolerations"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    for taint in taints {
        let effect = taint.get("effect").and_then(Value::as_str).unwrap_or("");
        if effect != "NoSchedule" && effect != "NoExecute" {
            continue;
        }
        let t_key = taint.get("key").and_then(Value::as_str).unwrap_or("");
        let t_val = taint.get("value").and_then(Value::as_str).unwrap_or("");
        let tolerated = tolerations.iter().any(|tol| {
            let tol_effect = tol.get("effect").and_then(Value::as_str).unwrap_or("");
            if !tol_effect.is_empty() && tol_effect != effect {
                return false;
            }
            let tol_op = tol
                .get("operator")
                .and_then(Value::as_str)
                .unwrap_or("Equal");
            let tol_key = tol.get("key").and_then(Value::as_str).unwrap_or("");
            if tol_op == "Exists" && tol_key.is_empty() {
                return true;
            }
            if tol_key != t_key {
                return false;
            }
            if tol_op == "Exists" {
                return true;
            }
            let tol_val = tol.get("value").and_then(Value::as_str).unwrap_or("");
            tol_val == t_val
        });
        if !tolerated {
            return false;
        }
    }
    true
}

/// Tracks active NoExecute node taints and evicts bound pods whose tolerationSeconds
/// (evaluated as the minimum across all matching NoExecute taints on the node) have elapsed.
#[derive(Default)]
pub(crate) struct NoExecuteTaintManager {
    taint_first_seen:
        parking_lot::Mutex<std::collections::HashMap<(String, String, String), std::time::Instant>>,
}

impl NoExecuteTaintManager {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

fn toleration_matches_no_execute_taint(tol: &Value, t_key: &str, t_val: &str) -> bool {
    let tol_effect = tol.get("effect").and_then(Value::as_str).unwrap_or("");
    if !tol_effect.is_empty() && tol_effect != "NoExecute" {
        return false;
    }
    let tol_op = tol
        .get("operator")
        .and_then(Value::as_str)
        .unwrap_or("Equal");
    let tol_key = tol.get("key").and_then(Value::as_str).unwrap_or("");
    if tol_op == "Exists" && tol_key.is_empty() {
        return true;
    }
    if tol_key != t_key {
        return false;
    }
    if tol_op == "Exists" {
        return true;
    }
    let tol_val = tol.get("value").and_then(Value::as_str).unwrap_or("");
    tol_val == t_val
}

/// Reconciles NoExecute taints across all Nodes and evicts pods whose toleration window has
/// expired (using the minimum tolerationSeconds across all active NoExecute taints on the node).
/// Removing a taint clears its tracked timestamp and cancels any pending eviction.
pub(crate) fn reconcile_no_execute_taints(
    store: &Store,
    mgr: &NoExecuteTaintManager,
    now: std::time::Instant,
    ts: &str,
) -> usize {
    let mut active_by_node: std::collections::HashMap<String, Vec<(String, String)>> =
        std::collections::HashMap::new();
    let mut active_keys: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();

    for entry in store.list_prefix(b"k8s/v1/nodes/_cluster/") {
        let Ok(node) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let Some(node_name) = node
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(taints) = node
            .get("spec")
            .and_then(|s| s.get("taints"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for taint in taints {
            if taint.get("effect").and_then(Value::as_str) != Some("NoExecute") {
                continue;
            }
            let t_key = taint
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let t_val = taint
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            active_keys.insert((node_name.to_string(), t_key.clone(), t_val.clone()));
            active_by_node
                .entry(node_name.to_string())
                .or_default()
                .push((t_key, t_val));
        }
    }

    let taint_times: std::collections::HashMap<(String, String, String), std::time::Instant> = {
        let mut seen = mgr.taint_first_seen.lock();
        seen.retain(|k, _| active_keys.contains(k));
        for k in &active_keys {
            seen.entry(k.clone()).or_insert(now);
        }
        if active_by_node.is_empty() {
            return 0;
        }
        seen.clone()
    };

    let mut evicted = 0usize;
    for entry in store.list_prefix(b"k8s/v1/pods/") {
        let Ok(mut pod) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let Some(node_name) = pod
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(node_taints) = active_by_node.get(node_name) else {
            continue;
        };
        let phase = pod
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if phase == "Succeeded" || phase == "Failed" {
            continue;
        }
        if pod
            .get("metadata")
            .and_then(|m| m.get("deletionTimestamp"))
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
        {
            continue;
        }

        let tolerations = pod
            .get("spec")
            .and_then(|s| s.get("tolerations"))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut evict_now = false;
        let mut min_deadline: Option<std::time::Instant> = None;

        for (t_key, t_val) in node_taints {
            let matching: Vec<&Value> = tolerations
                .iter()
                .filter(|tol| toleration_matches_no_execute_taint(tol, t_key, t_val))
                .collect();
            if matching.is_empty() {
                evict_now = true;
                break;
            }
            if matching.iter().any(|tol| {
                tol.get("tolerationSeconds").is_none()
                    || tol.get("tolerationSeconds").is_some_and(Value::is_null)
            }) {
                // At least one matching toleration has no expiration -> tolerated indefinitely.
                continue;
            }
            let max_secs = matching
                .iter()
                .filter_map(|tol| tol.get("tolerationSeconds").and_then(Value::as_i64))
                .max()
                .unwrap_or(0)
                .max(0) as u64;
            let first_seen = taint_times
                .get(&(node_name.to_string(), t_key.clone(), t_val.clone()))
                .copied()
                .unwrap_or(now);
            let deadline = first_seen + std::time::Duration::from_secs(max_secs);
            min_deadline = Some(match min_deadline {
                Some(cur) => cur.min(deadline),
                None => deadline,
            });
        }

        if evict_now || min_deadline.is_some_and(|d| now >= d) {
            let ns = pod
                .get("metadata")
                .and_then(|m| m.get("namespace"))
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_string();
            let pname = pod
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if let Some(root) = pod.as_object_mut() {
                let st = root
                    .entry("status".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(stm) = st.as_object_mut() {
                    let conds = stm
                        .entry("conditions".to_string())
                        .or_insert_with(|| Value::Array(Vec::new()));
                    if let Some(arr) = conds.as_array_mut() {
                        arr.retain(|c| {
                            c.get("type").and_then(Value::as_str) != Some("DisruptionTarget")
                        });
                        arr.push(json!({
                            "type": "DisruptionTarget",
                            "status": "True",
                            "lastTransitionTime": ts,
                            "reason": "DeletionByTaintManager",
                            "message": "Taint manager: deleting due to NoExecute taint"
                        }));
                    }
                }
            }
            let has_fins = pod
                .get("metadata")
                .and_then(|m| m.get("finalizers"))
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            if has_fins {
                if let Some(md) = pod.get_mut("metadata").and_then(Value::as_object_mut) {
                    md.insert(
                        "deletionTimestamp".to_string(),
                        Value::String(ts.to_string()),
                    );
                    md.insert(
                        "resourceVersion".to_string(),
                        Value::String((store.status().revision + 1).to_string()),
                    );
                }
                if let Ok(encoded) = serde_json::to_vec(&pod) {
                    let _ = store.put(entry.key.to_vec(), encoded);
                }
            } else {
                let _ = store.delete(&entry.key);
                if !pname.is_empty() {
                    delete_bridged_native_pod(store, &ns, &pname);
                }
            }
            evicted += 1;
        }
    }
    evicted
}

#[derive(Debug, Clone)]
struct BoundPodSummary {
    store_key: String,
    namespace: String,
    name: String,
    priority: i64,
    cpu_millis: u64,
    mem_bytes: u64,
    extended_resources: BTreeMap<String, u64>,
    host_ports: Vec<HostPortClaim>,
    pod: Value,
}

fn collect_active_bound_pods_by_node(
    store: &Store,
    exclude_ns: &str,
    exclude_name: &str,
) -> HashMap<String, Vec<BoundPodSummary>> {
    let mut by_node: HashMap<String, Vec<BoundPodSummary>> = HashMap::new();
    for entry in store.list_prefix(b"k8s/v1/pods/") {
        let Ok(p) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        if p.get("metadata")
            .and_then(|m| m.get("deletionTimestamp"))
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
        {
            continue;
        }
        let phase = p
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if matches!(phase, "Succeeded" | "Failed") {
            continue;
        }
        let Some(node_name) = p
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let p_ns = p
            .get("metadata")
            .and_then(|m| m.get("namespace"))
            .and_then(Value::as_str)
            .unwrap_or("default");
        let p_name = p
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if p_ns == exclude_ns && p_name == exclude_name {
            continue;
        }
        let (cpu_millis, mem_bytes) = pod_effective_resource_requests(&p);
        let extended_resources = pod_effective_extended_resources(&p);
        let priority = p
            .get("spec")
            .and_then(|s| s.get("priority"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let host_ports = extract_pod_host_ports(&p);
        let store_key = String::from_utf8_lossy(&entry.key).into_owned();
        by_node
            .entry(node_name.to_string())
            .or_default()
            .push(BoundPodSummary {
                store_key,
                namespace: p_ns.to_string(),
                name: p_name.to_string(),
                priority,
                cpu_millis,
                mem_bytes,
                extended_resources,
                host_ports,
                pod: p,
            });
    }
    by_node
}

fn node_fits_dynamic(
    alloc: &NodeAllocatable,
    bound: &[BoundPodSummary],
    req_cpu: u64,
    req_mem: u64,
    req_ext: &BTreeMap<String, u64>,
    req_ports: &[HostPortClaim],
) -> Result<(), String> {
    let used_cpu: u64 = bound.iter().map(|b| b.cpu_millis).sum();
    let used_mem: u64 = bound.iter().map(|b| b.mem_bytes).sum();
    let used_pods = bound.len() as u64;
    if let Some(max_cpu) = alloc.cpu
        && used_cpu.saturating_add(req_cpu) > max_cpu
    {
        return Err("Insufficient cpu".to_string());
    }
    if let Some(max_mem) = alloc.mem
        && used_mem.saturating_add(req_mem) > max_mem
    {
        return Err("Insufficient memory".to_string());
    }
    if let Some(max_pods) = alloc.pods
        && used_pods.saturating_add(1) > max_pods
    {
        return Err("Too many pods".to_string());
    }
    for (res, &req) in req_ext {
        if req == 0 {
            continue;
        }
        let max_qty = alloc.extended.get(res).copied().unwrap_or(0);
        let used_qty: u64 = bound
            .iter()
            .map(|b| b.extended_resources.get(res).copied().unwrap_or(0))
            .sum();
        if used_qty.saturating_add(req) > max_qty {
            return Err(format!("Insufficient {res}"));
        }
    }
    for rp in req_ports {
        for bp in bound {
            if bp.host_ports.iter().any(|hp| hp.conflicts_with(rp)) {
                return Err(
                    "node(s) didn't have free ports for the requested pod ports".to_string()
                );
            }
        }
    }
    Ok(())
}

enum ScheduleDecision {
    NoNodes,
    Bind(String),
    PreemptAndBind {
        node: String,
        victims: Vec<BoundPodSummary>,
    },
    Unschedulable(String),
}

fn evaluate_scheduling_for_pod(
    store: &Store,
    ns: &str,
    name: &str,
    pod: &Value,
) -> ScheduleDecision {
    let nodes: Vec<(String, Value)> = store
        .list_prefix(b"k8s/v1/nodes/_cluster/")
        .into_iter()
        .filter_map(|e| serde_json::from_slice::<Value>(&e.value).ok())
        .filter_map(|n| {
            let nname = n
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?
                .to_string();
            Some((nname, n))
        })
        .collect();

    if nodes.is_empty() {
        return ScheduleDecision::NoNodes;
    }

    let (req_cpu, req_mem) = pod_effective_resource_requests(pod);
    let req_ext = pod_effective_extended_resources(pod);
    let req_ports = extract_pod_host_ports(pod);
    let bound_by_node = collect_active_bound_pods_by_node(store, ns, name);

    let mut static_candidates: Vec<(String, NodeAllocatable)> = Vec::new();
    let mut fitting_candidates: Vec<(usize, String)> = Vec::new();
    let mut failure_reasons: Vec<String> = Vec::new();

    for (nname, node) in &nodes {
        if !is_node_ready_and_schedulable(node) || !is_node_heartbeat_fresh(store, nname) {
            failure_reasons.push("node(s) were unschedulable".to_string());
            continue;
        }
        if !node_matches_selector(node, pod) {
            failure_reasons.push("node(s) didn't match Pod's node affinity/selector".to_string());
            continue;
        }
        if !node_matches_required_affinity(node, pod) {
            failure_reasons.push("node(s) didn't match Pod's node affinity/selector".to_string());
            continue;
        }
        if !pod_tolerates_node_taints(node, pod) {
            failure_reasons.push("node(s) had untolerated taint".to_string());
            continue;
        }
        let alloc = node_allocatable_limits(node);
        let bound = bound_by_node.get(nname).map(Vec::as_slice).unwrap_or(&[]);
        match node_fits_dynamic(&alloc, bound, req_cpu, req_mem, &req_ext, &req_ports) {
            Ok(()) => fitting_candidates.push((bound.len(), nname.clone())),
            Err(reason) => {
                failure_reasons.push(reason);
                static_candidates.push((nname.clone(), alloc));
            }
        }
    }

    if let Some((_, best_node)) = fitting_candidates
        .into_iter()
        .min_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
    {
        return ScheduleDecision::Bind(best_node);
    }

    let preemption_policy = pod
        .get("spec")
        .and_then(|s| s.get("preemptionPolicy"))
        .and_then(Value::as_str)
        .unwrap_or("PreemptLowerPriority");
    let pod_priority = pod
        .get("spec")
        .and_then(|s| s.get("priority"))
        .and_then(Value::as_i64)
        .unwrap_or(0);

    if preemption_policy != "Never" && !static_candidates.is_empty() {
        let mut best: Option<(i64, usize, String, Vec<BoundPodSummary>)> = None;
        for (nname, alloc) in &static_candidates {
            if node_fits_dynamic(alloc, &[], req_cpu, req_mem, &req_ext, &req_ports).is_err() {
                continue;
            }
            let bound = bound_by_node.get(nname).map(Vec::as_slice).unwrap_or(&[]);
            let mut lower: Vec<BoundPodSummary> = bound
                .iter()
                .filter(|b| b.priority < pod_priority)
                .cloned()
                .collect();
            if lower.is_empty() {
                continue;
            }
            let higher_or_equal: Vec<BoundPodSummary> = bound
                .iter()
                .filter(|b| b.priority >= pod_priority)
                .cloned()
                .collect();
            if node_fits_dynamic(
                alloc,
                &higher_or_equal,
                req_cpu,
                req_mem,
                &req_ext,
                &req_ports,
            )
            .is_err()
            {
                continue;
            }
            lower.sort_by_key(|b| {
                let port_conflict = b
                    .host_ports
                    .iter()
                    .any(|hp| req_ports.iter().any(|rp| hp.conflicts_with(rp)));
                (!port_conflict, b.priority)
            });

            let mut victims = Vec::new();
            let mut remaining = bound.to_vec();
            for cand in lower {
                if node_fits_dynamic(alloc, &remaining, req_cpu, req_mem, &req_ext, &req_ports)
                    .is_ok()
                {
                    break;
                }
                remaining.retain(|r| r.store_key != cand.store_key);
                victims.push(cand);
            }
            if !victims.is_empty()
                && node_fits_dynamic(alloc, &remaining, req_cpu, req_mem, &req_ext, &req_ports)
                    .is_ok()
            {
                // Reprieve victims whose removal is not required. Candidates are
                // removed lowest priority first, so a lower-priority pod that does
                // not release the contended resource can be selected before the pod
                // that does. Put such pods back, highest priority first, whenever
                // the preemptor still fits without them.
                let mut reprieve_order: Vec<usize> = (0..victims.len()).collect();
                reprieve_order.sort_by_key(|&i| std::cmp::Reverse(victims[i].priority));
                let mut reprieved = vec![false; victims.len()];
                for i in reprieve_order {
                    remaining.push(victims[i].clone());
                    if node_fits_dynamic(alloc, &remaining, req_cpu, req_mem, &req_ext, &req_ports)
                        .is_ok()
                    {
                        reprieved[i] = true;
                    } else {
                        remaining.retain(|r| r.store_key != victims[i].store_key);
                    }
                }
                if reprieved.iter().any(|r| *r) {
                    victims = victims
                        .into_iter()
                        .zip(reprieved)
                        .filter_map(|(v, dropped)| if dropped { None } else { Some(v) })
                        .collect();
                }
                let max_prio = victims.iter().map(|v| v.priority).max().unwrap_or(i64::MIN);
                let count = victims.len();
                let replace = match &best {
                    None => true,
                    Some((b_prio, b_cnt, _, _)) => (max_prio, count) < (*b_prio, *b_cnt),
                };
                if replace {
                    best = Some((max_prio, count, nname.clone(), victims));
                }
            }
        }
        if let Some((_, _, node, victims)) = best {
            return ScheduleDecision::PreemptAndBind { node, victims };
        }
    }

    let summary = if failure_reasons.is_empty() {
        format!("0/{} nodes are available", nodes.len())
    } else {
        format!(
            "0/{} nodes are available: {}",
            nodes.len(),
            failure_reasons[0]
        )
    };
    ScheduleDecision::Unschedulable(summary)
}

fn evict_preempted_victim(store: &Store, victim: &BoundPodSummary, ts: &str) -> bool {
    let mut updated = victim.pod.clone();
    let has_finalizers = updated
        .get("metadata")
        .and_then(|m| m.get("finalizers"))
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());

    if let Some(root) = updated.as_object_mut() {
        let status = root
            .entry("status".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(stm) = status.as_object_mut() {
            let mut conds = stm
                .get("conditions")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            upsert_condition_with_reason(
                &mut conds,
                "DisruptionTarget",
                "True",
                Some("PreemptionByScheduler"),
                Some("Preempting in order to accommodate a higher priority pod"),
                ts,
            );
            stm.insert("conditions".to_string(), Value::Array(conds));
        }
        if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
            if has_finalizers {
                md.entry("deletionTimestamp".to_string())
                    .or_insert_with(|| Value::String(ts.to_string()));
            }
            md.insert(
                "resourceVersion".to_string(),
                Value::String((store.current_revision() + 1).to_string()),
            );
        }
    }
    if let Ok(encoded) = serde_json::to_vec(&updated) {
        let _ = store.put(victim.store_key.as_bytes().to_vec(), encoded);
    }
    delete_bridged_native_pod(store, &victim.namespace, &victim.name);
    if !has_finalizers {
        let _ = store.delete(victim.store_key.as_bytes());
        true
    } else {
        false
    }
}

fn upsert_condition(conditions: &mut Vec<Value>, cond_type: &str, status: &str, ts: &str) {
    upsert_condition_with_reason(conditions, cond_type, status, None, None, ts);
}

fn upsert_condition_with_reason(
    conditions: &mut Vec<Value>,
    cond_type: &str,
    status: &str,
    reason: Option<&str>,
    message: Option<&str>,
    ts: &str,
) {
    for c in conditions.iter_mut() {
        if c.get("type").and_then(Value::as_str) == Some(cond_type) {
            if let Some(m) = c.as_object_mut() {
                if m.get("status").and_then(Value::as_str) != Some(status) {
                    m.insert("status".to_string(), Value::String(status.to_string()));
                    m.insert(
                        "lastTransitionTime".to_string(),
                        Value::String(ts.to_string()),
                    );
                }
                match reason {
                    Some(r) => {
                        m.insert("reason".to_string(), Value::String(r.to_string()));
                    }
                    None => {
                        m.remove("reason");
                    }
                }
                match message {
                    Some(msg) => {
                        m.insert("message".to_string(), Value::String(msg.to_string()));
                    }
                    None => {
                        m.remove("message");
                    }
                }
            }
            return;
        }
    }
    let mut entry = Map::new();
    entry.insert("type".to_string(), Value::String(cond_type.to_string()));
    entry.insert("status".to_string(), Value::String(status.to_string()));
    entry.insert("lastProbeTime".to_string(), Value::Null);
    entry.insert(
        "lastTransitionTime".to_string(),
        Value::String(ts.to_string()),
    );
    if let Some(r) = reason {
        entry.insert("reason".to_string(), Value::String(r.to_string()));
    }
    if let Some(msg) = message {
        entry.insert("message".to_string(), Value::String(msg.to_string()));
    }
    conditions.push(Value::Object(entry));
}

fn expand_k8s_vars(input: &str, env: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                out.push('$');
                i += 2;
                continue;
            }
            if i + 1 < bytes.len()
                && bytes[i + 1] == b'('
                && let Some(close_rel) = input[i + 2..].find(')')
            {
                let var_name = &input[i + 2..i + 2 + close_rel];
                if let Some(val) = env.get(var_name) {
                    out.push_str(val);
                } else {
                    out.push_str(&input[i..i + 2 + close_rel + 1]);
                }
                i += 2 + close_rel + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(crate) fn validate_sub_path(sub_path: &str) -> Result<(), String> {
    if sub_path.is_empty() {
        return Ok(());
    }
    if sub_path.starts_with('/') || sub_path.starts_with('\\') {
        return Err(format!("subPath {sub_path:?} must not be an absolute path"));
    }
    if sub_path.contains('`') {
        return Err(format!("subPath {sub_path:?} must not contain backticks"));
    }
    for comp in sub_path.split(['/', '\\']) {
        if comp == ".." {
            return Err(format!("subPath {sub_path:?} must not contain '..'"));
        }
    }
    Ok(())
}

fn format_downward_map(map: Option<&Map<String, Value>>) -> String {
    let Some(m) = map else {
        return String::new();
    };
    let mut sorted: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in m {
        if let Some(s) = v.as_str() {
            sorted.insert(k.as_str(), s);
        }
    }
    let mut lines = Vec::with_capacity(sorted.len());
    for (k, v) in sorted {
        let escaped = serde_json::to_string(v).unwrap_or_else(|_| format!("\"{v}\""));
        lines.push(format!("{k}={escaped}"));
    }
    lines.join("\n")
}

fn resolve_pod_field_path(pod: &Value, ns: &str, name: &str, field_path: &str) -> String {
    match field_path {
        "metadata.name" => name.to_string(),
        "metadata.namespace" => ns.to_string(),
        "metadata.uid" => pod
            .get("metadata")
            .and_then(|m| m.get("uid"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "metadata.labels" => format_downward_map(
            pod.get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(Value::as_object),
        ),
        "metadata.annotations" => format_downward_map(
            pod.get("metadata")
                .and_then(|m| m.get("annotations"))
                .and_then(Value::as_object),
        ),
        "spec.nodeName" => pod
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "spec.serviceAccountName" => pod
            .get("spec")
            .and_then(|s| s.get("serviceAccountName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string(),
        "status.podIP" => pod
            .get("status")
            .and_then(|s| s.get("podIP"))
            .and_then(Value::as_str)
            .unwrap_or("127.0.0.1")
            .to_string(),
        "status.podIPs" => pod
            .get("status")
            .and_then(|s| s.get("podIPs"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.get("ip").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                pod.get("status")
                    .and_then(|s| s.get("podIP"))
                    .and_then(Value::as_str)
                    .unwrap_or("127.0.0.1")
                    .to_string()
            }),
        "status.hostIP" => pod
            .get("status")
            .and_then(|s| s.get("hostIP"))
            .and_then(Value::as_str)
            .unwrap_or("127.0.0.1")
            .to_string(),
        "status.hostIPs" => pod
            .get("status")
            .and_then(|s| s.get("hostIPs"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.get("ip").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                pod.get("status")
                    .and_then(|s| s.get("hostIP"))
                    .and_then(Value::as_str)
                    .unwrap_or("127.0.0.1")
                    .to_string()
            }),
        other => {
            if let Some(key) = other
                .strip_prefix("metadata.labels['")
                .and_then(|s| s.strip_suffix("']"))
            {
                return pod
                    .get("metadata")
                    .and_then(|m| m.get("labels"))
                    .and_then(|l| l.get(key))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
            }
            if let Some(key) = other
                .strip_prefix("metadata.annotations['")
                .and_then(|s| s.strip_suffix("']"))
            {
                return pod
                    .get("metadata")
                    .and_then(|m| m.get("annotations"))
                    .and_then(|a| a.get(key))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
            }
            String::new()
        }
    }
}

fn load_configmap_entries(
    store: &Store,
    ns: &str,
    cm_name: &str,
    items: Option<&[Value]>,
    default_mode: Option<u32>,
    optional: bool,
) -> Result<Vec<MaterializedFile>, String> {
    let key = format!("k8s/v1/configmaps/{ns}/{cm_name}");
    let Some(entry) = store.get(key.as_bytes()) else {
        if optional {
            return Ok(Vec::new());
        }
        return Err(format!("configmap \"{cm_name}\" not found"));
    };
    let cm: Value = serde_json::from_slice(&entry.value)
        .map_err(|e| format!("invalid configmap {cm_name}: {e}"))?;
    let mut raw_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    if let Some(data) = cm.get("data").and_then(Value::as_object) {
        for (k, v) in data {
            if let Some(s) = v.as_str() {
                raw_map.insert(k.clone(), s.as_bytes().to_vec());
            }
        }
    }
    if let Some(bdata) = cm.get("binaryData").and_then(Value::as_object) {
        for (k, v) in bdata {
            if let Some(s) = v.as_str()
                && let Ok(bytes) = BASE64_STD.decode(s)
            {
                raw_map.insert(k.clone(), bytes);
            }
        }
    }
    project_key_map(
        &raw_map,
        items,
        default_mode,
        optional,
        "configmap",
        cm_name,
    )
}

fn load_secret_entries(
    store: &Store,
    ns: &str,
    secret_name: &str,
    items: Option<&[Value]>,
    default_mode: Option<u32>,
    optional: bool,
) -> Result<Vec<MaterializedFile>, String> {
    let key = format!("k8s/v1/secrets/{ns}/{secret_name}");
    let Some(entry) = store.get(key.as_bytes()) else {
        if optional {
            return Ok(Vec::new());
        }
        return Err(format!("secret \"{secret_name}\" not found"));
    };
    let sec: Value = serde_json::from_slice(&entry.value)
        .map_err(|e| format!("invalid secret {secret_name}: {e}"))?;
    let mut raw_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    if let Some(data) = sec.get("data").and_then(Value::as_object) {
        for (k, v) in data {
            if let Some(s) = v.as_str() {
                let bytes = BASE64_STD
                    .decode(s)
                    .unwrap_or_else(|_| s.as_bytes().to_vec());
                raw_map.insert(k.clone(), bytes);
            }
        }
    }
    if let Some(sdata) = sec.get("stringData").and_then(Value::as_object) {
        for (k, v) in sdata {
            if let Some(s) = v.as_str() {
                raw_map.insert(k.clone(), s.as_bytes().to_vec());
            }
        }
    }
    project_key_map(
        &raw_map,
        items,
        default_mode,
        optional,
        "secret",
        secret_name,
    )
}

fn project_key_map(
    raw_map: &BTreeMap<String, Vec<u8>>,
    items: Option<&[Value]>,
    default_mode: Option<u32>,
    optional: bool,
    kind_label: &str,
    obj_name: &str,
) -> Result<Vec<MaterializedFile>, String> {
    let mut files = Vec::new();
    if let Some(item_list) = items
        && !item_list.is_empty()
    {
        for item in item_list {
            let key = item.get("key").and_then(Value::as_str).unwrap_or("");
            let path = item
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(key);
            let mode = item
                .get("mode")
                .and_then(Value::as_u64)
                .map(|m| m as u32)
                .or(default_mode);
            if let Some(bytes) = raw_map.get(key) {
                files.push(MaterializedFile {
                    path: path.to_string(),
                    content_b64: BASE64_STD.encode(bytes),
                    mode,
                });
            } else if !optional {
                return Err(format!(
                    "key \"{key}\" not found in {kind_label} \"{obj_name}\""
                ));
            }
        }
    } else {
        for (k, bytes) in raw_map {
            files.push(MaterializedFile {
                path: k.clone(),
                content_b64: BASE64_STD.encode(bytes),
                mode: default_mode,
            });
        }
    }
    Ok(files)
}

fn load_downward_api_entries(
    pod: &Value,
    ns: &str,
    name: &str,
    items: &[Value],
    default_mode: Option<u32>,
) -> Vec<MaterializedFile> {
    let mut files = Vec::new();
    for item in items {
        let Some(path) = item
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let mode = item
            .get("mode")
            .and_then(Value::as_u64)
            .map(|m| m as u32)
            .or(default_mode)
            .or(Some(0o644));
        if let Some(fp) = item
            .get("fieldRef")
            .and_then(|f| f.get("fieldPath"))
            .and_then(Value::as_str)
        {
            let val = resolve_pod_field_path(pod, ns, name, fp);
            files.push(MaterializedFile {
                path: path.to_string(),
                content_b64: BASE64_STD.encode(val.as_bytes()),
                mode,
            });
        } else if let Some(rfr) = item.get("resourceFieldRef").and_then(Value::as_object) {
            let empty_c = json!({});
            let first_c = pod
                .get("spec")
                .and_then(|s| s.get("containers"))
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .unwrap_or(&empty_c);
            let val = resolve_resource_field_ref(pod, first_c, rfr);
            files.push(MaterializedFile {
                path: path.to_string(),
                content_b64: BASE64_STD.encode(val.as_bytes()),
                mode,
            });
        }
    }
    files
}

fn should_project_spiffe_svid(pod: &Value, default_enabled: bool) -> bool {
    if let Some(val) = pod
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(SPIFFE_ANNOTATION_KEY))
        .and_then(Value::as_str)
    {
        return match val.trim() {
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" => false,
            _ => default_enabled,
        };
    }
    default_enabled
}

fn should_automount_sa_token(store: &Store, ns: &str, pod: &Value, sa_name: &str) -> bool {
    if let Some(flag) = pod
        .get("spec")
        .and_then(|s| s.get("automountServiceAccountToken"))
        .and_then(Value::as_bool)
    {
        return flag;
    }
    let sa_key = format!("k8s/v1/serviceaccounts/{ns}/{sa_name}");
    if let Some(entry) = store.get(sa_key.as_bytes())
        && let Ok(sa) = serde_json::from_slice::<Value>(&entry.value)
        && let Some(flag) = sa
            .get("automountServiceAccountToken")
            .and_then(Value::as_bool)
    {
        return flag;
    }
    true
}

fn sa_uid_from_store(store: &Store, ns: &str, sa_name: &str) -> String {
    let sa_key = format!("k8s/v1/serviceaccounts/{ns}/{sa_name}");
    store
        .get(sa_key.as_bytes())
        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
        .and_then(|v| {
            v.get("metadata")
                .and_then(|m| m.get("uid"))
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .unwrap_or_default()
}

fn ca_crt_for_namespace(store: &Store, ns: &str) -> String {
    let cm_key = format!("k8s/v1/configmaps/{ns}/kube-root-ca.crt");
    store
        .get(cm_key.as_bytes())
        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
        .and_then(|v| {
            v.get("data")
                .and_then(|d| d.get("ca.crt"))
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| cluster_root_ca_pem().to_string())
}

pub(crate) fn resolve_pod_volumes(
    store: &Store,
    token_signer: &TokenSigner,
    ns: &str,
    name: &str,
    pod: &Value,
) -> Result<(Vec<MaterializedVolume>, bool, bool), String> {
    let sa_name = pod
        .get("spec")
        .and_then(|s| s.get("serviceAccountName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let sa_uid = sa_uid_from_store(store, ns, sa_name);
    let pod_uid = pod
        .get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str);
    let node_name = pod
        .get("spec")
        .and_then(|s| s.get("nodeName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let node_uid = node_name.and_then(|nn| {
        store
            .get(format!("k8s/v1/nodes/_cluster/{nn}").as_bytes())
            .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
            .and_then(|v| {
                v.get("metadata")
                    .and_then(|m| m.get("uid"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            })
    });

    let mut volumes = Vec::new();
    let mut existing_names = std::collections::BTreeSet::new();

    if let Some(vols) = pod
        .get("spec")
        .and_then(|s| s.get("volumes"))
        .and_then(Value::as_array)
    {
        for vol in vols {
            let Some(vname) = vol
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            existing_names.insert(vname.to_string());
            if let Some(ed) = vol.get("emptyDir") {
                let medium = ed
                    .get("medium")
                    .and_then(Value::as_str)
                    .filter(|m| !m.is_empty())
                    .map(ToString::to_string);
                volumes.push(MaterializedVolume {
                    name: vname.to_string(),
                    kind: "emptyDir".to_string(),
                    medium,
                    ..Default::default()
                });
            } else if let Some(pvc_src) =
                vol.get("persistentVolumeClaim").and_then(Value::as_object)
            {
                if let Some(claim_name) = pvc_src
                    .get("claimName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let pvc_key = format!("k8s/v1/persistentvolumeclaims/{ns}/{claim_name}");
                    if let Some(pvc_entry) = store.get(pvc_key.as_bytes())
                        && let Ok(pvc_val) = serde_json::from_slice::<Value>(&pvc_entry.value)
                        && let Some(pv_name) = pvc_val
                            .get("spec")
                            .and_then(|s| s.get("volumeName"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                    {
                        let pv_key = format!("k8s/v1/persistentvolumes/_cluster/{pv_name}");
                        if let Some(pv_entry) = store.get(pv_key.as_bytes())
                            && let Ok(pv_val) = serde_json::from_slice::<Value>(&pv_entry.value)
                        {
                            let backing = pv_val
                                .get("spec")
                                .and_then(|s| {
                                    s.get("local")
                                        .and_then(|l| l.get("path"))
                                        .and_then(Value::as_str)
                                        .or_else(|| {
                                            s.get("hostPath")
                                                .and_then(|h| h.get("path"))
                                                .and_then(Value::as_str)
                                        })
                                        .or_else(|| {
                                            s.get("csi")
                                                .and_then(|c| c.get("volumeAttributes"))
                                                .and_then(|a| a.get("path"))
                                                .and_then(Value::as_str)
                                        })
                                })
                                .filter(|p| !p.is_empty())
                                .map(ToString::to_string);
                            if let Some(host_path) = backing {
                                volumes.push(MaterializedVolume {
                                    name: vname.to_string(),
                                    kind: "persistentVolumeClaim".to_string(),
                                    host_path: Some(host_path),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
            } else if let Some(hp) = vol.get("hostPath").and_then(Value::as_object) {
                if let Some(path) = hp
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let host_path_type = hp
                        .get("type")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string);
                    volumes.push(MaterializedVolume {
                        name: vname.to_string(),
                        kind: "hostPath".to_string(),
                        host_path: Some(path.to_string()),
                        host_path_type,
                        ..Default::default()
                    });
                }
            } else if let Some(img) = vol.get("image").and_then(Value::as_object) {
                let reference = img
                    .get("reference")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("image volume '{vname}' missing required reference"))?;
                let pull_policy = img
                    .get("pullPolicy")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "IfNotPresent".to_string());
                volumes.push(MaterializedVolume {
                    name: vname.to_string(),
                    kind: "image".to_string(),
                    image_reference: Some(reference.to_string()),
                    image_pull_policy: Some(pull_policy),
                    ..Default::default()
                });
            } else if let Some(cm) = vol.get("configMap").and_then(Value::as_object) {
                let cm_name = cm.get("name").and_then(Value::as_str).unwrap_or("");
                let items = cm.get("items").and_then(Value::as_array).map(Vec::as_slice);
                let default_mode = cm
                    .get("defaultMode")
                    .and_then(Value::as_u64)
                    .map(|m| m as u32);
                let optional = cm.get("optional").and_then(Value::as_bool).unwrap_or(false);
                let files =
                    load_configmap_entries(store, ns, cm_name, items, default_mode, optional)?;
                volumes.push(MaterializedVolume {
                    name: vname.to_string(),
                    kind: "files".to_string(),
                    files,
                    ..Default::default()
                });
            } else if let Some(sec) = vol.get("secret").and_then(Value::as_object) {
                let sec_name = sec.get("secretName").and_then(Value::as_str).unwrap_or("");
                let items = sec
                    .get("items")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice);
                let default_mode = sec
                    .get("defaultMode")
                    .and_then(Value::as_u64)
                    .map(|m| m as u32);
                let optional = sec
                    .get("optional")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let files =
                    load_secret_entries(store, ns, sec_name, items, default_mode, optional)?;
                volumes.push(MaterializedVolume {
                    name: vname.to_string(),
                    kind: "files".to_string(),
                    files,
                    ..Default::default()
                });
            } else if let Some(dapi) = vol.get("downwardAPI").and_then(Value::as_object) {
                let items = dapi
                    .get("items")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let default_mode = dapi
                    .get("defaultMode")
                    .and_then(Value::as_u64)
                    .map(|m| m as u32);
                let files = load_downward_api_entries(pod, ns, name, items, default_mode);
                volumes.push(MaterializedVolume {
                    name: vname.to_string(),
                    kind: "files".to_string(),
                    files,
                    ..Default::default()
                });
            } else if let Some(proj) = vol.get("projected").and_then(Value::as_object) {
                let default_mode = proj
                    .get("defaultMode")
                    .and_then(Value::as_u64)
                    .map(|m| m as u32);
                let mut merged: BTreeMap<String, MaterializedFile> = BTreeMap::new();
                if let Some(sources) = proj.get("sources").and_then(Value::as_array) {
                    for src in sources {
                        if let Some(sat) = src.get("serviceAccountToken").and_then(Value::as_object)
                        {
                            let path = sat
                                .get("path")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("token");
                            let audience = sat.get("audience").and_then(Value::as_str);
                            let exp = sat.get("expirationSeconds").and_then(Value::as_i64);
                            let jwt = token_signer.sign_sa_token_with_node(
                                ns,
                                sa_name,
                                &sa_uid,
                                Some(name),
                                pod_uid,
                                node_name,
                                node_uid.as_deref(),
                                audience,
                                exp,
                            );
                            merged.insert(
                                path.to_string(),
                                MaterializedFile {
                                    path: path.to_string(),
                                    content_b64: BASE64_STD.encode(jwt.as_bytes()),
                                    mode: default_mode.or(Some(0o644)),
                                },
                            );
                        }
                        if let Some(cm) = src.get("configMap").and_then(Value::as_object) {
                            let cm_name = cm.get("name").and_then(Value::as_str).unwrap_or("");
                            let items =
                                cm.get("items").and_then(Value::as_array).map(Vec::as_slice);
                            let optional =
                                cm.get("optional").and_then(Value::as_bool).unwrap_or(false);
                            for f in load_configmap_entries(
                                store,
                                ns,
                                cm_name,
                                items,
                                default_mode,
                                optional,
                            )? {
                                merged.insert(f.path.clone(), f);
                            }
                        }
                        if let Some(sec) = src.get("secret").and_then(Value::as_object) {
                            let sec_name = sec
                                .get("name")
                                .or_else(|| sec.get("secretName"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let items = sec
                                .get("items")
                                .and_then(Value::as_array)
                                .map(Vec::as_slice);
                            let optional = sec
                                .get("optional")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            for f in load_secret_entries(
                                store,
                                ns,
                                sec_name,
                                items,
                                default_mode,
                                optional,
                            )? {
                                merged.insert(f.path.clone(), f);
                            }
                        }
                        if let Some(dapi) = src.get("downwardAPI").and_then(Value::as_object) {
                            let items = dapi
                                .get("items")
                                .and_then(Value::as_array)
                                .map(Vec::as_slice)
                                .unwrap_or(&[]);
                            for f in load_downward_api_entries(pod, ns, name, items, default_mode) {
                                merged.insert(f.path.clone(), f);
                            }
                        }
                        if let Some(ctb) = src.get("clusterTrustBundle").and_then(Value::as_object)
                        {
                            for f in load_cluster_trust_bundle_entries(store, ctb, default_mode)? {
                                merged.insert(f.path.clone(), f);
                            }
                        }
                        if let Some(pc) = src.get("podCertificate").and_then(Value::as_object) {
                            for f in load_pod_certificate_entries(
                                store,
                                pod,
                                ns,
                                name,
                                vname,
                                pc,
                                default_mode,
                            )? {
                                merged.insert(f.path.clone(), f);
                            }
                        }
                    }
                }
                volumes.push(MaterializedVolume {
                    name: vname.to_string(),
                    kind: "files".to_string(),
                    files: merged.into_values().collect(),
                    ..Default::default()
                });
            }
        }
    }

    let automount = should_automount_sa_token(store, ns, pod, sa_name);
    if automount
        && !existing_names
            .iter()
            .any(|n| n.starts_with(AUTO_SA_VOLUME_NAME))
    {
        let jwt = token_signer.sign_sa_token_with_node(
            ns,
            sa_name,
            &sa_uid,
            Some(name),
            pod_uid,
            node_name,
            node_uid.as_deref(),
            None,
            None,
        );
        let ca_pem = ca_crt_for_namespace(store, ns);
        volumes.push(MaterializedVolume {
            name: AUTO_SA_VOLUME_NAME.to_string(),
            kind: "files".to_string(),
            files: vec![
                MaterializedFile {
                    path: "token".to_string(),
                    content_b64: BASE64_STD.encode(jwt.as_bytes()),
                    mode: Some(0o644),
                },
                MaterializedFile {
                    path: "ca.crt".to_string(),
                    content_b64: BASE64_STD.encode(ca_pem.as_bytes()),
                    mode: Some(0o644),
                },
                MaterializedFile {
                    path: "namespace".to_string(),
                    content_b64: BASE64_STD.encode(ns.as_bytes()),
                    mode: Some(0o644),
                },
            ],
            ..Default::default()
        });
    }

    let mut automount_spiffe = false;
    if let Some(spiffe_ca) = token_signer.spiffe_ca()
        && should_project_spiffe_svid(pod, token_signer.enable_pod_mtls())
        && !existing_names
            .iter()
            .any(|n| n.starts_with(AUTO_SPIFFE_VOLUME_NAME))
    {
        let x509 = spiffe_ca
            .issue_x509_svid(ns, sa_name, None)
            .map_err(|e| format!("SPIFFE X.509-SVID issuance failed: {e}"))?;
        let jwt = spiffe_ca
            .issue_jwt_svid(ns, sa_name, &[], None)
            .map_err(|e| format!("SPIFFE JWT-SVID issuance failed: {e}"))?;
        let bundle = spiffe_ca.trust_bundle();
        volumes.push(MaterializedVolume {
            name: AUTO_SPIFFE_VOLUME_NAME.to_string(),
            kind: "files".to_string(),
            files: vec![
                MaterializedFile {
                    path: "svid.crt".to_string(),
                    content_b64: BASE64_STD.encode(x509.cert_pem.as_bytes()),
                    mode: Some(0o644),
                },
                MaterializedFile {
                    path: "svid.key".to_string(),
                    content_b64: BASE64_STD.encode(x509.private_key_pem.as_bytes()),
                    mode: Some(0o600),
                },
                MaterializedFile {
                    path: "bundle.crt".to_string(),
                    content_b64: BASE64_STD.encode(bundle.bundle_pem.as_bytes()),
                    mode: Some(0o644),
                },
                MaterializedFile {
                    path: "svid.jwt".to_string(),
                    content_b64: BASE64_STD.encode(jwt.token.as_bytes()),
                    mode: Some(0o600),
                },
            ],
            ..Default::default()
        });
        automount_spiffe = true;
    }

    Ok((volumes, automount, automount_spiffe))
}

fn parse_quantity_divisor(divisor: Option<&str>, is_cpu: bool) -> u64 {
    let Some(d) = divisor
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
    else {
        return if is_cpu { 1000 } else { 1 };
    };
    if is_cpu {
        let v = parse_cpu_millicores(d).unwrap_or(1000);
        if v == 0 { 1000 } else { v }
    } else {
        parse_memory_bytes(d).unwrap_or(1).max(1)
    }
}

fn resolve_resource_field_ref(
    pod: &Value,
    default_container: &Value,
    rf: &Map<String, Value>,
) -> String {
    let resource = rf.get("resource").and_then(Value::as_str).unwrap_or("");
    let container_name = rf
        .get("containerName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let target = container_name
        .and_then(|cname| {
            pod.get("spec")
                .and_then(|s| s.get("containers"))
                .and_then(Value::as_array)
                .and_then(|arr| {
                    arr.iter()
                        .find(|c| c.get("name").and_then(Value::as_str) == Some(cname))
                })
        })
        .unwrap_or(default_container);
    let divisor = rf.get("divisor").and_then(Value::as_str);
    let res_obj = target.get("resources");

    let (section, key, is_cpu) = match resource {
        "limits.cpu" => ("limits", "cpu", true),
        "requests.cpu" => ("requests", "cpu", true),
        "limits.memory" => ("limits", "memory", false),
        "requests.memory" => ("requests", "memory", false),
        "limits.ephemeral-storage" => ("limits", "ephemeral-storage", false),
        "requests.ephemeral-storage" => ("requests", "ephemeral-storage", false),
        _ => return "0".to_string(),
    };

    let raw = res_obj
        .and_then(|r| r.get(section))
        .and_then(|s| s.get(key))
        .and_then(Value::as_str)
        .or_else(|| {
            if section == "requests" {
                res_obj
                    .and_then(|r| r.get("limits"))
                    .and_then(|s| s.get(key))
                    .and_then(Value::as_str)
            } else {
                None
            }
        });

    if is_cpu {
        let millis = raw.and_then(parse_cpu_millicores).unwrap_or(1000);
        let div_millis = if divisor.is_some() {
            parse_quantity_divisor(divisor, true)
        } else {
            1000
        };
        let rounded = millis.div_ceil(div_millis);
        rounded.to_string()
    } else {
        let default_bytes = if section == "limits" {
            match key {
                "memory" => 4 * 1024 * 1024 * 1024u64,
                "ephemeral-storage" => 10 * 1024 * 1024 * 1024u64,
                _ => 0,
            }
        } else {
            0
        };
        let bytes = raw.and_then(parse_memory_bytes).unwrap_or(default_bytes);
        let div_bytes = parse_quantity_divisor(divisor, false);
        let rounded = bytes.div_ceil(div_bytes);
        rounded.to_string()
    }
}

fn resolve_effective_security_context(pod: &Value, container: &Value) -> Option<Value> {
    let pod_sc = pod
        .get("spec")
        .and_then(|s| s.get("securityContext"))
        .and_then(Value::as_object);
    let c_sc = container.get("securityContext").and_then(Value::as_object);
    let host_users_set = pod
        .get("spec")
        .and_then(|spec| spec.get("hostUsers"))
        .and_then(Value::as_bool)
        .is_some();
    if pod_sc.is_none() && c_sc.is_none() && !host_users_set {
        return None;
    }
    let run_as_user = c_sc
        .and_then(|s| s.get("runAsUser"))
        .and_then(Value::as_i64)
        .or_else(|| {
            pod_sc
                .and_then(|s| s.get("runAsUser"))
                .and_then(Value::as_i64)
        });
    let run_as_group = c_sc
        .and_then(|s| s.get("runAsGroup"))
        .and_then(Value::as_i64)
        .or_else(|| {
            pod_sc
                .and_then(|s| s.get("runAsGroup"))
                .and_then(Value::as_i64)
        });
    let fs_group = pod_sc
        .and_then(|s| s.get("fsGroup"))
        .and_then(Value::as_i64);
    let run_as_non_root = c_sc
        .and_then(|s| s.get("runAsNonRoot"))
        .and_then(Value::as_bool)
        .or_else(|| {
            pod_sc
                .and_then(|s| s.get("runAsNonRoot"))
                .and_then(Value::as_bool)
        });
    let read_only_root_filesystem = c_sc
        .and_then(|s| s.get("readOnlyRootFilesystem"))
        .and_then(Value::as_bool);
    let privileged = c_sc
        .and_then(|s| s.get("privileged"))
        .and_then(Value::as_bool);
    let allow_privilege_escalation = c_sc
        .and_then(|s| s.get("allowPrivilegeEscalation"))
        .and_then(Value::as_bool);
    let mut out = Map::new();
    if let Some(v) = run_as_user {
        out.insert("run_as_user".to_string(), json!(v));
    }
    if let Some(v) = run_as_group {
        out.insert("run_as_group".to_string(), json!(v));
    }
    if let Some(v) = fs_group {
        out.insert("fs_group".to_string(), json!(v));
    }
    if let Some(v) = run_as_non_root {
        out.insert("run_as_non_root".to_string(), json!(v));
    }
    if let Some(v) = read_only_root_filesystem {
        out.insert("read_only_root_filesystem".to_string(), json!(v));
    }
    if let Some(v) = privileged {
        out.insert("privileged".to_string(), json!(v));
    }
    if let Some(v) = allow_privilege_escalation {
        out.insert("allow_privilege_escalation".to_string(), json!(v));
    }
    if let Some(sysctls) = pod_sc
        .and_then(|s| s.get("sysctls"))
        .and_then(Value::as_array)
    {
        let mut smap = Map::new();
        for entry in sysctls {
            if let (Some(k), Some(v)) = (
                entry
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty()),
                entry.get("value").and_then(Value::as_str),
            ) {
                smap.insert(k.to_string(), Value::String(v.to_string()));
            }
        }
        if !smap.is_empty() {
            out.insert("sysctls".to_string(), Value::Object(smap));
        }
    }
    let seccomp = c_sc
        .and_then(|sc| sc.get("seccompProfile"))
        .and_then(|sp| sp.get("type"))
        .and_then(Value::as_str)
        .or_else(|| {
            pod_sc
                .and_then(|sc| sc.get("seccompProfile"))
                .and_then(|sp| sp.get("type"))
                .and_then(Value::as_str)
        });
    if let Some(profile) = seccomp {
        out.insert("seccomp_profile".to_string(), json!(profile));
    }
    if let Some(host_users) = pod
        .get("spec")
        .and_then(|spec| spec.get("hostUsers"))
        .and_then(Value::as_bool)
    {
        out.insert("host_users".to_string(), json!(host_users));
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

fn resolve_container_env(
    store: &Store,
    ns: &str,
    name: &str,
    pod: &Value,
    container: &Value,
    api_port: u16,
) -> Result<BTreeMap<String, String>, String> {
    let mut env = BTreeMap::new();
    let (k8s_host, k8s_port) = store
        .get(b"k8s/v1/services/default/kubernetes")
        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
        .and_then(|svc| {
            let ip = svc
                .pointer("/spec/clusterIP")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && *s != "None")?
                .to_string();
            let port = svc
                .pointer("/spec/ports/0/port")
                .and_then(Value::as_u64)
                .map(|p| p.to_string())
                .unwrap_or_else(|| "443".to_string());
            Some((ip, port))
        })
        .unwrap_or_else(|| ("127.0.0.1".to_string(), api_port.to_string()));
    env.insert("KUBERNETES_SERVICE_HOST".to_string(), k8s_host);
    env.insert("KUBERNETES_SERVICE_PORT".to_string(), k8s_port.clone());
    env.insert("KUBERNETES_SERVICE_PORT_HTTPS".to_string(), k8s_port);

    if let Some(ef_arr) = container.get("envFrom").and_then(Value::as_array) {
        for ef in ef_arr {
            let prefix = ef.get("prefix").and_then(Value::as_str).unwrap_or("");
            if let Some(cmr) = ef.get("configMapRef").and_then(Value::as_object) {
                let cm_name = cmr.get("name").and_then(Value::as_str).unwrap_or("");
                let optional = cmr
                    .get("optional")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let cm_key = format!("k8s/v1/configmaps/{ns}/{cm_name}");
                match store
                    .get(cm_key.as_bytes())
                    .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                {
                    Some(v) => {
                        if let Some(data) = v.get("data").and_then(Value::as_object) {
                            for (k, val) in data {
                                if let Some(s) = val.as_str() {
                                    env.insert(format!("{prefix}{k}"), s.to_string());
                                }
                            }
                        }
                        if let Some(bdata) = v.get("binaryData").and_then(Value::as_object) {
                            for (k, val) in bdata {
                                if let Some(b64) = val.as_str()
                                    && let Ok(bytes) = BASE64_STD.decode(b64)
                                {
                                    env.insert(
                                        format!("{prefix}{k}"),
                                        String::from_utf8_lossy(&bytes).into_owned(),
                                    );
                                }
                            }
                        }
                    }
                    None if !optional => {
                        return Err(format!("configmap \"{cm_name}\" not found"));
                    }
                    None => {}
                }
            } else if let Some(sr) = ef.get("secretRef").and_then(Value::as_object) {
                let sec_name = sr.get("name").and_then(Value::as_str).unwrap_or("");
                let optional = sr.get("optional").and_then(Value::as_bool).unwrap_or(false);
                let sec_key = format!("k8s/v1/secrets/{ns}/{sec_name}");
                match store
                    .get(sec_key.as_bytes())
                    .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                {
                    Some(v) => {
                        if let Some(data) = v.get("data").and_then(Value::as_object) {
                            for (k, val) in data {
                                if let Some(b64) = val.as_str()
                                    && let Ok(bytes) = BASE64_STD.decode(b64)
                                {
                                    env.insert(
                                        format!("{prefix}{k}"),
                                        String::from_utf8_lossy(&bytes).into_owned(),
                                    );
                                }
                            }
                        }
                        if let Some(sdata) = v.get("stringData").and_then(Value::as_object) {
                            for (k, val) in sdata {
                                if let Some(s) = val.as_str() {
                                    env.insert(format!("{prefix}{k}"), s.to_string());
                                }
                            }
                        }
                    }
                    None if !optional => {
                        return Err(format!("secret \"{sec_name}\" not found"));
                    }
                    None => {}
                }
            }
        }
    }

    if let Some(ev_arr) = container.get("env").and_then(Value::as_array) {
        for e in ev_arr {
            let Some(ek) = e
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if let Some(ev) = e.get("value").and_then(Value::as_str) {
                let expanded = expand_k8s_vars(ev, &env);
                env.insert(ek.to_string(), expanded);
            } else if let Some(vf) = e.get("valueFrom").and_then(Value::as_object) {
                if let Some(fr) = vf.get("fieldRef").and_then(Value::as_object) {
                    let fp = fr.get("fieldPath").and_then(Value::as_str).unwrap_or("");
                    env.insert(ek.to_string(), resolve_pod_field_path(pod, ns, name, fp));
                } else if let Some(rfr) = vf.get("resourceFieldRef").and_then(Value::as_object) {
                    env.insert(
                        ek.to_string(),
                        resolve_resource_field_ref(pod, container, rfr),
                    );
                } else if let Some(cmr) = vf.get("configMapKeyRef").and_then(Value::as_object) {
                    let cm_name = cmr.get("name").and_then(Value::as_str).unwrap_or("");
                    let key = cmr.get("key").and_then(Value::as_str).unwrap_or("");
                    let optional = cmr
                        .get("optional")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let cm_key = format!("k8s/v1/configmaps/{ns}/{cm_name}");
                    let val = store
                        .get(cm_key.as_bytes())
                        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                        .and_then(|v| {
                            v.get("data")
                                .and_then(|d| d.get(key))
                                .and_then(Value::as_str)
                                .map(ToString::to_string)
                                .or_else(|| {
                                    v.get("binaryData")
                                        .and_then(|d| d.get(key))
                                        .and_then(Value::as_str)
                                        .and_then(|b64| BASE64_STD.decode(b64).ok())
                                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                                })
                        });
                    match val {
                        Some(v) => {
                            env.insert(ek.to_string(), v);
                        }
                        None if !optional => {
                            return Err(format!(
                                "couldn't find key {key} in ConfigMap {ns}/{cm_name}"
                            ));
                        }
                        None => {}
                    }
                } else if let Some(sr) = vf.get("secretKeyRef").and_then(Value::as_object) {
                    let sec_name = sr.get("name").and_then(Value::as_str).unwrap_or("");
                    let key = sr.get("key").and_then(Value::as_str).unwrap_or("");
                    let optional = sr.get("optional").and_then(Value::as_bool).unwrap_or(false);
                    let sec_key = format!("k8s/v1/secrets/{ns}/{sec_name}");
                    let val = store
                        .get(sec_key.as_bytes())
                        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                        .and_then(|v| {
                            v.get("data")
                                .and_then(|d| d.get(key))
                                .and_then(Value::as_str)
                                .and_then(|b64| BASE64_STD.decode(b64).ok())
                                .map(|b| String::from_utf8_lossy(&b).into_owned())
                                .or_else(|| {
                                    v.get("stringData")
                                        .and_then(|d| d.get(key))
                                        .and_then(Value::as_str)
                                        .map(ToString::to_string)
                                })
                        });
                    match val {
                        Some(v) => {
                            env.insert(ek.to_string(), v);
                        }
                        None if !optional => {
                            return Err(format!(
                                "couldn't find key {key} in Secret {ns}/{sec_name}"
                            ));
                        }
                        None => {}
                    }
                }
            }
        }
    }
    Ok(env)
}

fn resolve_container_mounts(
    container: &Value,
    env: &BTreeMap<String, String>,
    automount_sa: bool,
    automount_spiffe: bool,
) -> Result<Vec<ResolvedVolumeMount>, String> {
    let mut mounts = Vec::new();
    let mut has_sa_mount = false;
    let mut has_spiffe_mount = false;
    if let Some(vms) = container.get("volumeMounts").and_then(Value::as_array) {
        for vm in vms {
            let Some(vname) = vm
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(mpath) = vm
                .get("mountPath")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if mpath == SA_MOUNT_PATH {
                has_sa_mount = true;
            }
            if mpath == SPIFFE_MOUNT_PATH {
                has_spiffe_mount = true;
            }
            let read_only = vm.get("readOnly").and_then(Value::as_bool).unwrap_or(false);
            let sub_path = if let Some(expr) = vm
                .get("subPathExpr")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let expanded = expand_k8s_vars(expr, env);
                validate_sub_path(&expanded)?;
                Some(expanded)
            } else if let Some(sp) = vm
                .get("subPath")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                validate_sub_path(sp)?;
                Some(sp.to_string())
            } else {
                None
            };
            mounts.push(ResolvedVolumeMount {
                name: vname.to_string(),
                mount_path: mpath.to_string(),
                sub_path,
                read_only,
            });
        }
    }
    if automount_sa && !has_sa_mount {
        mounts.push(ResolvedVolumeMount {
            name: AUTO_SA_VOLUME_NAME.to_string(),
            mount_path: SA_MOUNT_PATH.to_string(),
            sub_path: None,
            read_only: true,
        });
    }
    if automount_spiffe && !has_spiffe_mount {
        mounts.push(ResolvedVolumeMount {
            name: AUTO_SPIFFE_VOLUME_NAME.to_string(),
            mount_path: SPIFFE_MOUNT_PATH.to_string(),
            sub_path: None,
            read_only: true,
        });
    }
    Ok(mounts)
}

fn mark_pod_config_error(
    store: &Store,
    ns: &str,
    name: &str,
    pod: &Value,
    reason: &str,
    msg: &str,
) {
    let mut updated = pod.clone();
    let ts = now_rfc3339();
    let mut c_statuses = Vec::new();
    let mut unready_names = Vec::new();
    if let Some(containers) = updated
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
    {
        for c in containers {
            let cname = c
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("main")
                .to_string();
            unready_names.push(cname.clone());
            let cimage = c
                .get("image")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            c_statuses.push(json!({
                "name": cname,
                "image": cimage,
                "ready": false,
                "started": false,
                "restartCount": 0,
                "state": {
                    "waiting": {
                        "reason": reason,
                        "message": msg,
                    }
                }
            }));
        }
    }
    let unready_msg = format!(
        "containers with unready status: [{}]",
        unready_names.join(" ")
    );
    if let Some(root) = updated.as_object_mut() {
        let status = root
            .entry("status".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(stm) = status.as_object_mut() {
            stm.insert("phase".to_string(), Value::String("Pending".to_string()));
            stm.insert("containerStatuses".to_string(), Value::Array(c_statuses));
            let mut conds = stm
                .get("conditions")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            upsert_condition(&mut conds, "PodScheduled", "True", &ts);
            upsert_condition_with_reason(
                &mut conds,
                "ContainersReady",
                "False",
                Some("ContainersNotReady"),
                Some(&unready_msg),
                &ts,
            );
            upsert_condition_with_reason(
                &mut conds,
                "Ready",
                "False",
                Some("ContainersNotReady"),
                Some(&unready_msg),
                &ts,
            );
            stm.insert("conditions".to_string(), Value::Array(conds));
        }
        if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
            md.insert(
                "resourceVersion".to_string(),
                Value::String((store.current_revision() + 1).to_string()),
            );
        }
    }
    let k8s_key = format!("k8s/v1/pods/{ns}/{name}");
    if let Ok(encoded) = serde_json::to_vec(&updated) {
        let _ = store.put(k8s_key.into_bytes(), encoded);
    }
}

fn container_cgroup_resources_json(container: &Value) -> Option<String> {
    let res_obj = container.get("resources").and_then(Value::as_object)?;
    let cpu_req = res_obj
        .get("requests")
        .and_then(|r| r.get("cpu"))
        .and_then(Value::as_str)
        .and_then(crate::policy_resources::parse_cpu_millicores);
    let cpu_lim = res_obj
        .get("limits")
        .and_then(|r| r.get("cpu"))
        .and_then(Value::as_str)
        .and_then(crate::policy_resources::parse_cpu_millicores);
    let mem_req = res_obj
        .get("requests")
        .and_then(|r| r.get("memory"))
        .and_then(Value::as_str)
        .and_then(crate::policy_resources::parse_memory_bytes);
    let mem_lim = res_obj
        .get("limits")
        .and_then(|r| r.get("memory"))
        .and_then(Value::as_str)
        .and_then(crate::policy_resources::parse_memory_bytes);
    if cpu_req.is_none() && cpu_lim.is_none() && mem_req.is_none() && mem_lim.is_none() {
        return None;
    }
    serde_json::to_string(&json!({
        "cpu_request_millis": cpu_req,
        "cpu_limit_millis": cpu_lim,
        "memory_request_bytes": mem_req,
        "memory_limit_bytes": mem_lim,
    }))
    .ok()
}

/// Copies in-place pod resize resource changes onto the already bridged native pod
/// so the node agent can update running container cgroups.
fn propagate_resized_container_resources(native: &mut Pod, pod: &Value) -> bool {
    let Some(containers) = pod
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    let mut desired = BTreeMap::new();
    for c in containers {
        let Some(name) = c.get("name").and_then(Value::as_str) else {
            continue;
        };
        desired.insert(name.to_string(), container_cgroup_resources_json(c));
    }
    let mut changed = false;
    if let Some(raw) = native
        .runtime_spec
        .env
        .get("TACHYK_CONTAINERS_JSON")
        .cloned()
        && let Ok(mut specs) = serde_json::from_str::<Vec<ResolvedContainerSpec>>(&raw)
    {
        for spec in &mut specs {
            let Some(want) = desired.get(&spec.name) else {
                continue;
            };
            let current = spec.env.get("TACHYK_CONTAINER_RESOURCES_JSON").cloned();
            if current.as_ref() != want.as_ref() {
                match want {
                    Some(raw) => {
                        spec.env
                            .insert("TACHYK_CONTAINER_RESOURCES_JSON".to_string(), raw.clone());
                    }
                    None => {
                        spec.env.remove("TACHYK_CONTAINER_RESOURCES_JSON");
                    }
                }
                changed = true;
            }
        }
        if changed && let Ok(encoded) = serde_json::to_string(&specs) {
            native
                .runtime_spec
                .env
                .insert("TACHYK_CONTAINERS_JSON".to_string(), encoded);
        }
    }
    let first_name = native
        .runtime_spec
        .env
        .get("TACHYK_CONTAINER_NAME")
        .cloned()
        .or_else(|| {
            containers
                .first()
                .and_then(|c| c.get("name"))
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    if let Some(first_name) = first_name
        && let Some(want) = desired.get(&first_name)
    {
        let current = native
            .runtime_spec
            .env
            .get("TACHYK_CONTAINER_RESOURCES_JSON")
            .cloned();
        if current.as_ref() != want.as_ref() {
            match want {
                Some(raw) => {
                    native
                        .runtime_spec
                        .env
                        .insert("TACHYK_CONTAINER_RESOURCES_JSON".to_string(), raw.clone());
                }
                None => {
                    native
                        .runtime_spec
                        .env
                        .remove("TACHYK_CONTAINER_RESOURCES_JSON");
                }
            }
            changed = true;
        }
    }
    changed
}

fn project_k8s_pod_to_native(
    store: &Store,
    token_signer: &TokenSigner,
    api_port: u16,
    ns: &str,
    name: &str,
    pod: &Value,
    node_name: &str,
) {
    let nkey = pod_key(ns, name);
    let tls_src = ProbeTlsSource::from_pod(store, ns, pod);
    if let Some(existing) = store.get(nkey.as_bytes())
        && let Ok(mut ex_pod) = Pod::decode(&existing.value)
        && ex_pod.node_name.as_deref() == Some(node_name)
        && ex_pod.phase != PodPhase::Pending
    {
        // Pod is already running/scheduled on this node; propagate live secret, configMap,
        // downwardAPI, projected volume, and in-place resource updates without restarting.
        let mut changed = false;
        if let Ok((mut volumes, _, _)) = resolve_pod_volumes(store, token_signer, ns, name, pod) {
            if let Some(prev_vols) = ex_pod
                .runtime_spec
                .env
                .get("TACHYK_VOLUMES_JSON")
                .and_then(|raw| serde_json::from_str::<Vec<MaterializedVolume>>(raw).ok())
            {
                for preserve_name in [AUTO_SA_VOLUME_NAME, AUTO_SPIFFE_VOLUME_NAME] {
                    if let Some(prev_v) = prev_vols.iter().find(|v| v.name == preserve_name)
                        && let Some(cur_v) = volumes.iter_mut().find(|v| v.name == preserve_name)
                    {
                        *cur_v = prev_v.clone();
                    }
                }
            }
            if let Ok(vol_json) = serde_json::to_string(&volumes)
                && ex_pod
                    .runtime_spec
                    .env
                    .get("TACHYK_VOLUMES_JSON")
                    .map(String::as_str)
                    != Some(vol_json.as_str())
            {
                ex_pod
                    .runtime_spec
                    .env
                    .insert("TACHYK_VOLUMES_JSON".to_string(), vol_json);
                changed = true;
            }
        }
        if propagate_resized_container_resources(&mut ex_pod, pod) {
            changed = true;
        }
        if changed {
            let _ = store.put(nkey.into_bytes(), ex_pod.encode().to_vec());
        }
        return;
    }

    let (volumes, automount_sa, automount_spiffe) =
        match resolve_pod_volumes(store, token_signer, ns, name, pod) {
            Ok(v) => v,
            Err(msg) => {
                mark_pod_config_error(store, ns, name, pod, "CreateContainerConfigError", &msg);
                return;
            }
        };

    let mut labels = BTreeMap::new();
    if let Some(lbls) = pod
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
    {
        for (k, v) in lbls {
            if let Some(s) = v.as_str() {
                labels.insert(k.clone(), s.to_string());
            }
        }
    }

    let mut node_selector = BTreeMap::new();
    if let Some(sel) = pod
        .get("spec")
        .and_then(|s| s.get("nodeSelector"))
        .and_then(Value::as_object)
    {
        for (k, v) in sel {
            if let Some(s) = v.as_str() {
                node_selector.insert(k.clone(), s.to_string());
            }
        }
    }

    let restart_policy = match pod
        .get("spec")
        .and_then(|s| s.get("restartPolicy"))
        .and_then(Value::as_str)
    {
        Some("Never") => RestartPolicy::Never,
        Some("OnFailure") => RestartPolicy::OnFailure,
        _ => RestartPolicy::Always,
    };

    let mut command = Vec::new();
    let mut args = Vec::new();
    let mut env = BTreeMap::new();
    let mut cpu_millis = 0u64;
    let mut mem_bytes = 0u64;
    let mut resolved_containers = Vec::new();

    if let Some(containers) = pod
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
    {
        for c in containers {
            if let Some(req) = c.get("resources").and_then(|r| r.get("requests")) {
                if let Some(cpu) = req
                    .get("cpu")
                    .and_then(Value::as_str)
                    .and_then(parse_cpu_millicores)
                {
                    cpu_millis = cpu_millis.saturating_add(cpu);
                }
                if let Some(mem) = req
                    .get("memory")
                    .and_then(Value::as_str)
                    .and_then(parse_memory_bytes)
                {
                    mem_bytes = mem_bytes.saturating_add(mem);
                }
            }
            let mut c_env = match resolve_container_env(store, ns, name, pod, c, api_port) {
                Ok(e) => e,
                Err(msg) => {
                    mark_pod_config_error(store, ns, name, pod, "CreateContainerConfigError", &msg);
                    return;
                }
            };
            if let Some(sc) = resolve_effective_security_context(pod, c)
                && let Ok(sc_json) = serde_json::to_string(&sc)
            {
                c_env.insert("TACHYK_SECURITY_CONTEXT_JSON".to_string(), sc_json);
            }
            if let Some(probes_json) = serialize_k8s_container_probes(c, Some(&tls_src)) {
                c_env.insert("TACHYK_PROBES_JSON".to_string(), probes_json);
            }
            if let Some(lc_json) = serialize_k8s_container_lifecycle(c, Some(&tls_src)) {
                c_env.insert("TACHYK_LIFECYCLE_JSON".to_string(), lc_json);
            }
            if c.get("stdin").and_then(Value::as_bool) == Some(true) {
                c_env.insert("TACHYK_CONTAINER_STDIN".to_string(), "1".to_string());
            }
            if let Some(tp) = c
                .get("terminationMessagePath")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                c_env.insert("TACHYK_TERM_MSG_PATH".to_string(), tp.to_string());
            }
            if let Some(tpol) = c
                .get("terminationMessagePolicy")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                c_env.insert("TACHYK_TERM_MSG_POLICY".to_string(), tpol.to_string());
            }
            let c_mounts = match resolve_container_mounts(c, &c_env, automount_sa, automount_spiffe)
            {
                Ok(m) => m,
                Err(msg) => {
                    mark_pod_config_error(store, ns, name, pod, "CreateContainerConfigError", &msg);
                    return;
                }
            };
            let c_cmd: Vec<String> = c
                .get("command")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| expand_k8s_vars(s, &c_env))
                        .collect()
                })
                .unwrap_or_default();
            let c_args: Vec<String> = c
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| expand_k8s_vars(s, &c_env))
                        .collect()
                })
                .unwrap_or_default();
            let c_name = c
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("main")
                .to_string();
            let c_image = c
                .get("image")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let c_workdir = c
                .get("workingDir")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            if let Some(res_obj) = c.get("resources").and_then(Value::as_object) {
                let cpu_req = res_obj
                    .get("requests")
                    .and_then(|r| r.get("cpu"))
                    .and_then(Value::as_str)
                    .and_then(crate::policy_resources::parse_cpu_millicores);
                let cpu_lim = res_obj
                    .get("limits")
                    .and_then(|r| r.get("cpu"))
                    .and_then(Value::as_str)
                    .and_then(crate::policy_resources::parse_cpu_millicores);
                let mem_req = res_obj
                    .get("requests")
                    .and_then(|r| r.get("memory"))
                    .and_then(Value::as_str)
                    .and_then(crate::policy_resources::parse_memory_bytes);
                let mem_lim = res_obj
                    .get("limits")
                    .and_then(|r| r.get("memory"))
                    .and_then(Value::as_str)
                    .and_then(crate::policy_resources::parse_memory_bytes);
                if cpu_req.is_some() || cpu_lim.is_some() || mem_req.is_some() || mem_lim.is_some()
                {
                    let cgroup_res = json!({
                        "cpu_request_millis": cpu_req,
                        "cpu_limit_millis": cpu_lim,
                        "memory_request_bytes": mem_req,
                        "memory_limit_bytes": mem_lim,
                    });
                    if let Ok(raw) = serde_json::to_string(&cgroup_res) {
                        c_env.insert("TACHYK_CONTAINER_RESOURCES_JSON".to_string(), raw);
                    }
                }
            }

            resolved_containers.push(ResolvedContainerSpec {
                name: c_name,
                image: c_image,
                command: c_cmd,
                args: c_args,
                env: c_env,
                working_dir: c_workdir,
                volume_mounts: c_mounts,
                restart_policy: None,
            });
        }

        // Inject namespace Service environment variables when enableServiceLinks != false.
        let enable_service_links = pod
            .get("spec")
            .and_then(|s| s.get("enableServiceLinks"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if enable_service_links {
            let svc_env = collect_service_link_env(store, ns);
            for rc in &mut resolved_containers {
                for (k, v) in &svc_env {
                    rc.env.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }

        if let Some(first) = resolved_containers.first() {
            command = first.command.clone();
            args = first.args.clone();
            env = first.env.clone();
            env.insert("TACHYK_CONTAINER_NAME".to_string(), first.name.clone());
            if !first.image.is_empty() {
                env.entry("TACHYK_IMAGE".to_string())
                    .or_insert_with(|| first.image.clone());
            }
            if !first.volume_mounts.is_empty()
                && let Ok(mj) = serde_json::to_string(&first.volume_mounts)
            {
                env.insert("TACHYK_MOUNTS_JSON".to_string(), mj);
            }
            if let Some(first_k8s_c) = containers.first() {
                if let Some(probes_json) =
                    serialize_k8s_container_probes(first_k8s_c, Some(&tls_src))
                {
                    env.insert("TACHYK_PROBES_JSON".to_string(), probes_json);
                }
                if let Some(lc_json) =
                    serialize_k8s_container_lifecycle(first_k8s_c, Some(&tls_src))
                {
                    env.insert("TACHYK_LIFECYCLE_JSON".to_string(), lc_json);
                }
                if first_k8s_c.get("stdin").and_then(Value::as_bool) == Some(true) {
                    env.insert("TACHYK_CONTAINER_STDIN".to_string(), "1".to_string());
                }
                if let Some(tp) = first_k8s_c
                    .get("terminationMessagePath")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    env.insert("TACHYK_TERM_MSG_PATH".to_string(), tp.to_string());
                }
                if let Some(tpol) = first_k8s_c
                    .get("terminationMessagePolicy")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    env.insert("TACHYK_TERM_MSG_POLICY".to_string(), tpol.to_string());
                }
            }
        }
    }

    if !volumes.is_empty()
        && let Ok(vj) = serde_json::to_string(&volumes)
    {
        env.insert("TACHYK_VOLUMES_JSON".to_string(), vj);
    }
    if let Some(ha) = pod
        .get("spec")
        .and_then(|s| s.get("hostAliases"))
        .and_then(Value::as_array)
        && !ha.is_empty()
        && let Ok(haj) = serde_json::to_string(ha)
    {
        env.insert("TACHYK_HOST_ALIASES_JSON".to_string(), haj);
    }
    if pod
        .get("spec")
        .and_then(|s| s.get("hostNetwork"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        env.insert("TACHYK_HOST_NETWORK".to_string(), "true".to_string());
    }
    let dns_policy = pod
        .get("spec")
        .and_then(|s| s.get("dnsPolicy"))
        .and_then(Value::as_str)
        .unwrap_or("ClusterFirst");
    let dns_config = pod
        .get("spec")
        .and_then(|s| s.get("dnsConfig"))
        .and_then(Value::as_object);
    let cluster_dns = std::env::var("TACHYK_CLUSTER_DNS")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "10.96.0.10".to_string());
    let payload = json!({
        "dnsPolicy": dns_policy,
        "dnsConfig": dns_config.cloned().map(Value::Object).unwrap_or(Value::Null),
        "namespace": ns,
        "clusterDns": cluster_dns,
    });
    if let Ok(raw) = serde_json::to_string(&payload) {
        env.insert("TACHYK_DNS_CONFIG_JSON".to_string(), raw);
    }
    env.insert("TACHYK_POD_NAMESPACE".to_string(), ns.to_string());
    if let Some(hostname) = pod
        .get("spec")
        .and_then(|s| s.get("hostname"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        env.insert("TACHYK_POD_HOSTNAME".to_string(), hostname.to_string());
    }
    if let Some(subdomain) = pod
        .get("spec")
        .and_then(|s| s.get("subdomain"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        env.insert("TACHYK_POD_SUBDOMAIN".to_string(), subdomain.to_string());
    }
    if pod
        .get("spec")
        .and_then(|s| s.get("setHostnameAsFQDN"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        env.insert(
            "TACHYK_SET_HOSTNAME_AS_FQDN".to_string(),
            "true".to_string(),
        );
    }
    if !resolved_containers.is_empty()
        && let Ok(cj) = serde_json::to_string(&resolved_containers)
    {
        env.insert("TACHYK_CONTAINERS_JSON".to_string(), cj);
    }
    let mut host_ports: Vec<Value> = Vec::new();
    for field in ["containers", "initContainers"] {
        if let Some(arr) = pod
            .pointer(&format!("/spec/{field}"))
            .and_then(Value::as_array)
        {
            for c in arr {
                if let Some(ports) = c.get("ports").and_then(Value::as_array) {
                    for p in ports {
                        let hp = p.get("hostPort").and_then(Value::as_u64).unwrap_or(0);
                        let cp = p.get("containerPort").and_then(Value::as_u64).unwrap_or(0);
                        if hp > 0 && hp <= 65535 && cp > 0 && cp <= 65535 {
                            let host_ip = p
                                .get("hostIP")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let protocol = p
                                .get("protocol")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("TCP")
                                .to_ascii_uppercase();
                            host_ports.push(json!({
                                "host_ip": host_ip,
                                "host_port": hp,
                                "container_port": cp,
                                "protocol": protocol,
                            }));
                        }
                    }
                }
            }
        }
    }
    if !host_ports.is_empty()
        && let Ok(hp_json) = serde_json::to_string(&host_ports)
    {
        env.insert("TACHYK_HOST_PORTS_JSON".to_string(), hp_json);
    }

    // Resolve spec.initContainers into TACHYK_INIT_LAUNCH_JSON so the node agent executes
    // them sequentially before starting app containers.
    let mut resolved_init_containers: Vec<ResolvedContainerSpec> = Vec::new();
    if let Some(init_containers) = pod
        .get("spec")
        .and_then(|s| s.get("initContainers"))
        .and_then(Value::as_array)
    {
        for ic in init_containers {
            let mut ic_env = match resolve_container_env(store, ns, name, pod, ic, api_port) {
                Ok(e) => e,
                Err(msg) => {
                    mark_pod_config_error(store, ns, name, pod, "CreateContainerConfigError", &msg);
                    return;
                }
            };
            if let Some(sc) = resolve_effective_security_context(pod, ic)
                && let Ok(sc_json) = serde_json::to_string(&sc)
            {
                ic_env.insert("TACHYK_SECURITY_CONTEXT_JSON".to_string(), sc_json);
            }
            let ic_mounts =
                match resolve_container_mounts(ic, &ic_env, automount_sa, automount_spiffe) {
                    Ok(m) => m,
                    Err(msg) => {
                        mark_pod_config_error(
                            store,
                            ns,
                            name,
                            pod,
                            "CreateContainerConfigError",
                            &msg,
                        );
                        return;
                    }
                };
            let ic_cmd: Vec<String> = ic
                .get("command")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| expand_k8s_vars(s, &ic_env))
                        .collect()
                })
                .unwrap_or_default();
            let ic_args: Vec<String> = ic
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| expand_k8s_vars(s, &ic_env))
                        .collect()
                })
                .unwrap_or_default();
            let ic_name = ic
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("init")
                .to_string();
            let ic_image = ic
                .get("image")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let ic_workdir = ic
                .get("workingDir")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if let Some(probes_json) = serialize_k8s_container_probes(ic, Some(&tls_src)) {
                ic_env.insert("TACHYK_PROBES_JSON".to_string(), probes_json);
            }
            if let Some(lc_json) = serialize_k8s_container_lifecycle(ic, Some(&tls_src)) {
                ic_env.insert("TACHYK_LIFECYCLE_JSON".to_string(), lc_json);
            }
            let ic_restart_policy = ic
                .get("restartPolicy")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            resolved_init_containers.push(ResolvedContainerSpec {
                name: ic_name,
                image: ic_image,
                command: ic_cmd,
                args: ic_args,
                env: ic_env,
                working_dir: ic_workdir,
                volume_mounts: ic_mounts,
                restart_policy: ic_restart_policy,
            });
        }
    }
    if !resolved_init_containers.is_empty()
        && let Ok(ij) = serde_json::to_string(&resolved_init_containers)
    {
        env.insert("TACHYK_INIT_LAUNCH_JSON".to_string(), ij);
    }

    let extended_resources = pod_effective_extended_resources(pod);
    let now = now_ns();
    let native_pod = Pod {
        namespace: ns.to_string(),
        name: name.to_string(),
        cpu_millis,
        mem_mib: mem_bytes / (1024 * 1024),
        node_selector,
        phase: PodPhase::Scheduled,
        node_name: Some(node_name.to_string()),
        created_at_ns: now,
        scheduled_at_ns: now,
        runtime_spec: PodRuntimeSpec {
            command,
            args,
            env,
            restart_policy,
        },
        labels,
        extended_resources,
        ..Pod::default()
    };

    let _ = store.put(nkey.into_bytes(), native_pod.encode().to_vec());
}

/// Schedules an unbound K8s Pod onto an available Ready Node (if one exists) and
/// projects the bound Pod into the native `pods/<ns>/<name>` store for `tachyk-agent`.
static SCHED_EVENT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[allow(clippy::too_many_arguments)]
fn emit_pod_scheduling_event(
    store: &Store,
    ns: &str,
    pod_name: &str,
    pod: &Value,
    event_type: &str,
    reason: &str,
    action: &str,
    message: &str,
    ts: &str,
) {
    let seq = SCHED_EVENT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let rev = store.current_revision() + 1;
    let ev_name = format!("{pod_name}.{rev:08x}{seq:08x}");
    let pod_uid = pod
        .get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let pod_rv = pod
        .get("metadata")
        .and_then(|m| m.get("resourceVersion"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let ev_uid = format!("tk-ev-sched-{rev:x}-{seq:x}");
    let involved = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "name": pod_name,
        "namespace": ns,
        "uid": pod_uid,
        "resourceVersion": pod_rv,
    });
    let core_ev = json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {
            "name": ev_name,
            "namespace": ns,
            "uid": ev_uid,
            "resourceVersion": rev.to_string(),
            "creationTimestamp": ts,
        },
        "involvedObject": involved,
        "reason": reason,
        "message": message,
        "type": event_type,
        "action": action,
        "source": {
            "component": "default-scheduler",
        },
        "reportingComponent": "default-scheduler",
        "reportingInstance": "tachyk-scheduler",
        "firstTimestamp": ts,
        "lastTimestamp": ts,
        "count": 1,
    });
    let core_key = format!("k8s/v1/events/{ns}/{ev_name}");
    if let Ok(encoded) = serde_json::to_vec(&core_ev) {
        let _ = store.put(core_key.into_bytes(), encoded);
    }
    let rev2 = store.current_revision() + 1;
    let v1_ev = json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {
            "name": ev_name,
            "namespace": ns,
            "uid": ev_uid,
            "resourceVersion": rev2.to_string(),
            "creationTimestamp": ts,
        },
        "regarding": involved,
        "reason": reason,
        "note": message,
        "type": event_type,
        "action": action,
        "reportingController": "default-scheduler",
        "reportingInstance": "tachyk-scheduler",
        "deprecatedSource": {
            "component": "default-scheduler",
        },
        "deprecatedFirstTimestamp": ts,
        "deprecatedLastTimestamp": ts,
        "deprecatedCount": 1,
    });
    let v1_key = format!("k8s/events.k8s.io/v1/events/{ns}/{ev_name}");
    if let Ok(encoded) = serde_json::to_vec(&v1_ev) {
        let _ = store.put(v1_key.into_bytes(), encoded);
    }
}

pub(crate) fn schedule_and_bridge_k8s_pod(
    store: &Store,
    token_signer: &TokenSigner,
    api_port: u16,
    ns: &str,
    name: &str,
    pod: &Value,
) {
    if pod
        .get("metadata")
        .and_then(|m| m.get("deletionTimestamp"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return;
    }
    let phase = pod
        .get("status")
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if matches!(phase, "Succeeded" | "Failed") {
        return;
    }

    let existing_node = pod
        .get("spec")
        .and_then(|s| s.get("nodeName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    if let Some(node_name) = existing_node {
        // Enforce kubelet PodFitsHostPorts admission for newly pre-bound pods
        // (not yet Running and not yet bridged to native storage).
        let already_admitted = store.get(pod_key(ns, name).as_bytes()).is_some();
        if !already_admitted {
            let req_ports = extract_pod_host_ports(pod);
            if !req_ports.is_empty() {
                let bound_by_node = collect_active_bound_pods_by_node(store, ns, name);
                let bound = bound_by_node
                    .get(node_name)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let conflicts = req_ports.iter().any(|rp| {
                    bound
                        .iter()
                        .any(|bp| bp.host_ports.iter().any(|hp| hp.conflicts_with(rp)))
                });
                if conflicts {
                    let ts = now_rfc3339();
                    let msg =
                        "Pod rejected: node didn't have free ports for the requested pod ports";
                    let mut rejected = pod.clone();
                    if let Some(root) = rejected.as_object_mut() {
                        let status = root
                            .entry("status".to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(stm) = status.as_object_mut() {
                            stm.insert("phase".to_string(), Value::String("Failed".to_string()));
                            stm.insert(
                                "reason".to_string(),
                                Value::String("HostPortConflict".to_string()),
                            );
                            stm.insert("message".to_string(), Value::String(msg.to_string()));
                            let host_ip = node_internal_ip(store, Some(node_name));
                            stm.entry("hostIP".to_string())
                                .or_insert_with(|| Value::String(host_ip));
                            stm.entry("startTime".to_string())
                                .or_insert_with(|| Value::String(ts.clone()));
                        }
                        if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
                            md.insert(
                                "resourceVersion".to_string(),
                                Value::String((store.current_revision() + 1).to_string()),
                            );
                        }
                    }
                    let k8s_key = format!("k8s/v1/pods/{ns}/{name}");
                    if let Ok(encoded) = serde_json::to_vec(&rejected) {
                        let _ = store.put(k8s_key.into_bytes(), encoded);
                    }
                    emit_pod_scheduling_event(
                        store,
                        ns,
                        name,
                        &rejected,
                        "Warning",
                        "HostPortConflict",
                        "Admitting",
                        msg,
                        &ts,
                    );
                    return;
                }
            }
        }
        project_k8s_pod_to_native(store, token_signer, api_port, ns, name, pod, node_name);
        return;
    }

    let ts = now_rfc3339();
    let chosen_node = match evaluate_scheduling_for_pod(store, ns, name, pod) {
        ScheduleDecision::NoNodes => return,
        ScheduleDecision::Bind(node) => node,
        ScheduleDecision::PreemptAndBind { node, victims } => {
            let mut all_removed = true;
            for victim in &victims {
                if !evict_preempted_victim(store, victim, &ts) {
                    all_removed = false;
                }
            }
            if !all_removed {
                let mut pending_upd = pod.clone();
                if let Some(root) = pending_upd.as_object_mut() {
                    let status = root
                        .entry("status".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(stm) = status.as_object_mut() {
                        stm.insert("phase".to_string(), Value::String("Pending".to_string()));
                        stm.insert("nominatedNodeName".to_string(), Value::String(node));
                        let mut conds = stm
                            .get("conditions")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        upsert_condition_with_reason(
                            &mut conds,
                            "PodScheduled",
                            "False",
                            Some("Unschedulable"),
                            Some("waiting for preempted pods to terminate"),
                            &ts,
                        );
                        stm.insert("conditions".to_string(), Value::Array(conds));
                    }
                    if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
                        md.insert(
                            "resourceVersion".to_string(),
                            Value::String((store.current_revision() + 1).to_string()),
                        );
                    }
                }
                let k8s_key = format!("k8s/v1/pods/{ns}/{name}");
                if let Ok(encoded) = serde_json::to_vec(&pending_upd) {
                    let _ = store.put(k8s_key.into_bytes(), encoded);
                }
                return;
            }
            node
        }
        ScheduleDecision::Unschedulable(msg) => {
            let already_marked = pod
                .get("status")
                .and_then(|s| s.get("conditions"))
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().any(|c| {
                        c.get("type").and_then(Value::as_str) == Some("PodScheduled")
                            && c.get("status").and_then(Value::as_str) == Some("False")
                            && c.get("reason").and_then(Value::as_str) == Some("Unschedulable")
                    })
                });
            if !already_marked {
                let mut updated = pod.clone();
                if let Some(root) = updated.as_object_mut() {
                    let status = root
                        .entry("status".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(stm) = status.as_object_mut() {
                        stm.entry("phase".to_string())
                            .or_insert_with(|| Value::String("Pending".to_string()));
                        let mut conds = stm
                            .get("conditions")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        upsert_condition_with_reason(
                            &mut conds,
                            "PodScheduled",
                            "False",
                            Some("Unschedulable"),
                            Some(&msg),
                            &ts,
                        );
                        stm.insert("conditions".to_string(), Value::Array(conds));
                    }
                    if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
                        md.insert(
                            "resourceVersion".to_string(),
                            Value::String((store.current_revision() + 1).to_string()),
                        );
                    }
                }
                let k8s_key = format!("k8s/v1/pods/{ns}/{name}");
                if let Ok(encoded) = serde_json::to_vec(&updated) {
                    let _ = store.put(k8s_key.into_bytes(), encoded);
                }
                emit_pod_scheduling_event(
                    store,
                    ns,
                    name,
                    &updated,
                    "Warning",
                    "FailedScheduling",
                    "Scheduling",
                    &msg,
                    &ts,
                );
            }
            return;
        }
    };

    let mut updated = pod.clone();
    if let Some(root) = updated.as_object_mut() {
        let spec = root
            .entry("spec".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(sm) = spec.as_object_mut() {
            sm.insert("nodeName".to_string(), Value::String(chosen_node.clone()));
        }
        let status = root
            .entry("status".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(stm) = status.as_object_mut() {
            if stm
                .get("phase")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            {
                stm.insert("phase".to_string(), Value::String("Pending".to_string()));
            }
            let host_ip = node_internal_ip(store, Some(&chosen_node));
            stm.entry("hostIP".to_string())
                .or_insert_with(|| Value::String(host_ip));
            stm.entry("startTime".to_string())
                .or_insert_with(|| Value::String(ts.clone()));
            let mut conds = stm
                .get("conditions")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            upsert_condition(&mut conds, "PodScheduled", "True", &ts);
            stm.insert("conditions".to_string(), Value::Array(conds));
        }
        if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
            md.insert(
                "resourceVersion".to_string(),
                Value::String((store.current_revision() + 1).to_string()),
            );
        }
    }

    let k8s_key = format!("k8s/v1/pods/{ns}/{name}");
    if let Ok(encoded) = serde_json::to_vec(&updated) {
        let _ = store.put(k8s_key.into_bytes(), encoded);
    }
    emit_pod_scheduling_event(
        store,
        ns,
        name,
        &updated,
        "Normal",
        "Scheduled",
        "Binding",
        &format!("Successfully assigned {ns}/{name} to {chosen_node}"),
        &ts,
    );
    project_k8s_pod_to_native(
        store,
        token_signer,
        api_port,
        ns,
        name,
        &updated,
        &chosen_node,
    );
}

/// Re-resolves and propagates live volume snapshots (Secret, ConfigMap, projected, downwardAPI)
/// for all active Pods in `ns` after a Secret or ConfigMap mutation or deletion.
pub(crate) fn refresh_namespace_pod_volumes(
    store: &Store,
    token_signer: &TokenSigner,
    api_port: u16,
    ns: &str,
) {
    let prefix = format!("k8s/v1/pods/{ns}/");
    for entry in store.list_prefix(prefix.as_bytes()) {
        let Ok(pod) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let phase = pod
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if matches!(phase, "Succeeded" | "Failed") {
            continue;
        }
        let Some(node_name) = pod
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(name) = pod
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        project_k8s_pod_to_native(store, token_signer, api_port, ns, name, &pod, node_name);
    }
}

/// Refreshes projected/config volumes for all active scheduled Pods across all namespaces
/// (e.g. when a cluster-scoped ClusterTrustBundle is created or updated).
pub(crate) fn refresh_all_pod_volumes(store: &Store, token_signer: &TokenSigner, api_port: u16) {
    let mut namespaces = std::collections::BTreeSet::new();
    for entry in store.list_prefix(b"k8s/v1/pods/") {
        if let Ok(pod) = serde_json::from_slice::<Value>(&entry.value)
            && let Some(ns) = pod
                .get("metadata")
                .and_then(|m| m.get("namespace"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            namespaces.insert(ns.to_string());
        }
    }
    for ns in namespaces {
        refresh_namespace_pod_volumes(store, token_signer, api_port, &ns);
    }
}

/// Removes the bridged native `pods/<ns>/<name>` entry when a K8s Pod is deleted.
pub(crate) fn delete_bridged_native_pod(store: &Store, ns: &str, name: &str) {
    let _ = store.delete(pod_key(ns, name).as_bytes());
    let _ = store.delete(pod_containers_key(ns, name).as_bytes());
}

/// Schedules any pending unscheduled K8s Pods (highest priority first) after a Node joins or Pod frees capacity.
pub(crate) fn schedule_pending_pods(store: &Store, token_signer: &TokenSigner, api_port: u16) {
    let mut pending: Vec<(i64, String, String, Value)> = Vec::new();
    for entry in store.list_prefix(b"k8s/v1/pods/") {
        let Ok(pod) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        if pod
            .get("metadata")
            .and_then(|m| m.get("deletionTimestamp"))
            .is_some()
        {
            continue;
        }
        let phase = pod
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if matches!(phase, "Succeeded" | "Failed") {
            continue;
        }
        let ns = pod
            .get("metadata")
            .and_then(|m| m.get("namespace"))
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_string();
        if !crate::controllers::namespace_is_active(store, &ns) {
            continue;
        }
        let Some(name) = pod
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
        else {
            continue;
        };
        let has_node = pod
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if has_node && (phase == "Running" || store.get(pod_key(&ns, &name).as_bytes()).is_some()) {
            continue;
        }
        let prio = pod
            .get("spec")
            .and_then(|s| s.get("priority"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        pending.push((prio, ns, name, pod));
    }
    pending.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, ns, name, pod) in pending {
        schedule_and_bridge_k8s_pod(store, token_signer, api_port, &ns, &name, &pod);
    }
}

fn format_agent_container_status(st: &AgentContainerStatus, ts: &str) -> Value {
    let started_ts = if st.started_at_ms > 0 {
        crate::bootstrap::epoch_ms_to_rfc3339(st.started_at_ms)
    } else {
        ts.to_string()
    };
    let finished_ts = if st.finished_at_ms > 0 {
        crate::bootstrap::epoch_ms_to_rfc3339(st.finished_at_ms)
    } else {
        ts.to_string()
    };
    let state = match st.state.as_str() {
        "running" => json!({ "running": { "startedAt": started_ts } }),
        "terminated" => {
            let mut term = Map::new();
            term.insert("exitCode".to_string(), json!(st.exit_code.unwrap_or(0)));
            term.insert(
                "reason".to_string(),
                Value::String(st.reason.clone().unwrap_or_else(|| {
                    if st.exit_code.unwrap_or(0) == 0 {
                        "Completed".to_string()
                    } else {
                        "Error".to_string()
                    }
                })),
            );
            if let Some(ref msg) = st.message
                && !msg.is_empty()
            {
                term.insert("message".to_string(), Value::String(msg.clone()));
            }
            if st.started_at_ms > 0 {
                term.insert("startedAt".to_string(), Value::String(started_ts.clone()));
            }
            term.insert("finishedAt".to_string(), Value::String(finished_ts));
            json!({ "terminated": Value::Object(term) })
        }
        _ => {
            let mut waiting = Map::new();
            waiting.insert(
                "reason".to_string(),
                Value::String(
                    st.reason
                        .clone()
                        .unwrap_or_else(|| "ContainerCreating".to_string()),
                ),
            );
            if let Some(ref msg) = st.message
                && !msg.is_empty()
            {
                waiting.insert("message".to_string(), Value::String(msg.clone()));
            }
            json!({ "waiting": Value::Object(waiting) })
        }
    };
    let last_state = if let Some(ref lt) = st.last_terminated {
        let mut term = Map::new();
        term.insert("exitCode".to_string(), json!(lt.exit_code));
        term.insert(
            "reason".to_string(),
            Value::String(lt.reason.clone().unwrap_or_else(|| {
                if lt.exit_code == 0 {
                    "Completed".to_string()
                } else {
                    "Error".to_string()
                }
            })),
        );
        if let Some(ref msg) = lt.message
            && !msg.is_empty()
        {
            term.insert("message".to_string(), Value::String(msg.clone()));
        }
        if lt.started_at_ms > 0 {
            term.insert(
                "startedAt".to_string(),
                Value::String(crate::bootstrap::epoch_ms_to_rfc3339(lt.started_at_ms)),
            );
        }
        let lt_finished = if lt.finished_at_ms > 0 {
            crate::bootstrap::epoch_ms_to_rfc3339(lt.finished_at_ms)
        } else {
            ts.to_string()
        };
        term.insert("finishedAt".to_string(), Value::String(lt_finished));
        json!({ "terminated": Value::Object(term) })
    } else {
        json!({})
    };
    json!({
        "name": st.name,
        "image": st.image,
        "ready": st.ready,
        "started": st.started,
        "restartCount": st.restart_count,
        "state": state,
        "lastState": last_state,
    })
}

/// Attaches `resources` and `allocatedResources` to a container status entry from its Pod spec
/// container definition so InPlace Pod Resize clients never encounter nil `containerStatus.resources`.
pub(crate) fn enrich_container_status_resources(status_obj: &mut Value, spec_container: &Value) {
    let Some(sm) = status_obj.as_object_mut() else {
        return;
    };
    let resources = spec_container
        .get("resources")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if let Some(reqs) = resources
        .get("requests")
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
    {
        sm.insert(
            "allocatedResources".to_string(),
            Value::Object(reqs.clone()),
        );
    }
    sm.insert("resources".to_string(), resources);
}

fn build_aux_container_statuses(
    k8s_pod: &Value,
    spec_field: &str,
    native_phase: PodPhase,
    ts: &str,
) -> Vec<Value> {
    let Some(containers) = k8s_pod
        .get("spec")
        .and_then(|s| s.get(spec_field))
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    else {
        return Vec::new();
    };
    let is_init = spec_field == "initContainers";
    containers
        .iter()
        .map(|c| {
            let cname = c.get("name").and_then(Value::as_str).unwrap_or("aux");
            let cimage = c.get("image").and_then(Value::as_str).unwrap_or("");
            let (ready, started, state) = if is_init {
                match native_phase {
                    PodPhase::Running | PodPhase::Succeeded => (
                        true,
                        true,
                        json!({
                            "terminated": {
                                "exitCode": 0,
                                "reason": "Completed",
                                "startedAt": ts,
                                "finishedAt": ts,
                            }
                        }),
                    ),
                    PodPhase::Failed => (
                        false,
                        false,
                        json!({
                            "terminated": {
                                "exitCode": 1,
                                "reason": "Error",
                                "startedAt": ts,
                                "finishedAt": ts,
                            }
                        }),
                    ),
                    _ => (
                        false,
                        false,
                        json!({ "waiting": { "reason": "PodInitializing" } }),
                    ),
                }
            } else {
                match native_phase {
                    PodPhase::Running => (true, true, json!({ "running": { "startedAt": ts } })),
                    PodPhase::Succeeded | PodPhase::Failed => (
                        false,
                        false,
                        json!({
                            "terminated": {
                                "exitCode": 0,
                                "reason": "Completed",
                                "finishedAt": ts,
                            }
                        }),
                    ),
                    _ => (
                        false,
                        false,
                        json!({ "waiting": { "reason": "ContainerCreating" } }),
                    ),
                }
            };
            let mut st = json!({
                "name": cname,
                "image": cimage,
                "ready": ready,
                "started": started,
                "restartCount": 0,
                "state": state,
            });
            enrich_container_status_resources(&mut st, c);
            st
        })
        .collect()
}

/// Projects native `tachyk-agent` Pod status transitions back into `k8s/v1/pods/<ns>/<name>`.
pub(crate) fn project_native_pod_status_to_k8s(store: &Store, native: &Pod) -> Option<Value> {
    let k8s_key = format!("k8s/v1/pods/{}/{}", native.namespace, native.name);
    let entry = store.get(k8s_key.as_bytes())?;
    let mut k8s_pod = serde_json::from_slice::<Value>(&entry.value).ok()?;
    if k8s_pod
        .get("status")
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        == Some("Failed")
        && k8s_pod
            .get("status")
            .and_then(|s| s.get("reason"))
            .and_then(Value::as_str)
            == Some("DeadlineExceeded")
    {
        return None;
    }

    let target_phase = match native.phase {
        PodPhase::Pending | PodPhase::Scheduled | PodPhase::Starting => "Pending",
        PodPhase::Running => "Running",
        PodPhase::Succeeded => "Succeeded",
        PodPhase::Failed => "Failed",
    };
    let ts = now_rfc3339();

    let per_container: Option<Vec<AgentContainerStatus>> = store
        .get(pod_containers_key(&native.namespace, &native.name).as_bytes())
        .and_then(|e| serde_json::from_slice::<Vec<AgentContainerStatus>>(&e.value).ok())
        .filter(|v| !v.is_empty());

    let has_readiness_probe = k8s_pod
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|c| c.get("readinessProbe").is_some_and(|p| !p.is_null()))
        });
    let is_ready = if let Some(ref pcs) = per_container {
        native.phase == PodPhase::Running && pcs.iter().all(|c| c.ready)
    } else {
        native.phase == PodPhase::Running && !has_readiness_probe
    };
    let ready_str = if is_ready { "True" } else { "False" };

    let mut new_status = k8s_pod
        .get("status")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let spec_containers = k8s_pod
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array);
    let has_init_containers = k8s_pod
        .get("spec")
        .and_then(|s| s.get("initContainers"))
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let init_key = pod_init_statuses_key(&native.namespace, &native.name);
    let agent_init_statuses: Option<Vec<AgentContainerStatus>> = store
        .get(init_key.as_bytes())
        .and_then(|e| serde_json::from_slice::<Vec<AgentContainerStatus>>(&e.value).ok())
        .filter(|v| !v.is_empty());
    let sidecar_init_names: std::collections::HashSet<&str> = k8s_pod
        .get("spec")
        .and_then(|s| s.get("initContainers"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|c| c.get("restartPolicy").and_then(Value::as_str) == Some("Always"))
                .filter_map(|c| c.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    let is_init_done = |s: &AgentContainerStatus| -> bool {
        if sidecar_init_names.contains(s.name.as_str()) {
            (s.state == "running" && s.started)
                || (s.state == "terminated" && s.exit_code == Some(0))
        } else {
            s.state == "terminated" && s.exit_code == Some(0)
        }
    };
    let init_all_completed = agent_init_statuses
        .as_ref()
        .is_some_and(|list| list.iter().all(&is_init_done));
    let init_incomplete = has_init_containers
        && (native.runtime_status.reason.as_deref() == Some("InitContainerError")
            || (agent_init_statuses.is_some() && !init_all_completed)
            || matches!(
                native.phase,
                PodPhase::Pending | PodPhase::Scheduled | PodPhase::Starting
            ));
    let incomplete_init_names: Vec<String> = if init_incomplete {
        if let Some(ref list) = agent_init_statuses {
            list.iter()
                .filter(|s| !is_init_done(s))
                .map(|s| s.name.clone())
                .collect()
        } else {
            k8s_pod
                .get("spec")
                .and_then(|s| s.get("initContainers"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|c| c.get("name").and_then(Value::as_str))
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default()
        }
    } else {
        Vec::new()
    };
    let mut c_statuses: Vec<Value> = if let Some(ref pcs) = per_container {
        pcs.iter()
            .map(|st| {
                let mut v = format_agent_container_status(st, &ts);
                if init_incomplete
                    && st.state == "waiting"
                    && let Some(wm) = v
                        .get_mut("state")
                        .and_then(|s| s.get_mut("waiting"))
                        .and_then(Value::as_object_mut)
                {
                    wm.insert(
                        "reason".to_string(),
                        Value::String("PodInitializing".to_string()),
                    );
                }
                v
            })
            .collect()
    } else {
        let mut list = Vec::new();
        if let Some(containers) = k8s_pod
            .get("spec")
            .and_then(|s| s.get("containers"))
            .and_then(Value::as_array)
        {
            for c in containers {
                let cname = c
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("main")
                    .to_string();
                let cimage = c
                    .get("image")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let state = match native.phase {
                    PodPhase::Running => json!({ "running": { "startedAt": ts } }),
                    PodPhase::Succeeded => {
                        let mut term = Map::new();
                        term.insert(
                            "exitCode".to_string(),
                            json!(native.runtime_status.exit_code.unwrap_or(0)),
                        );
                        term.insert("reason".to_string(), Value::String("Completed".to_string()));
                        if let Some(ref msg) = native.runtime_status.message {
                            term.insert("message".to_string(), Value::String(msg.clone()));
                        }
                        term.insert("finishedAt".to_string(), Value::String(ts.clone()));
                        json!({ "terminated": Value::Object(term) })
                    }
                    PodPhase::Failed
                        if native.runtime_status.reason.as_deref()
                            == Some("InitContainerError") =>
                    {
                        json!({ "waiting": { "reason": "PodInitializing" } })
                    }
                    PodPhase::Failed => {
                        let mut term = Map::new();
                        term.insert(
                            "exitCode".to_string(),
                            json!(native.runtime_status.exit_code.unwrap_or(1)),
                        );
                        term.insert(
                            "reason".to_string(),
                            Value::String(
                                native
                                    .runtime_status
                                    .reason
                                    .clone()
                                    .unwrap_or_else(|| "Error".to_string()),
                            ),
                        );
                        if let Some(ref msg) = native.runtime_status.message {
                            term.insert("message".to_string(), Value::String(msg.clone()));
                        }
                        term.insert("finishedAt".to_string(), Value::String(ts.clone()));
                        json!({ "terminated": Value::Object(term) })
                    }
                    _ => {
                        let has_init = k8s_pod
                            .get("spec")
                            .and_then(|s| s.get("initContainers"))
                            .and_then(Value::as_array)
                            .is_some_and(|a| !a.is_empty());
                        let wait_reason = if has_init {
                            "PodInitializing"
                        } else {
                            "ContainerCreating"
                        };
                        json!({ "waiting": { "reason": wait_reason } })
                    }
                };
                list.push(json!({
                    "name": cname,
                    "image": cimage,
                    "ready": is_ready,
                    "started": native.phase == PodPhase::Running,
                    "restartCount": native.runtime_status.restarts,
                    "state": state,
                }));
            }
        }
        list
    };

    new_status.insert("phase".to_string(), Value::String(target_phase.to_string()));
    if let Some(pod_gen) = k8s_pod
        .get("metadata")
        .and_then(|m| m.get("generation"))
        .and_then(Value::as_i64)
    {
        new_status.insert("observedGeneration".to_string(), json!(pod_gen));
    }
    if let Some(pod_res) = k8s_pod
        .get("spec")
        .and_then(|s| s.get("resources"))
        .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
    {
        new_status.insert("resources".to_string(), pod_res.clone());
    }
    new_status
        .entry("qosClass".to_string())
        .or_insert_with(|| Value::String(compute_pod_qos_class(&k8s_pod).to_string()));
    new_status
        .entry("startTime".to_string())
        .or_insert_with(|| Value::String(ts.clone()));
    let resolved_host_ip = node_internal_ip(store, native.node_name.as_deref());
    let existing_host_ip = new_status
        .get("hostIP")
        .and_then(Value::as_str)
        .unwrap_or("");
    if existing_host_ip.is_empty()
        || (existing_host_ip == "127.0.0.1" && resolved_host_ip != "127.0.0.1")
    {
        new_status.insert(
            "hostIP".to_string(),
            Value::String(resolved_host_ip.clone()),
        );
        new_status.insert("hostIPs".to_string(), json!([{ "ip": resolved_host_ip }]));
    }
    if matches!(
        native.phase,
        PodPhase::Running | PodPhase::Succeeded | PodPhase::Failed
    ) {
        let ip = native
            .pod_ip
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| resolved_host_ip.clone());
        let existing_pod_ip = new_status
            .get("podIP")
            .and_then(Value::as_str)
            .unwrap_or("");
        if existing_pod_ip.is_empty() || (existing_pod_ip == "127.0.0.1" && ip != "127.0.0.1") {
            new_status.insert("podIP".to_string(), Value::String(ip.clone()));
            new_status.insert("podIPs".to_string(), json!([{ "ip": ip }]));
        }
    }

    let mut conds = new_status
        .get("conditions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let ready_to_start_str = if native.phase == PodPhase::Running {
        "True"
    } else {
        "False"
    };
    upsert_condition(
        &mut conds,
        "PodReadyToStartContainers",
        ready_to_start_str,
        &ts,
    );
    upsert_condition(&mut conds, "PodScheduled", "True", &ts);
    if init_incomplete {
        let init_msg = if incomplete_init_names.is_empty() {
            "containers with incomplete status".to_string()
        } else {
            format!(
                "containers with incomplete status: [{}]",
                incomplete_init_names.join(" ")
            )
        };
        upsert_condition_with_reason(
            &mut conds,
            "Initialized",
            "False",
            Some("ContainersNotInitialized"),
            Some(&init_msg),
            &ts,
        );
    } else {
        upsert_condition(&mut conds, "Initialized", "True", &ts);
    }
    upsert_condition(&mut conds, "ContainersReady", ready_str, &ts);
    upsert_condition(&mut conds, "Ready", ready_str, &ts);
    new_status.insert("conditions".to_string(), Value::Array(conds));
    if let Some(specs) = spec_containers {
        for cs in &mut c_statuses {
            if let Some(cname) = cs.get("name").and_then(Value::as_str)
                && let Some(sc) = specs
                    .iter()
                    .find(|c| c.get("name").and_then(Value::as_str) == Some(cname))
            {
                enrich_container_status_resources(cs, sc);
            }
        }
    }
    let init_statuses = if let Some(ref agent_inits) = agent_init_statuses {
        agent_inits
            .iter()
            .map(|st| format_agent_container_status(st, &ts))
            .collect()
    } else {
        build_aux_container_statuses(&k8s_pod, "initContainers", native.phase, &ts)
    };
    if !init_statuses.is_empty() {
        new_status.insert(
            "initContainerStatuses".to_string(),
            Value::Array(init_statuses),
        );
    }
    let eph_key = pod_ephemeral_statuses_key(&native.namespace, &native.name);
    let eph_statuses = if let Some(entry) = store.get(eph_key.as_bytes())
        && let Ok(agent_eph) = serde_json::from_slice::<Vec<AgentContainerStatus>>(&entry.value)
        && !agent_eph.is_empty()
    {
        agent_eph
            .iter()
            .map(|st| format_agent_container_status(st, &ts))
            .collect()
    } else {
        build_aux_container_statuses(&k8s_pod, "ephemeralContainers", native.phase, &ts)
    };
    if !eph_statuses.is_empty() {
        new_status.insert(
            "ephemeralContainerStatuses".to_string(),
            Value::Array(eph_statuses),
        );
    }
    new_status.insert("containerStatuses".to_string(), Value::Array(c_statuses));

    if let Some(root) = k8s_pod.as_object_mut() {
        root.insert("status".to_string(), Value::Object(new_status));
        if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
            md.insert(
                "resourceVersion".to_string(),
                Value::String((store.current_revision() + 1).to_string()),
            );
        }
    }

    if let Ok(encoded) = serde_json::to_vec(&k8s_pod) {
        let _ = store.put(k8s_key.into_bytes(), encoded);
        let pod_uid = k8s_pod
            .get("metadata")
            .and_then(|m| m.get("uid"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let node_name = native
            .node_name
            .as_deref()
            .or_else(|| {
                k8s_pod
                    .get("spec")
                    .and_then(|s| s.get("nodeName"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("");
        let primary_cname = k8s_pod
            .get("spec")
            .and_then(|s| s.get("containers"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("main");
        match native.phase {
            PodPhase::Running | PodPhase::Succeeded => {
                emit_pod_lifecycle_event_once(
                    store,
                    &native.namespace,
                    &native.name,
                    pod_uid,
                    node_name,
                    primary_cname,
                    "Normal",
                    "Started",
                    &format!("Started container {primary_cname}"),
                    &ts,
                );
            }
            PodPhase::Failed => {
                let msg = native
                    .runtime_status
                    .message
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Pod failed");
                emit_pod_lifecycle_event_once(
                    store,
                    &native.namespace,
                    &native.name,
                    pod_uid,
                    node_name,
                    primary_cname,
                    "Warning",
                    "Failed",
                    msg,
                    &ts,
                );
            }
            PodPhase::Pending | PodPhase::Scheduled | PodPhase::Starting => {}
        }
        return Some(k8s_pod);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn emit_pod_lifecycle_event_once(
    store: &Store,
    ns: &str,
    pod_name: &str,
    pod_uid: &str,
    node_name: &str,
    container_name: &str,
    event_type: &str,
    reason: &str,
    message: &str,
    ts: &str,
) {
    let suffix = reason.to_ascii_lowercase();
    let uid_tag: String = pod_uid
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    let ev_name = if uid_tag.is_empty() {
        format!("{pod_name}.{suffix}")
    } else {
        format!("{pod_name}.{uid_tag}.{suffix}")
    };
    let v1_key = format!("k8s/v1/events/{ns}/{ev_name}");
    if store.get(v1_key.as_bytes()).is_some() {
        return;
    }
    let rev = store.current_revision() + 1;
    let field_path = format!("spec.containers{{{container_name}}}");
    let v1_ev = json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {
            "name": ev_name,
            "namespace": ns,
            "uid": crate::bootstrap::synthetic_uid(&format!("ev:{ns}:{ev_name}")),
            "resourceVersion": rev.to_string(),
            "creationTimestamp": ts,
        },
        "involvedObject": {
            "apiVersion": "v1",
            "kind": "Pod",
            "name": pod_name,
            "namespace": ns,
            "uid": pod_uid,
            "fieldPath": field_path,
        },
        "reason": reason,
        "message": message,
        "source": {
            "component": "kubelet",
            "host": node_name,
        },
        "firstTimestamp": ts,
        "lastTimestamp": ts,
        "count": 1,
        "type": event_type,
        "reportingComponent": "kubelet",
        "reportingInstance": node_name,
    });
    if let Ok(encoded) = serde_json::to_vec(&v1_ev) {
        let _ = store.put(v1_key.into_bytes(), encoded);
    }
    let ev1_key = format!("k8s/events.k8s.io/v1/events/{ns}/{ev_name}");
    let ev1_obj = json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {
            "name": ev_name,
            "namespace": ns,
            "uid": crate::bootstrap::synthetic_uid(&format!("ev:{ns}:{ev_name}")),
            "resourceVersion": (rev + 1).to_string(),
            "creationTimestamp": ts,
        },
        "eventTime": ts,
        "reportingController": "kubelet",
        "reportingInstance": node_name,
        "action": reason,
        "reason": reason,
        "note": message,
        "type": event_type,
        "regarding": {
            "apiVersion": "v1",
            "kind": "Pod",
            "name": pod_name,
            "namespace": ns,
            "uid": pod_uid,
            "fieldPath": field_path,
        },
    });
    if let Ok(encoded) = serde_json::to_vec(&ev1_obj) {
        let _ = store.put(ev1_key.into_bytes(), encoded);
    }
}

/// Terminates any non-terminal Pod whose `spec.activeDeadlineSeconds` has elapsed since
/// `status.startTime` (or `metadata.creationTimestamp`), setting `status.phase = "Failed"`
/// and `status.reason = "DeadlineExceeded"` and marking the native pod `Failed` so the
/// node agent stops its containers.
pub(crate) fn enforce_pod_active_deadlines(
    store: &Store,
    endpoint_registry: &tachyk_net::EndpointRegistry,
    now_secs: i64,
) -> usize {
    const DEADLINE_MSG: &str = "Pod was active on the node longer than the specified deadline";
    let ts = now_rfc3339();
    let mut terminated = 0usize;

    for entry in store.list_prefix(b"k8s/v1/pods/") {
        let Ok(mut pod) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let phase = pod
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if phase == "Succeeded" || phase == "Failed" {
            continue;
        }
        let Some(deadline_secs) = pod
            .get("spec")
            .and_then(|s| s.get("activeDeadlineSeconds"))
            .and_then(Value::as_i64)
            .filter(|&d| d >= 0)
        else {
            continue;
        };
        let start_str = pod
            .get("status")
            .and_then(|s| s.get("startTime"))
            .and_then(Value::as_str)
            .or_else(|| {
                pod.get("metadata")
                    .and_then(|m| m.get("creationTimestamp"))
                    .and_then(Value::as_str)
            });
        let Some(start_secs) = start_str.and_then(crate::controllers::parse_rfc3339_epoch_secs)
        else {
            continue;
        };
        if now_secs < start_secs.saturating_add(deadline_secs) {
            continue;
        }

        let ns = pod
            .get("metadata")
            .and_then(|m| m.get("namespace"))
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_string();
        let name = pod
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }

        let mut new_status = pod
            .get("status")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        new_status.insert("phase".to_string(), Value::String("Failed".to_string()));
        new_status.insert(
            "reason".to_string(),
            Value::String("DeadlineExceeded".to_string()),
        );
        new_status.insert(
            "message".to_string(),
            Value::String(DEADLINE_MSG.to_string()),
        );

        let mut conds = new_status
            .get("conditions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        upsert_condition(&mut conds, "ContainersReady", "False", &ts);
        upsert_condition(&mut conds, "Ready", "False", &ts);
        new_status.insert("conditions".to_string(), Value::Array(conds));

        if let Some(cstats) = new_status
            .get_mut("containerStatuses")
            .and_then(Value::as_array_mut)
        {
            for cs in cstats.iter_mut() {
                if let Some(obj) = cs.as_object_mut() {
                    obj.insert("ready".to_string(), json!(false));
                    obj.insert("started".to_string(), json!(false));
                    obj.insert(
                        "state".to_string(),
                        json!({
                            "terminated": {
                                "exitCode": 137,
                                "reason": "DeadlineExceeded",
                                "message": DEADLINE_MSG,
                                "finishedAt": ts,
                            }
                        }),
                    );
                }
            }
        }

        if let Some(root) = pod.as_object_mut() {
            root.insert("status".to_string(), Value::Object(new_status));
            if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
                md.insert(
                    "resourceVersion".to_string(),
                    Value::String((store.current_revision() + 1).to_string()),
                );
            }
        }

        if let Ok(encoded) = serde_json::to_vec(&pod) {
            let _ = store.put(entry.key.clone(), encoded);
        }

        let nkey = pod_key(&ns, &name);
        if let Some(nentry) = store.get(nkey.as_bytes())
            && let Ok(mut native) = Pod::decode(&nentry.value)
            && !matches!(native.phase, PodPhase::Succeeded | PodPhase::Failed)
        {
            native.phase = PodPhase::Failed;
            native.runtime_status.exit_code = Some(137);
            native.runtime_status.reason = Some("DeadlineExceeded".to_string());
            native.runtime_status.message = Some(DEADLINE_MSG.to_string());
            let _ = store.put(nkey.into_bytes(), native.encode());
        }

        crate::networking::on_pod_changed(store, endpoint_registry, &ns, &pod, &ts);
        crate::policy_resources::reconcile_pdbs_in_namespace(store, &ns);
        crate::controllers::reconcile_on_pod_event(store, endpoint_registry, &ns, &pod, &ts);
        terminated += 1;
    }

    terminated
}

/// Spawns a background watcher that projects native `tachyk-agent` Pod status updates
/// from `pods/<ns>/<name>` and `pod_containers/<ns>/<name>` back into `k8s/v1/pods/<ns>/<name>`
/// and triggers owning workload controllers (e.g. Jobs, ReplicaSets) to reconcile.
fn mark_k8s_pod_failed_on_native_delete(store: &Store, ns: &str, name: &str) -> Option<Value> {
    // If a replacement native pod already exists under the same key, this delete
    // event belonged to an older incarnation and must not fail the new pod.
    let native_key = format!("pods/{ns}/{name}");
    if store.get(native_key.as_bytes()).is_some() {
        return None;
    }
    let k8s_key = format!("k8s/v1/pods/{ns}/{name}");
    let entry = store.get(k8s_key.as_bytes())?;
    let mut pod: Value = serde_json::from_slice(&entry.value).ok()?;
    // An unbound Pending pod (e.g. freshly recreated by a ReplicaSet with the same
    // deterministic name right before the old native pod key is deleted) has no
    // backing native pod yet and must not be marked Failed.
    let has_node = pod
        .pointer("/spec/nodeName")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    if !has_node {
        return None;
    }
    let phase = pod
        .pointer("/status/phase")
        .and_then(Value::as_str)
        .unwrap_or("");
    if phase == "Succeeded" || phase == "Failed" {
        return None;
    }
    let ts = now_rfc3339();
    let status = pod
        .as_object_mut()?
        .entry("status")
        .or_insert_with(|| json!({}));
    if let Some(st) = status.as_object_mut() {
        st.insert("phase".to_string(), json!("Failed"));
        st.insert("reason".to_string(), json!("NativePodDeleted"));
        st.insert(
            "message".to_string(),
            json!("backing native pod was removed"),
        );
        let conds = st.entry("conditions").or_insert_with(|| json!([]));
        if let Some(arr) = conds.as_array_mut() {
            let mut updated_ready = false;
            for c in arr.iter_mut() {
                if c.get("type").and_then(Value::as_str) == Some("Ready")
                    && let Some(co) = c.as_object_mut()
                {
                    co.insert("status".to_string(), json!("False"));
                    co.insert("reason".to_string(), json!("NativePodDeleted"));
                    co.insert("lastTransitionTime".to_string(), json!(ts));
                    updated_ready = true;
                }
            }
            if !updated_ready {
                arr.push(json!({
                    "type": "Ready",
                    "status": "False",
                    "reason": "NativePodDeleted",
                    "lastTransitionTime": ts,
                }));
            }
        }
        if let Some(cs) = st
            .get_mut("containerStatuses")
            .and_then(Value::as_array_mut)
        {
            for c in cs.iter_mut() {
                if let Some(co) = c.as_object_mut() {
                    co.insert("ready".to_string(), json!(false));
                }
            }
        }
    }
    let bytes = serde_json::to_vec(&pod).ok()?;
    let _ = store.put(k8s_key, bytes);
    Some(pod)
}

pub(crate) fn spawn_native_pod_status_projector(
    store: Arc<Store>,
    endpoint_registry: Arc<tachyk_net::EndpointRegistry>,
    token_signer: Arc<TokenSigner>,
    api_port: u16,
) -> oneshot::Sender<()> {
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut watch_pods = store.watch(PODS_PREFIX.to_vec());
    let mut watch_containers = store.watch(POD_CONTAINERS_PREFIX.as_bytes().to_vec());
    tokio::spawn(async move {
        let mut deadline_tick = tokio::time::interval(std::time::Duration::from_millis(500));
        deadline_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut stale_tick_count: u64 = 0;
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                _ = deadline_tick.tick() => {
                    let now_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    enforce_pod_active_deadlines(&store, &endpoint_registry, now_secs);
                    stale_tick_count = stale_tick_count.wrapping_add(1);
                    if stale_tick_count.is_multiple_of(2) {
                        schedule_pending_pods(&store, &token_signer, api_port);
                    }
                    if stale_tick_count.is_multiple_of(4) {
                        evict_pods_on_stale_nodes(&store, &endpoint_registry, &token_signer, api_port);
                    }
                }
                res = watch_pods.recv() => {
                    let Ok(ev) = res else {
                        continue;
                    };
                    if ev.kind == WatchEventKind::Put
                        && let Some(raw) = ev.value
                        && let Ok(pod) = Pod::decode(&raw)
                        && let Some(k8s_pod) = project_native_pod_status_to_k8s(&store, &pod)
                    {
                        let ts = now_rfc3339();
                        crate::networking::on_pod_changed(
                            &store,
                            &endpoint_registry,
                            &pod.namespace,
                            &k8s_pod,
                            &ts,
                        );
                        crate::policy_resources::reconcile_pdbs_in_namespace(&store, &pod.namespace);
                        crate::controllers::reconcile_on_pod_event(
                            &store,
                            &endpoint_registry,
                            &pod.namespace,
                            &k8s_pod,
                            &ts,
                        );
                        schedule_pending_pods(&store, &token_signer, api_port);
                    } else if ev.kind == WatchEventKind::Delete
                        && let Ok(k) = std::str::from_utf8(&ev.key)
                        && let Some(rest) = k.strip_prefix("pods/")
                        && let Some((ns, name)) = rest.split_once('/')
                    {
                        let ts = now_rfc3339();
                        if let Some(k8s_pod) =
                            mark_k8s_pod_failed_on_native_delete(&store, ns, name)
                        {
                            crate::networking::on_pod_changed(
                                &store,
                                &endpoint_registry,
                                ns,
                                &k8s_pod,
                                &ts,
                            );
                            crate::policy_resources::reconcile_pdbs_in_namespace(&store, ns);
                            crate::controllers::reconcile_on_pod_event(
                                &store,
                                &endpoint_registry,
                                ns,
                                &k8s_pod,
                                &ts,
                            );
                            schedule_pending_pods(&store, &token_signer, api_port);
                        } else if store
                            .get(format!("k8s/v1/pods/{ns}/{name}").as_bytes())
                            .is_none()
                        {
                            crate::policy_resources::reconcile_pdbs_in_namespace(&store, ns);
                            crate::controllers::reconcile_rc_and_rs_in_namespace(
                                &store,
                                &endpoint_registry,
                                ns,
                                &ts,
                            );
                            schedule_pending_pods(&store, &token_signer, api_port);
                        }
                    }
                }
                res = watch_containers.recv() => {
                    let Ok(ev) = res else {
                        continue;
                    };
                    if ev.kind == WatchEventKind::Put
                        && let Ok(k) = std::str::from_utf8(&ev.key)
                        && let Some(rest) = k.strip_prefix(POD_CONTAINERS_PREFIX)
                        && let Some((ns, name)) = rest.split_once('/')
                        && let Some(entry) = store.get(pod_key(ns, name).as_bytes())
                        && let Ok(pod) = Pod::decode(&entry.value)
                        && let Some(k8s_pod) = project_native_pod_status_to_k8s(&store, &pod)
                    {
                        let ts = now_rfc3339();
                        crate::networking::on_pod_changed(
                            &store,
                            &endpoint_registry,
                            &pod.namespace,
                            &k8s_pod,
                            &ts,
                        );
                        crate::policy_resources::reconcile_pdbs_in_namespace(&store, &pod.namespace);
                        crate::controllers::reconcile_on_pod_event(
                            &store,
                            &endpoint_registry,
                            &pod.namespace,
                            &k8s_pod,
                            &ts,
                        );
                        schedule_pending_pods(&store, &token_signer, api_port);
                    }
                }
            }
        }
    });
    stop_tx
}

/// Builds a `v1/PodList` of all K8s Pods scheduled on `node_name` (used by
/// `GET /api/v1/nodes/<name>[:10250]/proxy/pods`).
pub(crate) fn list_pods_for_node_proxy(store: &Store, raw_node_name: &str) -> Value {
    let node_name = raw_node_name
        .split_once(':')
        .map_or(raw_node_name, |(n, _)| n);
    let mut items = Vec::new();
    for entry in store.list_prefix(b"k8s/v1/pods/") {
        if let Ok(pod) = serde_json::from_slice::<Value>(&entry.value)
            && pod
                .get("spec")
                .and_then(|s| s.get("nodeName"))
                .and_then(Value::as_str)
                == Some(node_name)
        {
            items.push(pod);
        }
    }
    json!({
        "apiVersion": "v1",
        "kind": "PodList",
        "metadata": {
            "resourceVersion": store.current_revision().to_string(),
        },
        "items": items,
    })
}

pub(crate) fn compute_pod_qos_class(pod: &Value) -> &'static str {
    let mut all_containers: Vec<&Value> = Vec::new();
    for field in ["containers", "initContainers"] {
        if let Some(arr) = pod
            .get("spec")
            .and_then(|s| s.get(field))
            .and_then(Value::as_array)
        {
            all_containers.extend(arr.iter());
        }
    }
    if all_containers.is_empty() {
        return "BestEffort";
    }
    if let Some(pod_res) = pod.get("spec").and_then(|s| s.get("resources")) {
        let reqs = pod_res.get("requests").and_then(Value::as_object);
        let lims = pod_res.get("limits").and_then(Value::as_object);
        if reqs.is_some_and(|m| !m.is_empty()) || lims.is_some_and(|m| !m.is_empty()) {
            let cpu_lim = lims.and_then(|m| m.get("cpu")).and_then(Value::as_str);
            let mem_lim = lims.and_then(|m| m.get("memory")).and_then(Value::as_str);
            let cpu_req = reqs.and_then(|m| m.get("cpu")).and_then(Value::as_str);
            let mem_req = reqs.and_then(|m| m.get("memory")).and_then(Value::as_str);
            let cpu_ok = cpu_lim.is_some()
                && (cpu_req.is_none()
                    || cpu_req.and_then(parse_cpu_millicores)
                        == cpu_lim.and_then(parse_cpu_millicores));
            let mem_ok = mem_lim.is_some()
                && (mem_req.is_none()
                    || mem_req.and_then(parse_memory_bytes)
                        == mem_lim.and_then(parse_memory_bytes));
            if cpu_ok && mem_ok {
                return "Guaranteed";
            }
            return "Burstable";
        }
    }
    let mut any_req_or_lim = false;
    let mut is_guaranteed = true;
    for c in all_containers {
        let res = c.get("resources");
        let reqs = res
            .and_then(|r| r.get("requests"))
            .and_then(Value::as_object);
        let lims = res.and_then(|r| r.get("limits")).and_then(Value::as_object);
        if reqs.is_some_and(|m| !m.is_empty()) || lims.is_some_and(|m| !m.is_empty()) {
            any_req_or_lim = true;
        }
        let cpu_lim = lims.and_then(|m| m.get("cpu")).and_then(Value::as_str);
        let mem_lim = lims.and_then(|m| m.get("memory")).and_then(Value::as_str);
        let cpu_req = reqs.and_then(|m| m.get("cpu")).and_then(Value::as_str);
        let mem_req = reqs.and_then(|m| m.get("memory")).and_then(Value::as_str);
        let cpu_ok = cpu_lim.is_some()
            && (cpu_req.is_none()
                || cpu_req.and_then(parse_cpu_millicores)
                    == cpu_lim.and_then(parse_cpu_millicores));
        let mem_ok = mem_lim.is_some()
            && (mem_req.is_none()
                || mem_req.and_then(parse_memory_bytes) == mem_lim.and_then(parse_memory_bytes));
        if !(cpu_ok && mem_ok) {
            is_guaranteed = false;
        }
    }
    if is_guaranteed && any_req_or_lim {
        "Guaranteed"
    } else if any_req_or_lim {
        "Burstable"
    } else {
        "BestEffort"
    }
}

fn collect_service_link_env(store: &Store, ns: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let prefix = format!("k8s/v1/services/{ns}/");
    for entry in store.list_prefix(prefix.as_bytes()) {
        let Ok(svc) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let Some(sname) = svc
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(cip) = svc
            .get("spec")
            .and_then(|s| s.get("clusterIP"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != "None")
        else {
            continue;
        };
        let env_prefix = sname.to_ascii_uppercase().replace('-', "_");
        out.insert(format!("{env_prefix}_SERVICE_HOST"), cip.to_string());
        if let Some(ports) = svc
            .get("spec")
            .and_then(|s| s.get("ports"))
            .and_then(Value::as_array)
        {
            for (idx, p) in ports.iter().enumerate() {
                let Some(port_num) = p.get("port").and_then(Value::as_u64) else {
                    continue;
                };
                let proto = p
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("TCP")
                    .to_ascii_uppercase();
                let proto_lc = proto.to_ascii_lowercase();
                if idx == 0 {
                    out.insert(format!("{env_prefix}_SERVICE_PORT"), port_num.to_string());
                    out.insert(
                        format!("{env_prefix}_PORT"),
                        format!("{proto_lc}://{cip}:{port_num}"),
                    );
                }
                if let Some(pname) = p
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let pn = pname.to_ascii_uppercase().replace('-', "_");
                    out.insert(
                        format!("{env_prefix}_SERVICE_PORT_{pn}"),
                        port_num.to_string(),
                    );
                }
                out.insert(
                    format!("{env_prefix}_PORT_{port_num}_{proto}"),
                    format!("{proto_lc}://{cip}:{port_num}"),
                );
                out.insert(
                    format!("{env_prefix}_PORT_{port_num}_{proto}_PROTO"),
                    proto_lc.clone(),
                );
                out.insert(
                    format!("{env_prefix}_PORT_{port_num}_{proto}_PORT"),
                    port_num.to_string(),
                );
                out.insert(
                    format!("{env_prefix}_PORT_{port_num}_{proto}_ADDR"),
                    cip.to_string(),
                );
            }
        }
    }
    out
}

fn resolve_probe_port(container: &Value, raw_port: Option<&Value>) -> u16 {
    if let Some(n) = raw_port.and_then(Value::as_u64) {
        return n as u16;
    }
    if let Some(s) = raw_port.and_then(Value::as_str) {
        if let Ok(n) = s.parse::<u16>() {
            return n;
        }
        if let Some(ports) = container.get("ports").and_then(Value::as_array) {
            for p in ports {
                if p.get("name").and_then(Value::as_str) == Some(s)
                    && let Some(cp) = p.get("containerPort").and_then(Value::as_u64)
                {
                    return cp as u16;
                }
            }
        }
    }
    80
}

/// Annotation prefix for opt-in HTTPS probe certificate verification.
const PROBE_TLS_ANNOTATION_PREFIX: &str = "probes.tachyk.dev/";
/// Upper bound for a CA bundle referenced by a probe TLS annotation.
const MAX_PROBE_CA_BUNDLE_BYTES: usize = 1024 * 1024;

/// Pod-level inputs used to resolve per-probe TLS annotations.
#[derive(Clone, Copy)]
struct ProbeTlsSource<'a> {
    store: &'a Store,
    ns: &'a str,
    annotations: Option<&'a Map<String, Value>>,
}

impl<'a> ProbeTlsSource<'a> {
    fn from_pod(store: &'a Store, ns: &'a str, pod: &'a Value) -> Self {
        Self {
            store,
            ns,
            annotations: pod
                .get("metadata")
                .and_then(|m| m.get("annotations"))
                .and_then(Value::as_object),
        }
    }

    /// Looks up `probes.tachyk.dev/<container>.<probe>-<suffix>` first, then
    /// `probes.tachyk.dev/<probe>-<suffix>`.
    fn annotation(&self, container: &str, probe: &str, suffix: &str) -> Option<&'a str> {
        let annotations = self.annotations?;
        let specific = format!("{PROBE_TLS_ANNOTATION_PREFIX}{container}.{probe}-{suffix}");
        let general = format!("{PROBE_TLS_ANNOTATION_PREFIX}{probe}-{suffix}");
        annotations
            .get(&specific)
            .or_else(|| annotations.get(&general))
            .and_then(Value::as_str)
    }
}

fn is_valid_probe_tls_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'_'))
}

fn is_valid_k8s_object_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

/// Loads a CA bundle referenced as `configmap/<name>[/<key>]` or
/// `secret/<name>[/<key>]` from the pod's namespace.
fn load_probe_ca_bundle(src: &ProbeTlsSource<'_>, reference: &str) -> Result<String, String> {
    let parts: Vec<&str> = reference.trim().split('/').collect();
    if !(parts.len() == 2 || parts.len() == 3) {
        return Err(format!(
            "invalid CA bundle reference '{reference}', expected configmap/<name>[/<key>] or secret/<name>[/<key>]"
        ));
    }
    let kind = parts[0].to_ascii_lowercase();
    let name = parts[1];
    let key = parts.get(2).copied();
    if !is_valid_k8s_object_name(name) {
        return Err(format!("invalid CA bundle object name in '{reference}'"));
    }
    let (store_kind, binary) = match kind.as_str() {
        "configmap" | "configmaps" => ("configmaps", false),
        "secret" | "secrets" => ("secrets", true),
        _ => {
            return Err(format!(
                "invalid CA bundle reference '{reference}', expected configmap/<name> or secret/<name>"
            ));
        }
    };
    let store_key = format!("k8s/v1/{store_kind}/{}/{name}", src.ns);
    let obj = src
        .store
        .get(store_key.as_bytes())
        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
        .ok_or_else(|| {
            format!(
                "CA bundle {kind} '{name}' not found in namespace '{}' or not readable",
                src.ns
            )
        })?;

    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    if binary {
        if let Some(data) = obj.get("data").and_then(Value::as_object) {
            for (k, v) in data {
                if let Some(b64) = v.as_str()
                    && let Ok(bytes) = BASE64_STD.decode(b64)
                    && let Ok(text) = String::from_utf8(bytes)
                {
                    entries.insert(k.clone(), text);
                }
            }
        }
    } else {
        if let Some(data) = obj.get("data").and_then(Value::as_object) {
            for (k, v) in data {
                if let Some(text) = v.as_str() {
                    entries.insert(k.clone(), text.to_string());
                }
            }
        }
        if let Some(data) = obj.get("binaryData").and_then(Value::as_object) {
            for (k, v) in data {
                if let Some(b64) = v.as_str()
                    && let Ok(bytes) = BASE64_STD.decode(b64)
                    && let Ok(text) = String::from_utf8(bytes)
                {
                    entries.entry(k.clone()).or_insert(text);
                }
            }
        }
    }

    let pem = match key {
        Some(k) => entries
            .get(k)
            .cloned()
            .ok_or_else(|| format!("CA bundle {kind} '{name}' has no key '{k}'"))?,
        None => {
            if let Some(v) = entries.get("ca.crt") {
                v.clone()
            } else if entries.len() == 1 {
                entries.values().next().cloned().unwrap_or_default()
            } else {
                return Err(format!(
                    "CA bundle {kind} '{name}' has no 'ca.crt' key; name the key in the reference"
                ));
            }
        }
    };
    if pem.len() > MAX_PROBE_CA_BUNDLE_BYTES {
        return Err(format!("CA bundle {kind} '{name}' is larger than 1 MiB"));
    }
    if !pem.contains("-----BEGIN CERTIFICATE-----") {
        return Err(format!(
            "CA bundle {kind} '{name}' does not contain a PEM certificate"
        ));
    }
    Ok(pem)
}

/// Resolves the TLS policy for one HTTPS probe or lifecycle hook of a container.
///
/// Returns `None` when no TLS annotation applies, which keeps the serialized
/// probe identical to earlier versions and keeps the kubelet-compatible default.
fn resolve_probe_tls(
    src: Option<&ProbeTlsSource<'_>>,
    container: &Value,
    probe: &Value,
    probe_name: &str,
) -> Option<Value> {
    let src = src?;
    probe.get("httpGet")?;
    let container_name = container.get("name").and_then(Value::as_str).unwrap_or("");
    let verify = src.annotation(container_name, probe_name, "tls-verify");
    let ca = src.annotation(container_name, probe_name, "tls-ca");
    let server_name = src.annotation(container_name, probe_name, "tls-server-name");
    if verify.is_none() && ca.is_none() && server_name.is_none() {
        return None;
    }

    let mut errors: Vec<String> = Vec::new();
    let verify_enabled = match verify.map(str::trim) {
        None => {
            errors.push(format!(
                "{probe_name}-tls-ca or {probe_name}-tls-server-name is set without {probe_name}-tls-verify: \"true\""
            ));
            false
        }
        Some(v) if v.eq_ignore_ascii_case("true") => true,
        Some(v) if v.eq_ignore_ascii_case("false") => false,
        Some(v) => {
            errors.push(format!(
                "{probe_name}-tls-verify must be \"true\" or \"false\", got '{v}'"
            ));
            false
        }
    };

    let mut tls = Map::new();
    tls.insert("verify".to_string(), Value::Bool(verify_enabled));
    if verify_enabled {
        if let Some(reference) = ca {
            match load_probe_ca_bundle(src, reference) {
                Ok(pem) => {
                    tls.insert("ca_pem".to_string(), Value::String(pem));
                }
                Err(e) => errors.push(e),
            }
        }
        if let Some(name) = server_name {
            let name = name.trim();
            if is_valid_probe_tls_server_name(name) {
                tls.insert("server_name".to_string(), Value::String(name.to_string()));
            } else {
                errors.push(format!("invalid {probe_name}-tls-server-name '{name}'"));
            }
        }
    } else if verify.is_some() && (ca.is_some() || server_name.is_some()) {
        errors.push(format!(
            "{probe_name}-tls-ca and {probe_name}-tls-server-name require {probe_name}-tls-verify: \"true\""
        ));
    }
    if !errors.is_empty() {
        // Fail closed: the agent fails this probe instead of connecting
        // without verification.
        tls.insert("verify".to_string(), Value::Bool(true));
        tls.remove("ca_pem");
        tls.insert("config_error".to_string(), Value::String(errors.join("; ")));
    }
    Some(Value::Object(tls))
}

fn convert_k8s_probe(container: &Value, probe: &Value, tls: Option<Value>) -> Option<Value> {
    let action = if let Some(http) = probe.get("httpGet").and_then(Value::as_object) {
        let host = http
            .get("host")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1");
        let port = resolve_probe_port(container, http.get("port"));
        let path = http
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("/");
        let scheme = match http
            .get("scheme")
            .and_then(Value::as_str)
            .unwrap_or("HTTP")
            .to_ascii_uppercase()
            .as_str()
        {
            "HTTPS" => "Https",
            _ => "Http",
        };
        let mut headers = Map::new();
        if let Some(arr) = http.get("httpHeaders").and_then(Value::as_array) {
            for h in arr {
                if let (Some(k), Some(v)) = (
                    h.get("name").and_then(Value::as_str),
                    h.get("value").and_then(Value::as_str),
                ) {
                    headers.insert(k.to_string(), Value::String(v.to_string()));
                }
            }
        }
        json!({
            "HttpGet": {
                "host": host,
                "port": port,
                "path": path,
                "scheme": scheme,
                "headers": Value::Object(headers),
            }
        })
    } else if let Some(tcp) = probe.get("tcpSocket").and_then(Value::as_object) {
        let host = tcp
            .get("host")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1");
        let port = resolve_probe_port(container, tcp.get("port"));
        json!({ "TcpSocket": { "host": host, "port": port } })
    } else if let Some(grpc) = probe.get("grpc").and_then(Value::as_object) {
        let port = grpc.get("port").and_then(Value::as_u64).unwrap_or(80) as u16;
        let service = grpc.get("service").and_then(Value::as_str).unwrap_or("");
        json!({ "Grpc": { "host": "127.0.0.1", "port": port, "service": service } })
    } else {
        let exec = probe.get("exec").and_then(Value::as_object)?;
        let cmd: Vec<String> = exec
            .get("command")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if cmd.is_empty() {
            return None;
        }
        json!({ "Exec": { "command": cmd, "env": {}, "working_dir": null } })
    };

    let mut action = action;
    if let (Some(tls), Some(http)) = (
        tls,
        action.get_mut("HttpGet").and_then(Value::as_object_mut),
    ) {
        http.insert("tls".to_string(), tls);
    }

    Some(json!({
        "action": action,
        "initial_delay_seconds": probe.get("initialDelaySeconds").and_then(Value::as_u64).unwrap_or(0) as u32,
        "period_seconds": probe.get("periodSeconds").and_then(Value::as_u64).filter(|&v| v > 0).unwrap_or(10) as u32,
        "timeout_seconds": probe.get("timeoutSeconds").and_then(Value::as_u64).filter(|&v| v > 0).unwrap_or(1) as u32,
        "success_threshold": probe.get("successThreshold").and_then(Value::as_u64).filter(|&v| v > 0).unwrap_or(1) as u32,
        "failure_threshold": probe.get("failureThreshold").and_then(Value::as_u64).filter(|&v| v > 0).unwrap_or(3) as u32,
    }))
}

fn convert_k8s_lifecycle_handler(
    container: &Value,
    handler: &Value,
    tls: Option<Value>,
) -> Option<Value> {
    if let Some(sleep_obj) = handler.get("sleep").and_then(Value::as_object) {
        let secs = sleep_obj
            .get("seconds")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        return Some(json!({ "action": null, "sleep_seconds": secs }));
    }
    let probe = convert_k8s_probe(container, handler, tls)?;
    let action = probe.get("action")?.clone();
    Some(json!({ "action": action, "sleep_seconds": null }))
}

fn serialize_k8s_container_lifecycle(
    container: &Value,
    src: Option<&ProbeTlsSource<'_>>,
) -> Option<String> {
    let lc = container.get("lifecycle")?.as_object()?;
    let post_start = lc.get("postStart").and_then(|h| {
        let tls = resolve_probe_tls(src, container, h, "post-start");
        convert_k8s_lifecycle_handler(container, h, tls)
    });
    let pre_stop = lc.get("preStop").and_then(|h| {
        let tls = resolve_probe_tls(src, container, h, "pre-stop");
        convert_k8s_lifecycle_handler(container, h, tls)
    });
    if post_start.is_none() && pre_stop.is_none() {
        return None;
    }
    serde_json::to_string(&json!({
        "post_start": post_start,
        "pre_stop": pre_stop,
    }))
    .ok()
}

fn serialize_k8s_container_probes(
    container: &Value,
    src: Option<&ProbeTlsSource<'_>>,
) -> Option<String> {
    let startup = container.get("startupProbe").and_then(|p| {
        let tls = resolve_probe_tls(src, container, p, "startup");
        convert_k8s_probe(container, p, tls)
    });
    let liveness = container.get("livenessProbe").and_then(|p| {
        let tls = resolve_probe_tls(src, container, p, "liveness");
        convert_k8s_probe(container, p, tls)
    });
    let readiness = container.get("readinessProbe").and_then(|p| {
        let tls = resolve_probe_tls(src, container, p, "readiness");
        convert_k8s_probe(container, p, tls)
    });
    if startup.is_none() && liveness.is_none() && readiness.is_none() {
        return None;
    }
    serde_json::to_string(&json!({
        "startup": startup,
        "liveness": liveness,
        "readiness": readiness,
    }))
    .ok()
}

fn ctb_matches_label_selector(ctb: &Value, selector: &Value) -> bool {
    let Some(sel_obj) = selector.as_object() else {
        return false;
    };
    let labels = ctb
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object);
    if let Some(ml) = sel_obj.get("matchLabels").and_then(Value::as_object) {
        for (k, v) in ml {
            if labels.and_then(|l| l.get(k)) != Some(v) {
                return false;
            }
        }
    }
    if let Some(exprs) = sel_obj.get("matchExpressions").and_then(Value::as_array) {
        for expr in exprs {
            let key = expr.get("key").and_then(Value::as_str).unwrap_or("");
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            let vals: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let actual = labels.and_then(|l| l.get(key)).and_then(Value::as_str);
            let ok = match op {
                "In" => actual.is_some_and(|v| vals.contains(&v)),
                "NotIn" => actual.is_none_or(|v| !vals.contains(&v)),
                "Exists" => actual.is_some(),
                "DoesNotExist" => actual.is_none(),
                _ => true,
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

fn load_cluster_trust_bundle_entries(
    store: &Store,
    ctb_src: &Map<String, Value>,
    default_mode: Option<u32>,
) -> Result<Vec<MaterializedFile>, String> {
    let path = ctb_src
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("trust-bundle.pem");
    let optional = ctb_src
        .get("optional")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let target_name = ctb_src
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let target_signer = ctb_src
        .get("signerName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let label_selector = ctb_src.get("labelSelector");

    let mut matched_bundles: BTreeMap<String, String> = BTreeMap::new();
    for prefix in [
        "k8s/certificates.k8s.io/v1/clustertrustbundles/_cluster/",
        "k8s/certificates.k8s.io/v1beta1/clustertrustbundles/_cluster/",
    ] {
        for entry in store.list_prefix(prefix.as_bytes()) {
            let Ok(obj) = serde_json::from_slice::<Value>(&entry.value) else {
                continue;
            };
            let cname = obj
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let signer = obj
                .get("spec")
                .and_then(|s| s.get("signerName"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let bundle = obj
                .get("spec")
                .and_then(|s| s.get("trustBundle"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(want_name) = target_name {
                if cname == want_name {
                    matched_bundles
                        .entry(cname.to_string())
                        .or_insert_with(|| bundle.to_string());
                }
            } else if let Some(want_signer) = target_signer
                && signer == want_signer
                && let Some(sel) = label_selector
                && !sel.is_null()
                && ctb_matches_label_selector(&obj, sel)
            {
                matched_bundles
                    .entry(cname.to_string())
                    .or_insert_with(|| bundle.to_string());
            }
        }
    }

    if matched_bundles.is_empty() {
        if optional {
            return Ok(vec![MaterializedFile {
                path: path.to_string(),
                content_b64: BASE64_STD.encode(b""),
                mode: default_mode,
            }]);
        }
        return Err(format!(
            "missing required ClusterTrustBundle (name={:?}, signerName={:?})",
            target_name, target_signer
        ));
    }

    let mut dedup_blocks: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut raw_fallback: Vec<String> = Vec::new();
    for b in matched_bundles.values() {
        let mut found_pem = false;
        let mut rest = b.as_str();
        while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
            let after_start = &rest[start..];
            let Some(end_rel) = after_start.find("-----END CERTIFICATE-----") else {
                break;
            };
            let end = end_rel + "-----END CERTIFICATE-----".len();
            let block = after_start[..end].trim().to_string();
            dedup_blocks.insert(block);
            found_pem = true;
            rest = &after_start[end..];
        }
        if !found_pem {
            let trimmed = b.trim();
            if !trimmed.is_empty() {
                raw_fallback.push(trimmed.to_string());
            }
        }
    }

    let mut combined = String::new();
    for block in dedup_blocks {
        combined.push_str(&block);
        combined.push('\n');
    }
    for raw in raw_fallback {
        combined.push_str(&raw);
        combined.push('\n');
    }
    Ok(vec![MaterializedFile {
        path: path.to_string(),
        content_b64: BASE64_STD.encode(combined.as_bytes()),
        mode: default_mode,
    }])
}

fn pcr_dns_name(pod_name: &str, vol_name: &str) -> String {
    let raw = format!("pcr-{pod_name}-{vol_name}");
    let mut out = String::with_capacity(raw.len().min(63));
    for ch in raw.chars() {
        if out.len() >= 63 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "pcr-cert".to_string()
    } else {
        trimmed.to_string()
    }
}

fn load_pod_certificate_entries(
    store: &Store,
    pod: &Value,
    ns: &str,
    pod_name: &str,
    vol_name: &str,
    pc_src: &Map<String, Value>,
    default_mode: Option<u32>,
) -> Result<Vec<MaterializedFile>, String> {
    let signer_name = pc_src
        .get("signerName")
        .and_then(Value::as_str)
        .unwrap_or("kubernetes.io/kube-apiserver-client");
    let max_exp = pc_src
        .get("maxExpirationSeconds")
        .and_then(Value::as_u64)
        .unwrap_or(86_400);
    let sa_name = pod
        .get("spec")
        .and_then(|s| s.get("serviceAccountName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let mut user_ann = BTreeMap::new();
    if let Some(m) = pc_src.get("userAnnotations").and_then(Value::as_object) {
        for (k, v) in m {
            if let Some(s) = v.as_str() {
                user_ann.insert(k.clone(), s.to_string());
            }
        }
    }

    // Create or check a backing PodCertificateRequest so in-cluster signers can issue
    // CA-signed certificate chains matching the ClusterTrustBundle.
    let pcr_name = pcr_dns_name(pod_name, vol_name);
    let pcr_key_v1beta1 =
        format!("k8s/certificates.k8s.io/v1beta1/podcertificaterequests/{ns}/{pcr_name}");
    let pcr_key_v1 = format!("k8s/certificates.k8s.io/v1/podcertificaterequests/{ns}/{pcr_name}");
    let pcr_priv_key = format!("tachyk/internal/pcr-keys/{ns}/{pcr_name}");

    let mut signer_issued: Option<tachyk_security::IssuedPodCertificate> = None;
    let existing_pcr = [pcr_key_v1beta1.as_str(), pcr_key_v1.as_str()]
        .iter()
        .filter_map(|k| store.get(k.as_bytes()))
        .filter_map(|e| serde_json::from_slice::<Value>(&e.value).ok())
        .max_by_key(|v| {
            v.get("status")
                .and_then(|s| s.get("certificateChain"))
                .and_then(Value::as_str)
                .map_or(0usize, |s| if s.trim().is_empty() { 0 } else { 1 })
        });
    if let Some(pcr_obj) = existing_pcr {
        if let Some(chain) = pcr_obj
            .get("status")
            .and_then(|s| s.get("certificateChain"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            && let Some(priv_entry) = store.get(pcr_priv_key.as_bytes())
            && let Ok(priv_pem) = String::from_utf8(priv_entry.value.to_vec())
        {
            signer_issued = Some(tachyk_security::IssuedPodCertificate {
                private_key_pem: priv_pem,
                cert_chain_pem: chain.to_string(),
            });
        }
    } else if let Ok(kp) = tachyk_security::generate_pod_certificate_keypair(
        format!("{ns}/{pod_name}/{signer_name}").as_bytes(),
    ) {
        let pod_uid = pod
            .get("metadata")
            .and_then(|m| m.get("uid"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let node_name = pod
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let sa_uid = store
            .get(format!("k8s/v1/serviceaccounts/{ns}/{sa_name}").as_bytes())
            .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
            .and_then(|v| {
                v.get("metadata")
                    .and_then(|m| m.get("uid"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
            .unwrap_or_default();
        let node_uid = if node_name.is_empty() {
            String::new()
        } else {
            store
                .get(format!("k8s/v1/nodes/_cluster/{node_name}").as_bytes())
                .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                .and_then(|v| {
                    v.get("metadata")
                        .and_then(|m| m.get("uid"))
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                })
                .unwrap_or_default()
        };
        let mut spec_obj = serde_json::Map::new();
        spec_obj.insert("podName".to_string(), Value::String(pod_name.to_string()));
        spec_obj.insert("podUID".to_string(), Value::String(pod_uid.to_string()));
        spec_obj.insert(
            "serviceAccountName".to_string(),
            Value::String(sa_name.to_string()),
        );
        spec_obj.insert("serviceAccountUID".to_string(), Value::String(sa_uid));
        spec_obj.insert("nodeName".to_string(), Value::String(node_name.to_string()));
        spec_obj.insert("nodeUID".to_string(), Value::String(node_uid));
        spec_obj.insert(
            "signerName".to_string(),
            Value::String(signer_name.to_string()),
        );
        spec_obj.insert(
            "maxExpirationSeconds".to_string(),
            Value::Number((max_exp as i64).into()),
        );
        spec_obj.insert(
            "pkixPublicKey".to_string(),
            Value::String(BASE64_STD.encode(&kp.pkix_public_key_der)),
        );
        spec_obj.insert(
            "proofOfPossession".to_string(),
            Value::String(BASE64_STD.encode(&kp.proof_of_possession)),
        );
        if let Ok(csr) = tachyk_security::pod_certificate_stub_pkcs10(&kp.private_key_pem) {
            spec_obj.insert(
                "stubPKCS10Request".to_string(),
                Value::String(BASE64_STD.encode(&csr)),
            );
        }
        if !user_ann.is_empty() {
            let mut ann_map = serde_json::Map::new();
            for (k, v) in &user_ann {
                ann_map.insert(k.clone(), Value::String(v.clone()));
            }
            spec_obj.insert(
                "unverifiedUserAnnotations".to_string(),
                Value::Object(ann_map),
            );
        }
        let pcr_uid = format!("pcr-{:016x}", store.status().revision.wrapping_add(1));
        let pcr_doc = json!({
            "apiVersion": "certificates.k8s.io/v1beta1",
            "kind": "PodCertificateRequest",
            "metadata": {
                "name": pcr_name,
                "namespace": ns,
                "uid": pcr_uid,
                "generation": 1,
                "creationTimestamp": crate::http_shim::rfc3339_now(),
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": pod_name,
                    "uid": pod_uid,
                }]
            },
            "spec": Value::Object(spec_obj),
        });
        let _ = store.put(pcr_priv_key.into_bytes(), kp.private_key_pem.into_bytes());
        if let Ok(encoded) = serde_json::to_vec(&pcr_doc) {
            let _ = store.put(pcr_key_v1beta1.into_bytes(), encoded);
        }
        let mut pcr_doc_v1 = pcr_doc;
        if let Some(obj) = pcr_doc_v1.as_object_mut() {
            obj.insert(
                "apiVersion".to_string(),
                Value::String("certificates.k8s.io/v1".to_string()),
            );
        }
        if let Ok(encoded) = serde_json::to_vec(&pcr_doc_v1) {
            let _ = store.put(pcr_key_v1.into_bytes(), encoded);
        }
    }

    let issued = match signer_issued {
        Some(cert) => cert,
        None => tachyk_security::issue_pod_certificate_pem(
            signer_name,
            ns,
            pod_name,
            sa_name,
            max_exp,
            &user_ann,
        )
        .map_err(|e| format!("failed to issue PodCertificate: {e}"))?,
    };

    let mut files = Vec::new();
    if let Some(bundle_path) = pc_src
        .get("credentialBundlePath")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let bundle = format!("{}{}", issued.private_key_pem, issued.cert_chain_pem);
        files.push(MaterializedFile {
            path: bundle_path.to_string(),
            content_b64: BASE64_STD.encode(bundle.as_bytes()),
            mode: default_mode,
        });
    }
    if let Some(key_path) = pc_src
        .get("keyPath")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        files.push(MaterializedFile {
            path: key_path.to_string(),
            content_b64: BASE64_STD.encode(issued.private_key_pem.as_bytes()),
            mode: default_mode,
        });
    }
    if let Some(chain_path) = pc_src
        .get("certificateChainPath")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        files.push(MaterializedFile {
            path: chain_path.to_string(),
            content_b64: BASE64_STD.encode(issued.cert_chain_pem.as_bytes()),
            mode: default_mode,
        });
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::{ensure_default_service_account, ensure_kube_root_ca_configmap};
    use tachyk_store::StoreConfig;

    fn seed_ready_node(store: &Store, name: &str) {
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": name },
            "status": {
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        });
        let key = format!("k8s/v1/nodes/_cluster/{name}");
        store
            .put(key.into_bytes(), serde_json::to_vec(&node).unwrap())
            .unwrap();
    }

    #[test]
    fn resolves_sa_automount_projected_volumes_env_and_live_downward_api() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let signer = TokenSigner::new_random();
        seed_ready_node(&store, "node-1");
        ensure_default_service_account(&store, "default");
        ensure_kube_root_ca_configmap(&store, "default");

        let cm = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "app-cfg", "namespace": "default" },
            "data": { "mode": "prod" }
        });
        store
            .put(
                b"k8s/v1/configmaps/default/app-cfg".to_vec(),
                serde_json::to_vec(&cm).unwrap(),
            )
            .unwrap();

        let sec = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "app-sec", "namespace": "default" },
            "data": { "pw": BASE64_STD.encode(b"hunter2") }
        });
        store
            .put(
                b"k8s/v1/secrets/default/app-sec".to_vec(),
                serde_json::to_vec(&sec).unwrap(),
            )
            .unwrap();

        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "web-1",
                "namespace": "default",
                "uid": "uid-web-1",
                "labels": { "app": "web", "v": "1" }
            },
            "spec": {
                "volumes": [
                    { "name": "shared", "emptyDir": {} },
                    {
                        "name": "proj",
                        "projected": {
                            "sources": [
                                { "serviceAccountToken": { "path": "my-token", "audience": "api", "expirationSeconds": 1200 } },
                                { "configMap": { "name": "app-cfg" } },
                                { "secret": { "name": "app-sec" } },
                                { "downwardAPI": { "items": [{ "path": "labels", "fieldRef": { "fieldPath": "metadata.labels" } }] } }
                            ]
                        }
                    }
                ],
                "containers": [{
                    "name": "c1",
                    "image": "busybox",
                    "volumeMounts": [
                        { "name": "shared", "mountPath": "/tmp/results" },
                        { "name": "proj", "mountPath": "/var/proj", "readOnly": true }
                    ]
                }]
            }
        });
        store
            .put(
                b"k8s/v1/pods/default/web-1".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();

        schedule_and_bridge_k8s_pod(&store, &signer, 6443, "default", "web-1", &pod);

        let native_entry = store.get(pod_key("default", "web-1").as_bytes()).unwrap();
        let native = Pod::decode(&native_entry.value).unwrap();
        assert_eq!(
            native
                .runtime_spec
                .env
                .get("KUBERNETES_SERVICE_HOST")
                .map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            native
                .runtime_spec
                .env
                .get("KUBERNETES_SERVICE_PORT")
                .map(String::as_str),
            Some("6443")
        );

        let vols: Vec<MaterializedVolume> =
            serde_json::from_str(native.runtime_spec.env.get("TACHYK_VOLUMES_JSON").unwrap())
                .unwrap();
        let sa_vol = vols.iter().find(|v| v.name == AUTO_SA_VOLUME_NAME).unwrap();
        let sa_tok_file = sa_vol.files.iter().find(|f| f.path == "token").unwrap();
        let sa_jwt =
            String::from_utf8(BASE64_STD.decode(&sa_tok_file.content_b64).unwrap()).unwrap();
        let claims = signer.verify_jwt(&sa_jwt).unwrap();
        assert_eq!(claims["sub"], "system:serviceaccount:default:default");

        let proj_vol = vols.iter().find(|v| v.name == "proj").unwrap();
        let pw_file = proj_vol.files.iter().find(|f| f.path == "pw").unwrap();
        assert_eq!(BASE64_STD.decode(&pw_file.content_b64).unwrap(), b"hunter2");
        let lbl_file = proj_vol.files.iter().find(|f| f.path == "labels").unwrap();
        let lbl_txt = String::from_utf8(BASE64_STD.decode(&lbl_file.content_b64).unwrap()).unwrap();
        assert!(lbl_txt.contains("v=\"1\""));

        // Live label update propagates into TACHYK_VOLUMES_JSON without resetting native pod
        let mut updated_pod = pod.clone();
        updated_pod["spec"]["nodeName"] = json!("node-1");
        updated_pod["metadata"]["labels"]["v"] = json!("2");
        schedule_and_bridge_k8s_pod(&store, &signer, 6443, "default", "web-1", &updated_pod);
        let native_after = Pod::decode(
            &store
                .get(pod_key("default", "web-1").as_bytes())
                .unwrap()
                .value,
        )
        .unwrap();
        let vols_after: Vec<MaterializedVolume> = serde_json::from_str(
            native_after
                .runtime_spec
                .env
                .get("TACHYK_VOLUMES_JSON")
                .unwrap(),
        )
        .unwrap();
        let proj_after = vols_after.iter().find(|v| v.name == "proj").unwrap();
        let lbl_after = proj_after
            .files
            .iter()
            .find(|f| f.path == "labels")
            .unwrap();
        let lbl_after_txt =
            String::from_utf8(BASE64_STD.decode(&lbl_after.content_b64).unwrap()).unwrap();
        assert!(lbl_after_txt.contains("v=\"2\""));
    }

    #[test]
    fn rejects_invalid_subpath_expr_and_keeps_pod_pending() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let signer = TokenSigner::new_random();
        seed_ready_node(&store, "node-1");

        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "bad-subpath", "namespace": "default" },
            "spec": {
                "volumes": [{ "name": "workdir1", "emptyDir": {} }],
                "containers": [{
                    "name": "c1",
                    "image": "busybox",
                    "env": [{ "name": "POD_NAME", "value": ".." }],
                    "volumeMounts": [{
                        "name": "workdir1",
                        "mountPath": "/logscontainer",
                        "subPathExpr": "$(POD_NAME)"
                    }]
                }]
            }
        });
        store
            .put(
                b"k8s/v1/pods/default/bad-subpath".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();

        schedule_and_bridge_k8s_pod(&store, &signer, 6443, "default", "bad-subpath", &pod);

        // Must NOT be projected to native pod for execution
        assert!(
            store
                .get(pod_key("default", "bad-subpath").as_bytes())
                .is_none()
        );
        let saved: Value =
            serde_json::from_slice(&store.get(b"k8s/v1/pods/default/bad-subpath").unwrap().value)
                .unwrap();
        assert_eq!(saved["status"]["phase"], "Pending");
        assert_eq!(
            saved["status"]["containerStatuses"][0]["state"]["waiting"]["reason"],
            "CreateContainerConfigError"
        );
    }

    #[test]
    fn refresh_namespace_pod_volumes_propagates_optional_secret_and_configmap_updates() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let signer = TokenSigner::new_random();

        // Register a ready node so the pod schedules immediately.
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "node-1" },
            "status": {
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        });
        store
            .put(
                b"k8s/v1/nodes/_cluster/node-1".to_vec(),
                serde_json::to_vec(&node).unwrap(),
            )
            .unwrap();

        // Create Pod referencing an optional Secret that does not exist yet.
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "sec-watch-pod",
                "namespace": "default",
                "labels": { "env": "initial" }
            },
            "spec": {
                "volumes": [
                    {
                        "name": "opt-sec",
                        "secret": {
                            "secretName": "late-secret",
                            "optional": true
                        }
                    }
                ],
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "volumeMounts": [{
                        "name": "opt-sec",
                        "mountPath": "/etc/secret-volumes/create"
                    }]
                }]
            }
        });
        store
            .put(
                b"k8s/v1/pods/default/sec-watch-pod".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
        schedule_and_bridge_k8s_pod(&store, &signer, 6443, "default", "sec-watch-pod", &pod);

        // Simulate agent transitioning pod to Running.
        let nkey = pod_key("default", "sec-watch-pod");
        let mut native_pod = Pod::decode(&store.get(nkey.as_bytes()).unwrap().value).unwrap();
        native_pod.phase = PodPhase::Running;
        store
            .put(nkey.as_bytes().to_vec(), native_pod.encode().to_vec())
            .unwrap();

        let vols_before: Vec<MaterializedVolume> = serde_json::from_str(
            native_pod
                .runtime_spec
                .env
                .get("TACHYK_VOLUMES_JSON")
                .unwrap(),
        )
        .unwrap();
        let sec_vol = vols_before.iter().find(|v| v.name == "opt-sec").unwrap();
        assert!(sec_vol.files.is_empty());

        // Create the optional Secret after Pod start and trigger namespace refresh.
        let secret = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "late-secret", "namespace": "default" },
            "data": { "data-1": BASE64_STD.encode(b"value-1") }
        });
        store
            .put(
                b"k8s/v1/secrets/default/late-secret".to_vec(),
                serde_json::to_vec(&secret).unwrap(),
            )
            .unwrap();
        refresh_namespace_pod_volumes(&store, &signer, 6443, "default");

        let native_after = Pod::decode(&store.get(nkey.as_bytes()).unwrap().value).unwrap();
        let vols_after: Vec<MaterializedVolume> = serde_json::from_str(
            native_after
                .runtime_spec
                .env
                .get("TACHYK_VOLUMES_JSON")
                .unwrap(),
        )
        .unwrap();
        let sec_vol_after = vols_after.iter().find(|v| v.name == "opt-sec").unwrap();
        assert_eq!(sec_vol_after.files.len(), 1);
        assert_eq!(sec_vol_after.files[0].path, "data-1");
        assert_eq!(
            BASE64_STD
                .decode(&sec_vol_after.files[0].content_b64)
                .unwrap(),
            b"value-1"
        );

        // Delete the optional Secret and verify refresh removes the file.
        let _ = store.delete(b"k8s/v1/secrets/default/late-secret");
        refresh_namespace_pod_volumes(&store, &signer, 6443, "default");

        let native_deleted = Pod::decode(&store.get(nkey.as_bytes()).unwrap().value).unwrap();
        let vols_deleted: Vec<MaterializedVolume> = serde_json::from_str(
            native_deleted
                .runtime_spec
                .env
                .get("TACHYK_VOLUMES_JSON")
                .unwrap(),
        )
        .unwrap();
        let sec_vol_deleted = vols_deleted.iter().find(|v| v.name == "opt-sec").unwrap();
        assert!(sec_vol_deleted.files.is_empty());
    }

    #[test]
    fn binary_secret_key_resolves_in_secret_key_ref_and_env_from() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let signer = TokenSigner::new_random();

        let binary_bytes: &[u8] = &[0x00, 0x01, 0xff, 0xfe];
        let secret = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "bin-secret", "namespace": "default" },
            "type": "Opaque",
            "data": {
                "data-binary-1": BASE64_STD.encode(binary_bytes)
            },
            "stringData": {
                "plain-key": "hello"
            }
        });
        store
            .put(
                b"k8s/v1/secrets/default/bin-secret".to_vec(),
                serde_json::to_vec(&secret).unwrap(),
            )
            .unwrap();

        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "bin-env-pod", "namespace": "default" },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "envFrom": [
                        {
                            "prefix": "SEC_",
                            "secretRef": { "name": "bin-secret" }
                        },
                        {
                            "secretRef": { "name": "missing-secret", "optional": true }
                        }
                    ],
                    "env": [
                        {
                            "name": "BIN_VAL",
                            "valueFrom": {
                                "secretKeyRef": {
                                    "name": "bin-secret",
                                    "key": "data-binary-1"
                                }
                            }
                        },
                        {
                            "name": "OPT_MISSING",
                            "valueFrom": {
                                "secretKeyRef": {
                                    "name": "bin-secret",
                                    "key": "does-not-exist",
                                    "optional": true
                                }
                            }
                        }
                    ]
                }]
            }
        });

        project_k8s_pod_to_native(
            &store,
            &signer,
            6443,
            "default",
            "bin-env-pod",
            &pod,
            "node-1",
        );
        assert_ne!(
            pod.pointer("/status/phase").and_then(Value::as_str),
            Some("Failed"),
            "binary secret key must not trigger CreateContainerConfigError: {pod}"
        );

        let nkey = pod_key("default", "bin-env-pod");
        let native = Pod::decode(&store.get(nkey.as_bytes()).unwrap().value).unwrap();
        let containers: Vec<ResolvedContainerSpec> = serde_json::from_str(
            native
                .runtime_spec
                .env
                .get("TACHYK_CONTAINERS_JSON")
                .unwrap(),
        )
        .unwrap();
        let cenv = &containers[0].env;
        let expected_lossy = String::from_utf8_lossy(binary_bytes).into_owned();
        assert_eq!(cenv.get("BIN_VAL"), Some(&expected_lossy));
        assert_eq!(cenv.get("SEC_data-binary-1"), Some(&expected_lossy));
        assert_eq!(cenv.get("SEC_plain-key").map(String::as_str), Some("hello"));
        assert!(!cenv.contains_key("OPT_MISSING"));
    }

    #[test]
    fn active_deadline_seconds_update_terminates_running_pod_with_deadline_exceeded() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let registry = tachyk_net::EndpointRegistry::new();

        let pod_key_k8s = b"k8s/v1/pods/default/deadline-pod".to_vec();
        let mut pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "deadline-pod",
                "namespace": "default",
                "uid": "uid-dl-1",
                "creationTimestamp": "2026-12-24T00:00:00Z"
            },
            "spec": {
                "containers": [{ "name": "pause", "image": "pause:3.10" }]
            },
            "status": {
                "phase": "Running",
                "startTime": "2026-12-24T00:00:00Z",
                "podIP": "127.0.0.1",
                "conditions": [
                    { "type": "Ready", "status": "True" },
                    { "type": "ContainersReady", "status": "True" }
                ],
                "containerStatuses": [{
                    "name": "pause",
                    "image": "pause:3.10",
                    "ready": true,
                    "started": true,
                    "state": { "running": { "startedAt": "2026-12-24T00:00:00Z" } }
                }]
            }
        });
        store
            .put(pod_key_k8s.clone(), serde_json::to_vec(&pod).unwrap())
            .unwrap();

        let native = Pod {
            namespace: "default".to_string(),
            name: "deadline-pod".to_string(),
            phase: PodPhase::Running,
            ..Pod::default()
        };
        store
            .put(
                pod_key("default", "deadline-pod").into_bytes(),
                native.encode(),
            )
            .unwrap();

        let start_epoch =
            crate::controllers::parse_rfc3339_epoch_secs("2026-12-24T00:00:00Z").unwrap();

        assert_eq!(
            enforce_pod_active_deadlines(&store, &registry, start_epoch + 10),
            0
        );

        pod["spec"]["activeDeadlineSeconds"] = json!(5);
        store
            .put(pod_key_k8s.clone(), serde_json::to_vec(&pod).unwrap())
            .unwrap();

        assert_eq!(
            enforce_pod_active_deadlines(&store, &registry, start_epoch + 4),
            0
        );
        assert_eq!(
            enforce_pod_active_deadlines(&store, &registry, start_epoch + 5),
            1
        );
        let updated: Value =
            serde_json::from_slice(&store.get(&pod_key_k8s).unwrap().value).unwrap();
        assert_eq!(updated["status"]["phase"], json!("Failed"));
        assert_eq!(updated["status"]["reason"], json!("DeadlineExceeded"));
        assert_eq!(
            updated["status"]["containerStatuses"][0]["state"]["terminated"]["reason"],
            json!("DeadlineExceeded")
        );

        let updated_native = Pod::decode(
            &store
                .get(pod_key("default", "deadline-pod").as_bytes())
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(updated_native.phase, PodPhase::Failed);
        assert_eq!(
            updated_native.runtime_status.reason.as_deref(),
            Some("DeadlineExceeded")
        );
    }

    #[test]
    fn projects_container_resources_init_and_ephemeral_statuses() {
        let dir = std::env::temp_dir().join(format!("tachyk-pod-bridge-res-{}", now_ns()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, tachyk_store::StoreConfig::default()).unwrap();

        let k8s_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "resize-pod", "namespace": "default", "uid": "p-res-1" },
            "spec": {
                "initContainers": [{ "name": "init-db", "image": "busybox" }],
                "containers": [{
                    "name": "app",
                    "image": "nginx",
                    "resources": {
                        "requests": { "cpu": "100m", "memory": "128Mi" },
                        "limits": { "cpu": "250m", "memory": "256Mi" }
                    }
                }],
                "ephemeralContainers": [{ "name": "debugger", "image": "busybox", "targetContainerName": "app" }]
            }
        });
        store
            .put(
                b"k8s/v1/pods/default/resize-pod".to_vec(),
                serde_json::to_vec(&k8s_pod).unwrap(),
            )
            .unwrap();

        let native = Pod {
            namespace: "default".to_string(),
            name: "resize-pod".to_string(),
            phase: PodPhase::Running,
            pod_ip: Some("10.244.0.42".to_string()),
            ..Pod::default()
        };
        let projected = project_native_pod_status_to_k8s(&store, &native).unwrap();
        let cs = &projected["status"]["containerStatuses"][0];
        assert_eq!(cs["resources"]["requests"]["cpu"], "100m");
        assert_eq!(cs["resources"]["limits"]["memory"], "256Mi");
        assert_eq!(cs["allocatedResources"]["cpu"], "100m");
        assert_eq!(
            projected["status"]["initContainerStatuses"][0]["state"]["terminated"]["exitCode"],
            0
        );
        assert_eq!(
            projected["status"]["ephemeralContainerStatuses"][0]["name"],
            "debugger"
        );
    }

    #[test]
    fn pod_qos_class_and_probes_and_zero_divisor_work() {
        let pod = json!({
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "busybox",
                    "resources": {
                        "requests": { "cpu": "250m", "memory": "64Mi" },
                        "limits": { "cpu": "250m", "memory": "64Mi" }
                    },
                    "readinessProbe": {
                        "httpGet": { "path": "/readyz", "port": 8080 },
                        "initialDelaySeconds": 5,
                        "failureThreshold": 2
                    }
                }]
            }
        });
        assert_eq!(compute_pod_qos_class(&pod), "Guaranteed");
        let probes_json =
            serialize_k8s_container_probes(&pod["spec"]["containers"][0], None).unwrap();
        let parsed: Value = serde_json::from_str(&probes_json).unwrap();
        assert_eq!(parsed["readiness"]["initial_delay_seconds"], 5);
        assert_eq!(parsed["readiness"]["action"]["HttpGet"]["port"], 8080);

        let rf = serde_json::from_value::<Map<String, Value>>(json!({
            "resource": "requests.cpu",
            "divisor": "0"
        }))
        .unwrap();
        assert_eq!(
            resolve_resource_field_ref(&pod, &pod["spec"]["containers"][0], &rf),
            "1"
        );
    }

    #[test]
    fn projects_cluster_trust_bundle_and_pod_certificate_volumes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let signer = TokenSigner::new_random();

        let ctb = json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "ClusterTrustBundle",
            "metadata": { "name": "ctb-1", "labels": { "env": "test" } },
            "spec": {
                "signerName": "example.com/signer",
                "trustBundle": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
            }
        });
        store
            .put(
                b"k8s/certificates.k8s.io/v1/clustertrustbundles/_cluster/ctb-1".to_vec(),
                serde_json::to_vec(&ctb).unwrap(),
            )
            .unwrap();

        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p1", "namespace": "default" },
            "spec": {
                "containers": [{ "name": "c", "image": "busybox" }],
                "volumes": [{
                    "name": "certs",
                    "projected": {
                        "sources": [
                            {
                                "clusterTrustBundle": {
                                    "signerName": "example.com/signer",
                                    "labelSelector": { "matchLabels": { "env": "test" } },
                                    "path": "ca.pem"
                                }
                            },
                            {
                                "podCertificate": {
                                    "signerName": "example.com/signer",
                                    "maxExpirationSeconds": 3600,
                                    "credentialBundlePath": "bundle.pem",
                                    "userAnnotations": { "spiffe-path": "custom/workload" }
                                }
                            }
                        ]
                    }
                }]
            }
        });
        let (vols, _, _) = resolve_pod_volumes(&store, &signer, "default", "p1", &pod).unwrap();
        let cert_vol = vols.iter().find(|v| v.name == "certs").unwrap();
        let ca_file = cert_vol.files.iter().find(|f| f.path == "ca.pem").unwrap();
        let ca_text = String::from_utf8(BASE64_STD.decode(&ca_file.content_b64).unwrap()).unwrap();
        assert!(ca_text.contains("BEGIN CERTIFICATE"));
        let bundle_file = cert_vol
            .files
            .iter()
            .find(|f| f.path == "bundle.pem")
            .unwrap();
        let bundle_text =
            String::from_utf8(BASE64_STD.decode(&bundle_file.content_b64).unwrap()).unwrap();
        assert!(bundle_text.contains("BEGIN PRIVATE KEY"));
        assert!(bundle_text.contains("BEGIN CERTIFICATE"));

        // Verify PodCertificateRequest was created in store and signer-issued chain is adopted on refresh.
        let pcr_key =
            b"k8s/certificates.k8s.io/v1beta1/podcertificaterequests/default/pcr-p1-certs";
        let pcr_entry = store
            .get(pcr_key)
            .expect("PodCertificateRequest should be created");
        let mut pcr_obj: Value = serde_json::from_slice(&pcr_entry.value).unwrap();
        assert_eq!(pcr_obj["spec"]["signerName"], "example.com/signer");
        assert_eq!(pcr_obj["spec"]["podName"], "p1");
        assert!(
            !pcr_obj["spec"]["pkixPublicKey"]
                .as_str()
                .unwrap_or("")
                .is_empty()
        );
        assert!(
            !pcr_obj["spec"]["proofOfPossession"]
                .as_str()
                .unwrap_or("")
                .is_empty()
        );
        assert!(
            !pcr_obj["spec"]["stubPKCS10Request"]
                .as_str()
                .unwrap_or("")
                .is_empty(),
            "PodCertificateRequest must include stubPKCS10Request for Kubernetes 1.38 signers"
        );
        let signed_chain =
            "-----BEGIN CERTIFICATE-----\nSIGNED-BY-EXTERNAL-CA\n-----END CERTIFICATE-----\n";
        pcr_obj["status"] = json!({
            "certificateChain": signed_chain,
            "conditions": [{ "type": "Issued", "status": "True" }]
        });
        store
            .put(pcr_key.to_vec(), serde_json::to_vec(&pcr_obj).unwrap())
            .unwrap();
        let (vols2, _, _) = resolve_pod_volumes(&store, &signer, "default", "p1", &pod).unwrap();
        let bundle2 = vols2
            .iter()
            .find(|v| v.name == "certs")
            .unwrap()
            .files
            .iter()
            .find(|f| f.path == "bundle.pem")
            .unwrap();
        let bundle2_text =
            String::from_utf8(BASE64_STD.decode(&bundle2.content_b64).unwrap()).unwrap();
        assert!(bundle2_text.contains("SIGNED-BY-EXTERNAL-CA"));

        // Missing required CTB returns Err
        let bad_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p2", "namespace": "default" },
            "spec": {
                "containers": [{ "name": "c", "image": "busybox" }],
                "volumes": [{
                    "name": "missing",
                    "projected": {
                        "sources": [{
                            "clusterTrustBundle": {
                                "name": "does-not-exist",
                                "optional": false,
                                "path": "ca.pem"
                            }
                        }]
                    }
                }]
            }
        });
        assert!(resolve_pod_volumes(&store, &signer, "default", "p2", &bad_pod).is_err());
    }
    #[test]
    fn waiting_pod_with_init_containers_reports_pod_initializing_and_running_sets_started() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "init-wait-pod", "namespace": "default" },
            "spec": {
                "initContainers": [{ "name": "init1", "image": "busybox" }],
                "containers": [{
                    "name": "run1",
                    "image": "busybox",
                    "readinessProbe": { "httpGet": { "path": "/", "port": 80 } }
                }]
            }
        });
        store
            .put(
                b"k8s/v1/pods/default/init-wait-pod".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();

        let mut native = Pod {
            name: "init-wait-pod".to_string(),
            namespace: "default".to_string(),
            node_name: Some("node-1".to_string()),
            pod_ip: Some("10.244.0.9".to_string()),
            phase: PodPhase::Starting,
            ..Pod::default()
        };

        let waiting = project_native_pod_status_to_k8s(&store, &native).unwrap();
        assert_eq!(
            waiting["status"]["containerStatuses"][0]["state"]["waiting"]["reason"],
            "PodInitializing"
        );
        assert_eq!(waiting["status"]["containerStatuses"][0]["started"], false);

        native.phase = PodPhase::Running;
        let running = project_native_pod_status_to_k8s(&store, &native).unwrap();
        assert_eq!(running["status"]["containerStatuses"][0]["started"], true);
        assert_eq!(running["status"]["containerStatuses"][0]["ready"], false);
    }

    #[test]
    fn per_container_probes_lifecycle_term_msg_and_last_state_project_correctly() {
        let container = json!({
            "name": "app",
            "image": "busybox",
            "livenessProbe": {
                "grpc": { "port": 50051, "service": "liveness" },
                "initialDelaySeconds": 5,
                "periodSeconds": 2
            },
            "lifecycle": {
                "postStart": { "httpGet": { "path": "/started", "port": 8080 } },
                "preStop": { "exec": { "command": ["/bin/sh", "-c", "echo bye"] } }
            },
            "terminationMessagePath": "/tmp/term-msg",
            "terminationMessagePolicy": "FallbackToLogsOnError"
        });
        let probes_raw = serialize_k8s_container_probes(&container, None).unwrap();
        let probes: Value = serde_json::from_str(&probes_raw).unwrap();
        assert_eq!(probes["liveness"]["action"]["Grpc"]["port"], 50051);
        assert_eq!(probes["liveness"]["action"]["Grpc"]["service"], "liveness");
        assert_eq!(probes["liveness"]["initial_delay_seconds"], 5);

        let lc_raw = serialize_k8s_container_lifecycle(&container, None).unwrap();
        let lc: Value = serde_json::from_str(&lc_raw).unwrap();
        assert_eq!(lc["post_start"]["action"]["HttpGet"]["path"], "/started");
        assert_eq!(lc["pre_stop"]["action"]["Exec"]["command"][0], "/bin/sh");

        let st = AgentContainerStatus {
            name: "app".to_string(),
            image: "busybox".to_string(),
            state: "running".to_string(),
            ready: true,
            started: true,
            restart_count: 1,
            exit_code: None,
            reason: None,
            message: None,
            started_at_ms: 2000,
            finished_at_ms: 0,
            log_path: None,
            oci_binary: None,
            oci_container_id: None,
            oci_root: None,
            last_terminated: Some(AgentContainerLastTerminated {
                exit_code: 137,
                reason: Some("Error".to_string()),
                message: Some("liveness probe failed".to_string()),
                started_at_ms: 1000,
                finished_at_ms: 1500,
            }),
        };
        let formatted = format_agent_container_status(&st, "2026-12-24T00:00:00Z");
        assert_eq!(formatted["restartCount"], 1);
        assert_eq!(formatted["lastState"]["terminated"]["exitCode"], 137);
        assert_eq!(
            formatted["lastState"]["terminated"]["message"],
            "liveness probe failed"
        );
        assert_eq!(
            formatted["state"]["running"]["startedAt"],
            "1970-01-01T00:00:02Z"
        );
        assert_eq!(
            formatted["lastState"]["terminated"]["startedAt"],
            "1970-01-01T00:00:01Z"
        );
        assert_eq!(
            formatted["lastState"]["terminated"]["finishedAt"],
            "1970-01-01T00:00:01Z"
        );
    }

    #[test]
    fn projects_pod_level_resources_and_observed_generation_to_status() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "pod-res", "namespace": "default", "generation": 4 },
            "spec": {
                "resources": {
                    "limits": { "cpu": "100m", "memory": "100Mi" },
                    "requests": { "cpu": "100m", "memory": "100Mi" }
                },
                "containers": [{ "name": "c", "image": "busybox" }]
            }
        });
        store
            .put(
                b"k8s/v1/pods/default/pod-res".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();

        let native = Pod {
            name: "pod-res".to_string(),
            namespace: "default".to_string(),
            node_name: Some("node-1".to_string()),
            pod_ip: Some("10.244.0.12".to_string()),
            phase: PodPhase::Running,
            ..Pod::default()
        };
        let projected = project_native_pod_status_to_k8s(&store, &native).unwrap();
        assert_eq!(projected["status"]["observedGeneration"], 4);
        assert_eq!(projected["status"]["resources"]["limits"]["cpu"], "100m");
        assert_eq!(
            projected["status"]["resources"]["requests"]["memory"],
            "100Mi"
        );
        assert_eq!(projected["status"]["qosClass"], "Guaranteed");
        let conds = projected["status"]["conditions"].as_array().unwrap();
        assert!(
            conds
                .iter()
                .any(|c| { c["type"] == "PodReadyToStartContainers" && c["status"] == "True" })
        );
    }

    #[test]
    fn failing_init_container_keeps_app_containers_waiting_and_initialized_false() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "init-fail", "namespace": "default" },
            "spec": {
                "restartPolicy": "Always",
                "initContainers": [{ "name": "init1", "image": "busybox", "command": ["sh", "-c", "exit 1"] }],
                "containers": [{ "name": "run1", "image": "pause" }]
            }
        });
        store
            .put(
                b"k8s/v1/pods/default/init-fail".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
        let init_status = json!([{
            "name": "init1",
            "image": "busybox",
            "state": "waiting",
            "ready": false,
            "started": false,
            "restart_count": 2,
            "exit_code": 1,
            "reason": "CrashLoopBackOff"
        }]);
        store
            .put(
                b"pod_init_statuses/default/init-fail".to_vec(),
                serde_json::to_vec(&init_status).unwrap(),
            )
            .unwrap();

        let native = Pod {
            name: "init-fail".to_string(),
            namespace: "default".to_string(),
            node_name: Some("node-1".to_string()),
            phase: PodPhase::Starting,
            ..Pod::default()
        };
        let projected = project_native_pod_status_to_k8s(&store, &native).unwrap();
        assert_eq!(projected["status"]["phase"], "Pending");
        assert_eq!(
            projected["status"]["initContainerStatuses"][0]["restartCount"],
            2
        );
        assert_eq!(
            projected["status"]["containerStatuses"][0]["state"]["waiting"]["reason"],
            "PodInitializing"
        );
        let conds = projected["status"]["conditions"].as_array().unwrap();
        assert!(
            conds
                .iter()
                .any(|c| c["type"] == "Initialized" && c["status"] == "False")
        );
    }

    #[test]
    fn resolve_effective_security_context_propagates_pod_sysctls() {
        let pod = json!({
            "spec": {
                "securityContext": {
                    "sysctls": [
                        { "name": "kernel.shm_rmid_forced", "value": "1" }
                    ]
                }
            }
        });
        let container = json!({ "name": "app" });
        let sc = resolve_effective_security_context(&pod, &container).unwrap();
        assert_eq!(sc["sysctls"]["kernel.shm_rmid_forced"], "1");
    }

    #[test]
    fn multi_node_pod_status_uses_node_internal_ip_when_pod_ip_unset() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        let node2 = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "worker-2" },
            "status": {
                "addresses": [{ "type": "InternalIP", "address": "198.51.100.22" }]
            }
        });
        store
            .put(
                b"k8s/v1/nodes/_cluster/worker-2".to_vec(),
                serde_json::to_vec(&node2).unwrap(),
            )
            .unwrap();

        let k8s_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "web-2", "namespace": "default" },
            "spec": {
                "nodeName": "worker-2",
                "containers": [{ "name": "app", "image": "agnhost" }]
            }
        });
        store
            .put(
                b"k8s/v1/pods/default/web-2".to_vec(),
                serde_json::to_vec(&k8s_pod).unwrap(),
            )
            .unwrap();

        let native = Pod {
            name: "web-2".to_string(),
            namespace: "default".to_string(),
            node_name: Some("worker-2".to_string()),
            pod_ip: None,
            phase: PodPhase::Running,
            ..Pod::default()
        };
        let projected = project_native_pod_status_to_k8s(&store, &native).unwrap();
        assert_eq!(projected["status"]["hostIP"], "198.51.100.22");
        assert_eq!(projected["status"]["podIP"], "198.51.100.22");
        assert_eq!(projected["status"]["podIPs"][0]["ip"], "198.51.100.22");
        assert_eq!(projected["status"]["hostIPs"][0]["ip"], "198.51.100.22");
    }

    #[test]
    fn mark_pod_config_error_sets_containers_not_ready_reason_and_message() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "ctb-missing", "namespace": "default" },
            "spec": {
                "containers": [{ "name": "projected-ctb-volume-test-0", "image": "agnhost" }]
            }
        });
        mark_pod_config_error(
            &store,
            "default",
            "ctb-missing",
            &pod,
            "CreateContainerConfigError",
            "missing required ClusterTrustBundle",
        );
        let stored: Value =
            serde_json::from_slice(&store.get(b"k8s/v1/pods/default/ctb-missing").unwrap().value)
                .unwrap();
        let conds = stored["status"]["conditions"].as_array().unwrap();
        let ready = conds.iter().find(|c| c["type"] == "Ready").unwrap();
        assert_eq!(ready["status"], "False");
        assert_eq!(ready["reason"], "ContainersNotReady");
        assert_eq!(
            ready["message"],
            "containers with unready status: [projected-ctb-volume-test-0]"
        );
    }

    #[test]
    fn cluster_trust_bundle_deduplicates_pems_and_handles_selector_and_optional() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let signer = TokenSigner::new_random();

        for i in 0..105 {
            let ctb = json!({
                "apiVersion": "certificates.k8s.io/v1beta1",
                "kind": "ClusterTrustBundle",
                "metadata": { "name": format!("example.com:signer:ctb-{i:03}"), "labels": { "tier": "edge" } },
                "spec": {
                    "signerName": "example.com/signer",
                    "trustBundle": format!("-----BEGIN CERTIFICATE-----\nCERT-{i:03}\n-----END CERTIFICATE-----\n")
                }
            });
            store
                .put(
                    format!("k8s/certificates.k8s.io/v1beta1/clustertrustbundles/_cluster/example.com:signer:ctb-{i:03}").into_bytes(),
                    serde_json::to_vec(&ctb).unwrap(),
                )
                .unwrap();
        }
        let dup = json!({
            "apiVersion": "certificates.k8s.io/v1beta1",
            "kind": "ClusterTrustBundle",
            "metadata": { "name": "example.com:signer:ctb-dup", "labels": { "tier": "edge" } },
            "spec": {
                "signerName": "example.com/signer",
                "trustBundle": "-----BEGIN CERTIFICATE-----\nCERT-000\n-----END CERTIFICATE-----\n"
            }
        });
        store
            .put(b"k8s/certificates.k8s.io/v1beta1/clustertrustbundles/_cluster/example.com:signer:ctb-dup".to_vec(), serde_json::to_vec(&dup).unwrap())
            .unwrap();

        let pod_all = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p-all", "namespace": "default" },
            "spec": {
                "containers": [{ "name": "c", "image": "agnhost" }],
                "volumes": [{
                    "name": "ctb",
                    "projected": {
                        "sources": [{
                            "clusterTrustBundle": {
                                "signerName": "example.com/signer",
                                "labelSelector": {},
                                "path": "trust-bundle.crt"
                            }
                        }]
                    }
                }]
            }
        });
        let (vols, _, _) =
            resolve_pod_volumes(&store, &signer, "default", "p-all", &pod_all).unwrap();
        let f = vols
            .iter()
            .find(|v| v.name == "ctb")
            .unwrap()
            .files
            .iter()
            .find(|f| f.path == "trust-bundle.crt")
            .unwrap();
        let text = String::from_utf8(BASE64_STD.decode(&f.content_b64).unwrap()).unwrap();
        assert_eq!(text.matches("-----BEGIN CERTIFICATE-----").count(), 105);
        assert_eq!(text.matches("CERT-000").count(), 1);

        let pod_opt = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p-opt", "namespace": "default" },
            "spec": {
                "containers": [{ "name": "c", "image": "agnhost" }],
                "volumes": [{
                    "name": "ctb",
                    "projected": {
                        "sources": [{
                            "clusterTrustBundle": {
                                "signerName": "example.com/signer",
                                "optional": true,
                                "path": "empty.pem"
                            }
                        }]
                    }
                }]
            }
        });
        let (vols_opt, _, _) =
            resolve_pod_volumes(&store, &signer, "default", "p-opt", &pod_opt).unwrap();
        let f_opt = vols_opt
            .iter()
            .find(|v| v.name == "ctb")
            .unwrap()
            .files
            .iter()
            .find(|f| f.path == "empty.pem")
            .unwrap();
        assert_eq!(BASE64_STD.decode(&f_opt.content_b64).unwrap(), b"");
    }

    #[test]
    fn stale_heartbeat_node_is_unschedulable_and_evicts_controller_pods_to_live_node() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let reg = tachyk_net::EndpointRegistry::new();
        let signer = TokenSigner::new_random();

        seed_ready_node(&store, "node-dead");
        seed_ready_node(&store, "node-live");
        let now_ms = (now_ns() / 1_000_000) as u64;

        let mut dead_native = tachyk_scheduler::Node {
            name: "node-dead".to_string(),
            ready: true,
            ..Default::default()
        };
        dead_native.labels.insert(
            "tachyk.io/heartbeat-ms".to_string(),
            now_ms.saturating_sub(30_000).to_string(),
        );
        store
            .put(b"nodes/node-dead".to_vec(), dead_native.encode().to_vec())
            .unwrap();

        let mut live_native = tachyk_scheduler::Node {
            name: "node-live".to_string(),
            ready: true,
            ..Default::default()
        };
        live_native
            .labels
            .insert("tachyk.io/heartbeat-ms".to_string(), now_ms.to_string());
        store
            .put(b"nodes/node-live".to_vec(), live_native.encode().to_vec())
            .unwrap();

        assert!(!is_node_heartbeat_fresh(&store, "node-dead"));
        assert!(is_node_heartbeat_fresh(&store, "node-live"));

        // Seed namespace, ReplicaSet, and a pod stuck on node-dead.
        store
            .put(
                b"k8s/v1/namespaces/_cluster/default".to_vec(),
                serde_json::to_vec(&json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": { "name": "default" },
                    "status": { "phase": "Active" }
                }))
                .unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/apps/v1/replicasets/default/web-rs".to_vec(),
                serde_json::to_vec(&json!({
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "metadata": { "name": "web-rs", "namespace": "default", "uid": "rs-uid-1" },
                    "spec": {
                        "replicas": 1,
                        "selector": { "matchLabels": { "app": "web" } },
                        "template": {
                            "metadata": { "labels": { "app": "web" } },
                            "spec": { "containers": [{ "name": "web", "image": "busybox:1.36" }] }
                        }
                    }
                }))
                .unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/pods/default/web-rs-old".to_vec(),
                serde_json::to_vec(&json!({
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": "web-rs-old",
                        "namespace": "default",
                        "labels": { "app": "web" },
                        "ownerReferences": [{
                            "apiVersion": "apps/v1",
                            "kind": "ReplicaSet",
                            "name": "web-rs",
                            "uid": "rs-uid-1",
                            "controller": true
                        }]
                    },
                    "spec": {
                        "nodeName": "node-dead",
                        "containers": [{ "name": "web", "image": "busybox:1.36" }]
                    },
                    "status": { "phase": "Running" }
                }))
                .unwrap(),
            )
            .unwrap();

        evict_pods_on_stale_nodes(&store, &reg, &signer, 6443);

        assert!(
            store.get(b"k8s/v1/pods/default/web-rs-old").is_none(),
            "stale-node pod must be evicted"
        );
        let pods: Vec<Value> = store
            .list_prefix(b"k8s/v1/pods/default/")
            .into_iter()
            .filter_map(|e| serde_json::from_slice(&e.value).ok())
            .collect();
        assert_eq!(pods.len(), 1, "ReplicaSet must create a replacement pod");
        assert_eq!(
            pods[0].pointer("/spec/nodeName").and_then(Value::as_str),
            Some("node-live"),
            "replacement pod must schedule onto the live node"
        );
    }

    #[test]
    fn sync_pod_status_reports_exact_incomplete_init_container_names_and_sidecar_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path(), tachyk_store::StoreConfig::default()).unwrap();
        let k8s_key = "k8s/v1/pods/default/init-msg-pod";
        let k8s_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "init-msg-pod", "namespace": "default" },
            "spec": {
                "initContainers": [
                    { "name": "init1", "image": "busybox" },
                    { "name": "init2", "image": "busybox" }
                ],
                "containers": [
                    { "name": "app", "image": "busybox" }
                ]
            }
        });
        store
            .put(
                k8s_key.as_bytes().to_vec(),
                serde_json::to_vec(&k8s_pod).unwrap(),
            )
            .unwrap();

        // Case 1: init1 completed, init2 failed -> [init2]
        let st_one_done = vec![
            AgentContainerStatus {
                name: "init1".to_string(),
                image: "busybox".to_string(),
                state: "terminated".to_string(),
                ready: true,
                started: false,
                restart_count: 0,
                exit_code: Some(0),
                reason: Some("Completed".to_string()),
                message: None,
                started_at_ms: 1,
                finished_at_ms: 2,
                log_path: None,
                oci_binary: None,
                oci_container_id: None,
                oci_root: None,
                last_terminated: None,
            },
            AgentContainerStatus {
                name: "init2".to_string(),
                image: "busybox".to_string(),
                state: "terminated".to_string(),
                ready: false,
                started: false,
                restart_count: 0,
                exit_code: Some(1),
                reason: Some("Error".to_string()),
                message: None,
                started_at_ms: 3,
                finished_at_ms: 4,
                log_path: None,
                oci_binary: None,
                oci_container_id: None,
                oci_root: None,
                last_terminated: None,
            },
        ];
        store
            .put(
                pod_init_statuses_key("default", "init-msg-pod").into_bytes(),
                serde_json::to_vec(&st_one_done).unwrap(),
            )
            .unwrap();
        let mut native = tachyk_scheduler::Pod {
            namespace: "default".to_string(),
            name: "init-msg-pod".to_string(),
            cpu_millis: 100,
            mem_mib: 64,
            node_selector: Default::default(),
            phase: PodPhase::Failed,
            node_name: Some("node-1".to_string()),
            created_at_ns: 1,
            scheduled_at_ns: 2,
            runtime_spec: Default::default(),
            runtime_status: Default::default(),
            pod_ip: None,
            priority: 0,
            owner_deployment: None,
            labels: Default::default(),
            pod_port: None,
            tolerations: Vec::new(),
            node_affinity: None,
            pod_affinity: None,
            pod_anti_affinity: None,
            topology_spread_constraints: Vec::new(),
            extended_resources: Default::default(),
        };
        native.phase = PodPhase::Failed;
        native.runtime_status.reason = Some("InitContainerError".to_string());
        let stored = project_native_pod_status_to_k8s(&store, &native).unwrap();
        let init_cond = stored["status"]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["type"] == "Initialized")
            .unwrap();
        assert_eq!(init_cond["status"], "False");
        assert_eq!(
            init_cond["message"],
            "containers with incomplete status: [init2]"
        );

        // Case 2: init1 waiting/restarting, init2 waiting -> [init1 init2]
        let st_both_incomplete = vec![
            AgentContainerStatus {
                name: "init1".to_string(),
                image: "busybox".to_string(),
                state: "waiting".to_string(),
                ready: false,
                started: false,
                restart_count: 1,
                exit_code: Some(1),
                reason: Some("CrashLoopBackOff".to_string()),
                message: None,
                started_at_ms: 1,
                finished_at_ms: 2,
                log_path: None,
                oci_binary: None,
                oci_container_id: None,
                oci_root: None,
                last_terminated: None,
            },
            AgentContainerStatus {
                name: "init2".to_string(),
                image: "busybox".to_string(),
                state: "waiting".to_string(),
                ready: false,
                started: false,
                restart_count: 0,
                exit_code: None,
                reason: Some("PodInitializing".to_string()),
                message: None,
                started_at_ms: 0,
                finished_at_ms: 0,
                log_path: None,
                oci_binary: None,
                oci_container_id: None,
                oci_root: None,
                last_terminated: None,
            },
        ];
        store
            .put(
                pod_init_statuses_key("default", "init-msg-pod").into_bytes(),
                serde_json::to_vec(&st_both_incomplete).unwrap(),
            )
            .unwrap();
        native.phase = PodPhase::Starting;
        native.runtime_status.reason = None;
        let stored2 = project_native_pod_status_to_k8s(&store, &native).unwrap();
        let init_cond2 = stored2["status"]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["type"] == "Initialized")
            .unwrap();
        assert_eq!(init_cond2["status"], "False");
        assert_eq!(
            init_cond2["message"],
            "containers with incomplete status: [init1 init2]"
        );
    }

    #[test]
    fn no_execute_taint_manager_evicts_with_min_toleration_seconds_and_cancels_on_removal() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let mgr = NoExecuteTaintManager::new();
        let t0 = std::time::Instant::now();
        let ts = "2026-12-24T00:00:00Z";

        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "node-1" },
            "spec": {
                "taints": [
                    { "key": "t1", "value": "v1", "effect": "NoExecute" },
                    { "key": "t2", "value": "v2", "effect": "NoExecute" }
                ]
            }
        });
        store
            .put(
                b"k8s/v1/nodes/_cluster/node-1".to_vec(),
                serde_json::to_vec(&node).unwrap(),
            )
            .unwrap();

        // Pod1 tolerates t1 for 60s and t2 for 10s -> minTolerationSeconds = 10s.
        let pod1 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "pod-1", "namespace": "default" },
            "spec": {
                "nodeName": "node-1",
                "tolerations": [
                    { "key": "t1", "operator": "Equal", "value": "v1", "effect": "NoExecute", "tolerationSeconds": 60 },
                    { "key": "t2", "operator": "Equal", "value": "v2", "effect": "NoExecute", "tolerationSeconds": 10 }
                ]
            },
            "status": { "phase": "Running" }
        });
        // Pod2 tolerates t1 for 30s and t2 forever -> minTolerationSeconds = 30s.
        let pod2 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "pod-2", "namespace": "default" },
            "spec": {
                "nodeName": "node-1",
                "tolerations": [
                    { "key": "t1", "operator": "Equal", "value": "v1", "effect": "NoExecute", "tolerationSeconds": 30 },
                    { "key": "t2", "operator": "Equal", "value": "v2", "effect": "NoExecute" }
                ]
            },
            "status": { "phase": "Running" }
        });
        store
            .put(
                b"k8s/v1/pods/default/pod-1".to_vec(),
                serde_json::to_vec(&pod1).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/pods/default/pod-2".to_vec(),
                serde_json::to_vec(&pod2).unwrap(),
            )
            .unwrap();

        // At t0 and t0 + 9s, neither pod is evicted.
        assert_eq!(reconcile_no_execute_taints(&store, &mgr, t0, ts), 0);
        assert_eq!(
            reconcile_no_execute_taints(&store, &mgr, t0 + std::time::Duration::from_secs(9), ts),
            0
        );

        // At t0 + 10s, pod-1 is evicted (minTolerationSeconds = 10), pod-2 remains.
        assert_eq!(
            reconcile_no_execute_taints(&store, &mgr, t0 + std::time::Duration::from_secs(10), ts),
            1
        );
        assert!(store.get(b"k8s/v1/pods/default/pod-1").is_none());
        assert!(store.get(b"k8s/v1/pods/default/pod-2").is_some());

        // Removing taint t1 cancels pending eviction of pod-2 even after t0 + 60s.
        let node_untainted = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "node-1" },
            "spec": {
                "taints": [
                    { "key": "t2", "value": "v2", "effect": "NoExecute" }
                ]
            }
        });
        store
            .put(
                b"k8s/v1/nodes/_cluster/node-1".to_vec(),
                serde_json::to_vec(&node_untainted).unwrap(),
            )
            .unwrap();
        assert_eq!(
            reconcile_no_execute_taints(&store, &mgr, t0 + std::time::Duration::from_secs(60), ts),
            0
        );
        assert!(store.get(b"k8s/v1/pods/default/pod-2").is_some());
    }

    #[test]
    fn parse_extended_resource_qty_handles_k8s_si_quantities_and_schedules_pod() {
        assert_eq!(parse_extended_resource_qty(&json!(1000)), Some(1000));
        assert_eq!(parse_extended_resource_qty(&json!("200")), Some(200));
        assert_eq!(parse_extended_resource_qty(&json!("1k")), Some(1000));
        assert_eq!(parse_extended_resource_qty(&json!("2M")), Some(2_000_000));
        assert_eq!(parse_extended_resource_qty(&json!("1Ki")), Some(1024));
        assert_eq!(parse_extended_resource_qty(&json!("1e3")), Some(1000));
        assert_eq!(parse_extended_resource_qty(&json!("invalid")), None);

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "node-si" },
            "status": {
                "capacity": { "cpu": "2", "memory": "4Gi", "pods": "110", "example.com/fakecpu": "1k" },
                "allocatable": { "cpu": "2", "memory": "4Gi", "pods": "110", "example.com/fakecpu": "1k" },
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        });
        store
            .put(
                b"k8s/v1/nodes/_cluster/node-si".to_vec(),
                serde_json::to_vec(&node).unwrap(),
            )
            .unwrap();
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "rs-pod1", "namespace": "default" },
            "spec": {
                "containers": [{
                    "name": "c",
                    "image": "pause",
                    "resources": {
                        "requests": { "example.com/fakecpu": "200" },
                        "limits": { "example.com/fakecpu": "200" }
                    }
                }]
            }
        });
        match evaluate_scheduling_for_pod(&store, "default", "rs-pod1", &pod) {
            ScheduleDecision::Bind(n) => assert_eq!(n, "node-si"),
            _ => panic!("expected Bind(node-si)"),
        }
    }

    #[test]
    fn scheduler_balances_pods_across_ready_nodes_by_active_pod_count() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        for name in ["node-a", "node-b"] {
            let node = json!({
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": { "name": name },
                "status": {
                    "allocatable": { "cpu": "4", "memory": "8Gi", "pods": "110" },
                    "conditions": [{ "type": "Ready", "status": "True" }]
                }
            });
            store
                .put(
                    format!("k8s/v1/nodes/_cluster/{name}").into_bytes(),
                    serde_json::to_vec(&node).unwrap(),
                )
                .unwrap();
        }
        let pod1 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p1", "namespace": "default" },
            "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
        });
        let first = match evaluate_scheduling_for_pod(&store, "default", "p1", &pod1) {
            ScheduleDecision::Bind(n) => n,
            _ => panic!("expected Bind"),
        };
        assert_eq!(first, "node-a");

        let mut bound_p1 = pod1.clone();
        bound_p1["spec"]["nodeName"] = json!(first);
        bound_p1["status"] = json!({ "phase": "Running" });
        store
            .put(
                b"k8s/v1/pods/default/p1".to_vec(),
                serde_json::to_vec(&bound_p1).unwrap(),
            )
            .unwrap();

        let pod2 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p2", "namespace": "default" },
            "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
        });
        let second = match evaluate_scheduling_for_pod(&store, "default", "p2", &pod2) {
            ScheduleDecision::Bind(n) => n,
            _ => panic!("expected Bind"),
        };
        assert_eq!(second, "node-b");
    }

    #[test]
    fn schedule_pending_pods_bridges_prebound_daemonset_pod_and_exports_host_ports() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let signer = TokenSigner::new_random();
        crate::bootstrap::bootstrap_cluster_resources(&store);

        let ds_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "ds-pod-abc", "namespace": "default" },
            "spec": {
                "nodeName": "worker-1",
                "containers": [{
                    "name": "c",
                    "image": "registry.k8s.io/pause:3.10",
                    "ports": [{
                        "containerPort": 8080,
                        "hostPort": 54323,
                        "hostIP": "127.0.0.1",
                        "protocol": "TCP"
                    }]
                }]
            },
            "status": { "phase": "Pending" }
        });
        store
            .put(
                b"k8s/v1/pods/default/ds-pod-abc".to_vec(),
                serde_json::to_vec(&ds_pod).unwrap(),
            )
            .unwrap();

        assert!(
            store
                .get(pod_key("default", "ds-pod-abc").as_bytes())
                .is_none()
        );
        schedule_pending_pods(&store, &signer, 6443);

        let native_entry = store
            .get(pod_key("default", "ds-pod-abc").as_bytes())
            .expect("pre-bound DaemonSet pod must be bridged to native store");
        let native_pod = Pod::decode(&native_entry.value).unwrap();
        assert_eq!(native_pod.node_name.as_deref(), Some("worker-1"));
        let hp_raw = native_pod
            .runtime_spec
            .env
            .get("TACHYK_HOST_PORTS_JSON")
            .expect("TACHYK_HOST_PORTS_JSON must be exported");
        let hp: Value = serde_json::from_str(hp_raw).unwrap();
        assert_eq!(hp[0]["host_ip"], "127.0.0.1");
        assert_eq!(hp[0]["host_port"], 54323);
        assert_eq!(hp[0]["container_port"], 8080);
        assert_eq!(hp[0]["protocol"], "TCP");
    }

    #[test]
    fn convert_k8s_probe_applies_defaults_when_fields_are_zero_or_omitted() {
        let container = json!({ "name": "sidecar", "image": "agnhost:2.68.0" });
        let zero_probe = json!({
            "httpGet": { "path": "/echo?msg=startup", "port": 8080, "scheme": "HTTP" },
            "initialDelaySeconds": 0,
            "periodSeconds": 0,
            "timeoutSeconds": 0,
            "successThreshold": 0,
            "failureThreshold": 0
        });
        let converted = convert_k8s_probe(&container, &zero_probe, None).unwrap();
        assert_eq!(converted["initial_delay_seconds"], 0);
        assert_eq!(converted["period_seconds"], 10);
        assert_eq!(converted["timeout_seconds"], 1);
        assert_eq!(converted["success_threshold"], 1);
        assert_eq!(converted["failure_threshold"], 3);

        let grpc_probe = json!({
            "grpc": { "port": 5000 },
            "initialDelaySeconds": 15,
            "timeoutSeconds": 5,
            "failureThreshold": 1
        });
        let converted_grpc = convert_k8s_probe(&container, &grpc_probe, None).unwrap();
        assert_eq!(converted_grpc["initial_delay_seconds"], 15);
        assert_eq!(converted_grpc["period_seconds"], 10);
        assert_eq!(converted_grpc["timeout_seconds"], 5);
        assert_eq!(converted_grpc["success_threshold"], 1);
        assert_eq!(converted_grpc["failure_threshold"], 1);
    }

    #[test]
    fn sa_token_embeds_node_name_and_uid_for_token_review() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let signer = TokenSigner::new_with_issuer(
            "https://kubernetes.default.svc.cluster.local".to_string(),
        );
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "worker-9", "uid": "node-uid-9" },
            "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
        });
        store
            .put(
                b"k8s/v1/nodes/_cluster/worker-9".to_vec(),
                serde_json::to_vec(&node).unwrap(),
            )
            .unwrap();
        ensure_default_service_account(&store, "default");
        ensure_kube_root_ca_configmap(&store, "default");
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "sa-pod", "namespace": "default", "uid": "pod-uid-9" },
            "spec": {
                "nodeName": "worker-9",
                "containers": [{ "name": "c", "image": "busybox" }]
            }
        });
        let (vols, _, _) = resolve_pod_volumes(&store, &signer, "default", "sa-pod", &pod).unwrap();
        let sa_vol = vols
            .iter()
            .find(|v| v.name == AUTO_SA_VOLUME_NAME)
            .expect("auto SA volume");
        let tok_file = sa_vol.files.iter().find(|f| f.path == "token").unwrap();
        let jwt = String::from_utf8(BASE64_STD.decode(&tok_file.content_b64).unwrap()).unwrap();
        let review = crate::auth_review::evaluate_token_review(
            &signer,
            &json!({ "spec": { "token": jwt } }),
        )
        .unwrap();
        assert_eq!(review["status"]["authenticated"], true);
        assert_eq!(
            review["status"]["user"]["extra"]["authentication.kubernetes.io/node-name"],
            json!(["worker-9"])
        );
        assert_eq!(
            review["status"]["user"]["extra"]["authentication.kubernetes.io/node-uid"],
            json!(["node-uid-9"])
        );
    }

    #[test]
    fn project_native_pod_status_emits_started_event_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "sysctl-pod", "namespace": "sysctl-ns", "uid": "uid-sysctl-1" },
            "spec": {
                "nodeName": "w1",
                "containers": [{ "name": "test-container", "image": "busybox" }]
            },
            "status": { "phase": "Pending" }
        });
        store
            .put(
                b"k8s/v1/pods/sysctl-ns/sysctl-pod".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
        let native = Pod {
            namespace: "sysctl-ns".to_string(),
            name: "sysctl-pod".to_string(),
            node_name: Some("w1".to_string()),
            phase: PodPhase::Succeeded,
            ..Default::default()
        };
        let updated = project_native_pod_status_to_k8s(&store, &native).unwrap();
        assert_eq!(updated["status"]["phase"], "Succeeded");
        let v1_events = store.list_prefix(b"k8s/v1/events/sysctl-ns/");
        assert_eq!(v1_events.len(), 1, "should emit one Started event");
        let ev: Value = serde_json::from_slice(&v1_events[0].value).unwrap();
        assert_eq!(ev["type"], "Normal");
        assert_eq!(ev["reason"], "Started");
        assert_eq!(ev["involvedObject"]["name"], "sysctl-pod");
        let _ = project_native_pod_status_to_k8s(&store, &native).unwrap();
        assert_eq!(store.list_prefix(b"k8s/v1/events/sysctl-ns/").len(), 1);
    }

    #[test]
    fn resolve_pod_volumes_supports_image_volume_and_hostpath_type() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let signer = TokenSigner::new_with_issuer(
            "https://kubernetes.default.svc.cluster.local".to_string(),
        );
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "img-pod", "namespace": "default" },
            "spec": {
                "automountServiceAccountToken": false,
                "containers": [{ "name": "c", "image": "busybox" }],
                "volumes": [
                    {
                        "name": "img-vol",
                        "image": {
                            "reference": "registry.k8s.io/e2e-test-images/agnhost:2.68.0",
                            "pullPolicy": "Always"
                        }
                    },
                    {
                        "name": "host-etc-hosts",
                        "hostPath": { "path": "/etc/hosts", "type": "FileOrCreate" }
                    }
                ]
            }
        });
        let (vols, _, _) =
            resolve_pod_volumes(&store, &signer, "default", "img-pod", &pod).unwrap();
        let iv = vols.iter().find(|v| v.name == "img-vol").unwrap();
        assert_eq!(iv.kind, "image");
        assert_eq!(
            iv.image_reference.as_deref(),
            Some("registry.k8s.io/e2e-test-images/agnhost:2.68.0")
        );
        assert_eq!(iv.image_pull_policy.as_deref(), Some("Always"));
        let hp = vols.iter().find(|v| v.name == "host-etc-hosts").unwrap();
        assert_eq!(hp.kind, "hostPath");
        assert_eq!(hp.host_path.as_deref(), Some("/etc/hosts"));
        assert_eq!(hp.host_path_type.as_deref(), Some("FileOrCreate"));
    }
    #[test]
    fn native_pod_delete_does_not_fail_unbound_or_rebound_replacement_k8s_pod() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();

        // Case 1: Fresh unbound Pending replacement pod recreated with the same name
        // after k8s/v1/pods/ was deleted and before pods/ delete event is processed.
        let pending_replacement = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "web-0", "namespace": "default" },
            "spec": { "containers": [{ "name": "web", "image": "busybox" }] },
            "status": { "phase": "Pending" }
        });
        store
            .put(
                b"k8s/v1/pods/default/web-0".to_vec(),
                serde_json::to_vec(&pending_replacement).unwrap(),
            )
            .unwrap();
        assert!(
            mark_k8s_pod_failed_on_native_delete(&store, "default", "web-0").is_none(),
            "unbound Pending pod must not be marked Failed on stale native delete"
        );
        let stored: Value =
            serde_json::from_slice(&store.get(b"k8s/v1/pods/default/web-0").unwrap().value)
                .unwrap();
        assert_eq!(stored["status"]["phase"], "Pending");

        // Case 2: Replacement pod already bound and backed by a live native pod key.
        let bound_replacement = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "web-1", "namespace": "default" },
            "spec": { "nodeName": "node-2", "containers": [{ "name": "web", "image": "busybox" }] },
            "status": { "phase": "Running" }
        });
        store
            .put(
                b"k8s/v1/pods/default/web-1".to_vec(),
                serde_json::to_vec(&bound_replacement).unwrap(),
            )
            .unwrap();
        store
            .put(b"pods/default/web-1".to_vec(), b"live-native-pod".to_vec())
            .unwrap();
        assert!(
            mark_k8s_pod_failed_on_native_delete(&store, "default", "web-1").is_none(),
            "pod with a live native key must not be marked Failed on stale delete"
        );

        // Case 3: Genuine native pod removal while K8s pod is still bound -> Failed.
        store.delete(b"pods/default/web-1").unwrap();
        let failed = mark_k8s_pod_failed_on_native_delete(&store, "default", "web-1")
            .expect("bound pod with missing native key should transition to Failed");
        assert_eq!(failed["status"]["phase"], "Failed");
        assert_eq!(failed["status"]["reason"], "NativePodDeleted");
    }
    #[test]
    fn in_place_resize_updates_native_container_resources() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        seed_ready_node(&store, "node-1");
        let signer = TokenSigner::new_random();
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "resize-live", "namespace": "default", "uid": "resize-live-uid" },
            "spec": {
                "nodeName": "node-1",
                "containers": [
                    {
                        "name": "c1",
                        "image": "busybox",
                        "resources": { "requests": { "cpu": "20m" } }
                    },
                    {
                        "name": "c2",
                        "image": "busybox",
                        "resources": { "requests": { "memory": "10Mi" } }
                    }
                ]
            },
            "status": { "phase": "Running" }
        });
        store
            .put(
                b"k8s/v1/pods/default/resize-live".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
        schedule_and_bridge_k8s_pod(&store, &signer, 6443, "default", "resize-live", &pod);
        let native = Pod::decode(
            &store
                .get(pod_key("default", "resize-live").as_bytes())
                .expect("native pod")
                .value,
        )
        .unwrap();
        assert_eq!(native.node_name.as_deref(), Some("node-1"));

        let mut resized = pod.clone();
        resized["spec"]["containers"][0]["resources"] = json!({
            "requests": { "cpu": "35m" },
            "limits": { "cpu": "35m", "memory": "50Mi" }
        });
        resized["spec"]["containers"][1]["resources"] = json!({
            "requests": { "memory": "50Mi" },
            "limits": { "memory": "50Mi" }
        });
        schedule_and_bridge_k8s_pod(&store, &signer, 6443, "default", "resize-live", &resized);
        let native_after = Pod::decode(
            &store
                .get(pod_key("default", "resize-live").as_bytes())
                .unwrap()
                .value,
        )
        .unwrap();
        let specs: Vec<ResolvedContainerSpec> = serde_json::from_str(
            native_after
                .runtime_spec
                .env
                .get("TACHYK_CONTAINERS_JSON")
                .expect("containers json"),
        )
        .unwrap();
        let c1 = specs.iter().find(|c| c.name == "c1").unwrap();
        let c1_res: Value =
            serde_json::from_str(c1.env.get("TACHYK_CONTAINER_RESOURCES_JSON").unwrap()).unwrap();
        assert_eq!(c1_res["cpu_limit_millis"], 35, "{c1_res}");
        assert_eq!(c1_res["memory_limit_bytes"], 50 * 1024 * 1024, "{c1_res}");
        let c2 = specs.iter().find(|c| c.name == "c2").unwrap();
        let c2_res: Value =
            serde_json::from_str(c2.env.get("TACHYK_CONTAINER_RESOURCES_JSON").unwrap()).unwrap();
        assert_eq!(c2_res["memory_limit_bytes"], 50 * 1024 * 1024, "{c2_res}");
    }

    fn probe_tls_test_pod(annotations: Value) -> Value {
        json!({
            "metadata": { "name": "web", "namespace": "default", "annotations": annotations },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "example",
                    "livenessProbe": { "httpGet": { "path": "/healthz", "port": 8443, "scheme": "HTTPS" } },
                    "readinessProbe": { "httpGet": { "path": "/readyz", "port": 8080 } },
                    "lifecycle": {
                        "postStart": { "httpGet": { "path": "/started", "port": 8443, "scheme": "HTTPS" } }
                    }
                }]
            }
        })
    }

    fn probe_tls_of(store: &Store, pod: &Value, lifecycle: bool) -> Value {
        let src = ProbeTlsSource::from_pod(store, "default", pod);
        let c = &pod["spec"]["containers"][0];
        let raw = if lifecycle {
            serialize_k8s_container_lifecycle(c, Some(&src)).unwrap()
        } else {
            serialize_k8s_container_probes(c, Some(&src)).unwrap()
        };
        serde_json::from_str(&raw).unwrap()
    }

    #[test]
    fn probe_tls_annotations_default_to_kubelet_behavior() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let pod = probe_tls_test_pod(json!({}));
        let probes = probe_tls_of(&store, &pod, false);
        assert!(probes["liveness"]["action"]["HttpGet"].get("tls").is_none());
        let lc = probe_tls_of(&store, &pod, true);
        assert!(lc["post_start"]["action"]["HttpGet"].get("tls").is_none());
    }

    #[test]
    fn probe_tls_annotations_enable_verification_per_probe_with_ca_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        store
            .put(
                b"k8s/v1/configmaps/default/probe-ca".to_vec(),
                serde_json::to_vec(&json!({ "data": { "ca.crt": ca } })).unwrap(),
            )
            .unwrap();
        let pod = probe_tls_test_pod(json!({
            "probes.tachyk.dev/liveness-tls-verify": "true",
            "probes.tachyk.dev/liveness-tls-ca": "configmap/probe-ca",
            "probes.tachyk.dev/liveness-tls-server-name": "probe.test"
        }));
        let probes = probe_tls_of(&store, &pod, false);
        let tls = &probes["liveness"]["action"]["HttpGet"]["tls"];
        assert_eq!(tls["verify"], true, "{tls}");
        assert_eq!(tls["ca_pem"], ca);
        assert_eq!(tls["server_name"], "probe.test");
        assert!(tls.get("config_error").is_none(), "{tls}");
        // Other probes of the same container keep the default.
        assert!(
            probes["readiness"]["action"]["HttpGet"]
                .get("tls")
                .is_none()
        );
        let lc = probe_tls_of(&store, &pod, true);
        assert!(lc["post_start"]["action"]["HttpGet"].get("tls").is_none());
    }

    #[test]
    fn probe_tls_annotations_support_container_scope_and_secret_bundles() {
        use base64::Engine as _;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let ca = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n";
        store
            .put(
                b"k8s/v1/secrets/default/probe-ca".to_vec(),
                serde_json::to_vec(&json!({
                    "data": { "roots.pem": base64::engine::general_purpose::STANDARD.encode(ca) }
                }))
                .unwrap(),
            )
            .unwrap();
        let pod = probe_tls_test_pod(json!({
            "probes.tachyk.dev/app.post-start-tls-verify": "true",
            "probes.tachyk.dev/app.post-start-tls-ca": "secret/probe-ca/roots.pem",
            "probes.tachyk.dev/other.liveness-tls-verify": "true"
        }));
        let lc = probe_tls_of(&store, &pod, true);
        let tls = &lc["post_start"]["action"]["HttpGet"]["tls"];
        assert_eq!(tls["verify"], true, "{tls}");
        assert_eq!(tls["ca_pem"], ca);
        // An annotation for another container does not apply to "app".
        let probes = probe_tls_of(&store, &pod, false);
        assert!(probes["liveness"]["action"]["HttpGet"].get("tls").is_none());
    }

    #[test]
    fn probe_tls_annotation_errors_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        for annotations in [
            json!({ "probes.tachyk.dev/liveness-tls-verify": "yes" }),
            json!({
                "probes.tachyk.dev/liveness-tls-verify": "true",
                "probes.tachyk.dev/liveness-tls-ca": "configmap/does-not-exist"
            }),
            json!({ "probes.tachyk.dev/liveness-tls-ca": "configmap/does-not-exist" }),
            json!({
                "probes.tachyk.dev/liveness-tls-verify": "false",
                "probes.tachyk.dev/liveness-tls-server-name": "probe.test"
            }),
            json!({
                "probes.tachyk.dev/liveness-tls-verify": "true",
                "probes.tachyk.dev/liveness-tls-server-name": "bad name/../x"
            }),
        ] {
            let pod = probe_tls_test_pod(annotations.clone());
            let probes = probe_tls_of(&store, &pod, false);
            let tls = &probes["liveness"]["action"]["HttpGet"]["tls"];
            assert!(
                tls["config_error"].as_str().is_some_and(|e| !e.is_empty()),
                "{annotations}: {tls}"
            );
        }

        // Explicit "false" keeps the kubelet-compatible default.
        let pod = probe_tls_test_pod(json!({ "probes.tachyk.dev/liveness-tls-verify": "false" }));
        let probes = probe_tls_of(&store, &pod, false);
        let tls = &probes["liveness"]["action"]["HttpGet"]["tls"];
        assert_eq!(tls["verify"], false, "{tls}");
        assert!(tls.get("config_error").is_none(), "{tls}");
    }
}
