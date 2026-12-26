use parking_lot::Mutex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;
use tachyk_net::{EndpointRegistry, LbPolicy, Service as NetService};
use tachyk_scheduler::{Pod as SchedPod, PodPhase, now_ns};
use tachyk_store::Store;

pub(crate) const DEFAULT_SERVICE_CIDR: &str = "10.96.0.0/12";
const NODE_PORT_MIN: u16 = 30000;
const NODE_PORT_MAX: u16 = 32767;

/// Deterministic ClusterIP and NodePort allocator backed by the configured ServiceCIDR.
pub(crate) struct ServiceNetworkAllocator {
    base_ip: u32,
    host_mask: u32,
    state: Mutex<AllocatorState>,
}

struct AllocatorState {
    next_offset: u32,
    used_ips: HashSet<Ipv4Addr>,
    next_node_port: u16,
    used_node_ports: HashSet<u16>,
}

impl ServiceNetworkAllocator {
    pub(crate) fn new(cidr: &str) -> Self {
        let (base_ip, host_mask) = parse_ipv4_cidr(cidr)
            .unwrap_or((u32::from(Ipv4Addr::new(10, 96, 0, 0)), (1u32 << 20) - 1));
        Self {
            base_ip,
            host_mask,
            state: Mutex::new(AllocatorState {
                next_offset: 1,
                used_ips: HashSet::new(),
                next_node_port: NODE_PORT_MIN,
                used_node_ports: HashSet::new(),
            }),
        }
    }

    pub(crate) fn seed_from_store(&self, store: &Store) {
        let mut st = self.state.lock();
        for entry in store.list_prefix(b"k8s/v1/services/") {
            let Ok(obj) = serde_json::from_slice::<Value>(&entry.value) else {
                continue;
            };
            if let Some(ip_str) = obj
                .get("spec")
                .and_then(|s| s.get("clusterIP"))
                .and_then(Value::as_str)
                && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
            {
                st.used_ips.insert(ip);
            }
            if let Some(ports) = obj
                .get("spec")
                .and_then(|s| s.get("ports"))
                .and_then(Value::as_array)
            {
                for p in ports {
                    if let Some(np) = p.get("nodePort").and_then(Value::as_u64)
                        && (NODE_PORT_MIN as u64..=NODE_PORT_MAX as u64).contains(&np)
                    {
                        st.used_node_ports.insert(np as u16);
                    }
                }
            }
        }
    }

    pub(crate) fn release_service(&self, obj: &Value) {
        let mut st = self.state.lock();
        if let Some(ip_str) = obj
            .get("spec")
            .and_then(|s| s.get("clusterIP"))
            .and_then(Value::as_str)
            && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
        {
            st.used_ips.remove(&ip);
        }
        if let Some(ports) = obj
            .get("spec")
            .and_then(|s| s.get("ports"))
            .and_then(Value::as_array)
        {
            for p in ports {
                if let Some(np) = p.get("nodePort").and_then(Value::as_u64) {
                    st.used_node_ports.remove(&(np as u16));
                }
            }
        }
    }

    /// Populates spec.type, spec.clusterIP / spec.clusterIPs, and spec.ports[].nodePort on
    /// Service creation (honoring headless clusterIP: "None" and explicit user allocations).
    pub(crate) fn allocate_for_service(&self, obj: &mut Value) {
        let Some(root) = obj.as_object_mut() else {
            return;
        };
        let spec = root
            .entry("spec".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(spec_map) = spec.as_object_mut() else {
            return;
        };

        let svc_type = spec_map
            .entry("type".to_string())
            .or_insert_with(|| Value::String("ClusterIP".to_string()))
            .as_str()
            .unwrap_or("ClusterIP")
            .to_string();

        let existing_cip = spec_map
            .get("clusterIP")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();

        if existing_cip.eq_ignore_ascii_case("None") {
            spec_map.insert("clusterIP".to_string(), Value::String("None".to_string()));
            spec_map
                .entry("clusterIPs".to_string())
                .or_insert_with(|| json!(["None"]));
        } else if !existing_cip.is_empty() {
            if let Ok(ip) = existing_cip.parse::<Ipv4Addr>() {
                self.state.lock().used_ips.insert(ip);
            }
            spec_map
                .entry("clusterIPs".to_string())
                .or_insert_with(|| json!([existing_cip]));
        } else if svc_type != "ExternalName"
            && let Some(ip) = self.alloc_ip()
        {
            let ip_str = ip.to_string();
            spec_map.insert("clusterIP".to_string(), Value::String(ip_str.clone()));
            spec_map.insert("clusterIPs".to_string(), json!([ip_str]));
        }

        if (svc_type == "NodePort" || svc_type == "LoadBalancer")
            && let Some(ports) = spec_map.get_mut("ports").and_then(Value::as_array_mut)
        {
            for port_val in ports {
                if let Some(port_obj) = port_val.as_object_mut() {
                    let existing_np = port_obj
                        .get("nodePort")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    if existing_np == 0 {
                        if let Some(np) = self.alloc_node_port() {
                            port_obj.insert("nodePort".to_string(), json!(np));
                        }
                    } else if (NODE_PORT_MIN as u64..=NODE_PORT_MAX as u64).contains(&existing_np) {
                        self.state.lock().used_node_ports.insert(existing_np as u16);
                    }
                }
            }
        }
    }

    /// Ensures Service network fields are allocated on update/patch, including transitions from
    /// `type: ExternalName` to `ClusterIP`, `NodePort`, or `LoadBalancer`.
    pub(crate) fn allocate_for_service_update(&self, old_svc_type: Option<&str>, obj: &mut Value) {
        let new_svc_type = obj
            .get("spec")
            .and_then(|s| s.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("ClusterIP");
        if old_svc_type == Some("ExternalName")
            && matches!(new_svc_type, "ClusterIP" | "NodePort" | "LoadBalancer")
            && let Some(spec_map) = obj.get_mut("spec").and_then(Value::as_object_mut)
        {
            let cur_cip = spec_map
                .get("clusterIP")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if cur_cip.is_empty() || cur_cip.eq_ignore_ascii_case("None") {
                spec_map.remove("clusterIP");
                spec_map.remove("clusterIPs");
            }
        }
        self.allocate_for_service(obj);
    }

    fn alloc_ip(&self) -> Option<Ipv4Addr> {
        let mut st = self.state.lock();
        let max_hosts = self.host_mask.saturating_sub(1).max(1);
        for _ in 0..max_hosts.min(65536) {
            let offset = st.next_offset;
            st.next_offset = if offset >= max_hosts { 1 } else { offset + 1 };
            let candidate = Ipv4Addr::from(self.base_ip | offset);
            if st.used_ips.insert(candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn alloc_node_port(&self) -> Option<u16> {
        let mut st = self.state.lock();
        let span = (NODE_PORT_MAX - NODE_PORT_MIN) + 1;
        for _ in 0..span {
            let candidate = st.next_node_port;
            st.next_node_port = if candidate >= NODE_PORT_MAX {
                NODE_PORT_MIN
            } else {
                candidate + 1
            };
            if st.used_node_ports.insert(candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

fn parse_ipv4_cidr(cidr: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix: u32 = prefix_str.trim().parse().ok()?;
    if prefix > 30 {
        return None;
    }
    let host_mask = if prefix == 0 {
        u32::MAX
    } else {
        (1u32 << (32 - prefix)) - 1
    };
    let base = u32::from(ip) & !host_mask;
    Some((base, host_mask))
}

/// Loads all existing Kubernetes Services and Pods from `store` into `registry` on startup.
pub(crate) fn bootstrap_net_registry(store: &Store, registry: &EndpointRegistry) {
    let mut services = Vec::new();
    for entry in store.list_prefix(b"k8s/v1/services/") {
        if let Ok(obj) = serde_json::from_slice::<Value>(&entry.value)
            && let Some((key, svc)) = k8s_json_to_net_service(&obj)
        {
            services.push((key, svc));
        }
    }
    let mut pods = Vec::new();
    for entry in store.list_prefix(b"k8s/v1/pods/") {
        if let Ok(obj) = serde_json::from_slice::<Value>(&entry.value)
            && let Some((key, pod)) = k8s_json_to_sched_pod(&obj)
        {
            pods.push((key, pod));
        }
    }
    registry.replace_all(services, pods);
}

/// Reconciles Endpoints, discovery.k8s.io/v1 EndpointSlice, and tachyk-net EndpointRegistry
/// after a Service mutation.
pub(crate) fn reconcile_service(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    svc_name: &str,
    svc_obj: &Value,
    ts: &str,
) {
    if let Some((key, net_svc)) = k8s_json_to_net_service(svc_obj) {
        registry.upsert_service(key, net_svc);
    }

    let Some(selector) = svc_obj
        .get("spec")
        .and_then(|s| s.get("selector"))
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
    else {
        return;
    };

    let svc_uid = svc_obj
        .get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let svc_ports = extract_service_ports(svc_obj);
    let matched_pods = find_matching_pods(store, ns, selector);

    // 1. Upsert v1/Endpoints
    let ep_key = format!("k8s/v1/endpoints/{ns}/{svc_name}");
    let subsets = if matched_pods.is_empty() {
        Vec::new()
    } else {
        let addresses: Vec<Value> = matched_pods
            .iter()
            .map(|p| {
                json!({
                    "ip": p.ip,
                    "targetRef": {
                        "kind": "Pod",
                        "namespace": ns,
                        "name": p.name,
                        "uid": p.uid
                    }
                })
            })
            .collect();
        let ports: Vec<Value> = svc_ports
            .iter()
            .map(|sp| {
                let mut m = Map::new();
                if !sp.name.is_empty() {
                    m.insert("name".to_string(), json!(sp.name));
                }
                m.insert("port".to_string(), json!(sp.target_port));
                m.insert("protocol".to_string(), json!(sp.protocol));
                Value::Object(m)
            })
            .collect();
        vec![json!({
            "addresses": addresses,
            "ports": ports
        })]
    };
    let ep_obj = json!({
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {
            "name": svc_name,
            "namespace": ns,
            "uid": format!("ep-{ns}-{svc_name}"),
            "creationTimestamp": ts,
            "resourceVersion": (store.status().revision + 1).to_string(),
            "labels": {
                "kubernetes.io/service-name": svc_name
            }
        },
        "subsets": subsets
    });
    let _ = store.put(
        ep_key.into_bytes(),
        serde_json::to_vec(&ep_obj).unwrap_or_default(),
    );

    // 2. Upsert discovery.k8s.io/v1 EndpointSlice
    let slice_key = format!("k8s/discovery.k8s.io/v1/endpointslices/{ns}/{svc_name}");
    let endpoints: Vec<Value> = matched_pods
        .iter()
        .map(|p| {
            json!({
                "addresses": [p.ip],
                "conditions": {
                    "ready": true,
                    "serving": true,
                    "terminating": false
                },
                "targetRef": {
                    "kind": "Pod",
                    "namespace": ns,
                    "name": p.name,
                    "uid": p.uid
                }
            })
        })
        .collect();
    let slice_ports: Vec<Value> = svc_ports
        .iter()
        .map(|sp| {
            json!({
                "name": sp.name,
                "protocol": sp.protocol,
                "port": sp.target_port
            })
        })
        .collect();
    let mut owner_refs = Vec::new();
    if !svc_uid.is_empty() {
        owner_refs.push(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "name": svc_name,
            "uid": svc_uid,
            "controller": true,
            "blockOwnerDeletion": true
        }));
    }
    let slice_obj = json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": svc_name,
            "namespace": ns,
            "uid": format!("es-{ns}-{svc_name}"),
            "creationTimestamp": ts,
            "resourceVersion": (store.status().revision + 1).to_string(),
            "labels": {
                "kubernetes.io/service-name": svc_name,
                "endpointslice.kubernetes.io/managed-by": "tachyk-endpointslice-controller"
            },
            "ownerReferences": owner_refs
        },
        "addressType": "IPv4",
        "endpoints": endpoints,
        "ports": slice_ports
    });
    let _ = store.put(
        slice_key.into_bytes(),
        serde_json::to_vec(&slice_obj).unwrap_or_default(),
    );
}

/// Cleans up auto-managed Endpoints, EndpointSlice, and EndpointRegistry entry when a Service is deleted.
pub(crate) fn on_service_deleted(
    store: &Store,
    allocator: &ServiceNetworkAllocator,
    registry: &EndpointRegistry,
    ns: &str,
    svc_name: &str,
    svc_obj: &Value,
) {
    allocator.release_service(svc_obj);
    registry.remove_service(&format!("services/{ns}/{svc_name}"));
    let ep_key = format!("k8s/v1/endpoints/{ns}/{svc_name}");
    let slice_key = format!("k8s/discovery.k8s.io/v1/endpointslices/{ns}/{svc_name}");
    let _ = store.delete(ep_key.as_bytes());
    let _ = store.delete(slice_key.as_bytes());
}

/// Syncs a Pod mutation into EndpointRegistry and reconciles all Services in the Pod's namespace.
pub(crate) fn on_pod_changed(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    pod_obj: &Value,
    ts: &str,
) {
    if let Some((key, sched_pod)) = k8s_json_to_sched_pod(pod_obj) {
        registry.upsert_pod(key, sched_pod);
    }
    reconcile_namespace_services(store, registry, ns, ts);
}

/// Removes a deleted Pod from EndpointRegistry and reconciles all Services in its namespace.
pub(crate) fn on_pod_deleted(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    pod_name: &str,
    ts: &str,
) {
    registry.remove_pod(&format!("pods/{ns}/{pod_name}"));
    reconcile_namespace_services(store, registry, ns, ts);
}

fn reconcile_namespace_services(store: &Store, registry: &EndpointRegistry, ns: &str, ts: &str) {
    let prefix = format!("k8s/v1/services/{ns}/");
    for entry in store.list_prefix(prefix.as_bytes()) {
        let Ok(svc_obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let Some(svc_name) = svc_obj
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        reconcile_service(store, registry, ns, svc_name, &svc_obj, ts);
    }
}

struct ServicePortSpec {
    name: String,
    protocol: String,
    target_port: u16,
}

fn extract_service_ports(svc_obj: &Value) -> Vec<ServicePortSpec> {
    let Some(arr) = svc_obj
        .get("spec")
        .and_then(|s| s.get("ports"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|p| {
            let port = p.get("port").and_then(Value::as_u64)? as u16;
            let target_port = p
                .get("targetPort")
                .and_then(|tp| {
                    tp.as_u64()
                        .and_then(|v| u16::try_from(v).ok())
                        .or_else(|| tp.as_str().and_then(|s| s.parse::<u16>().ok()))
                })
                .unwrap_or(port);
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let protocol = p
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("TCP")
                .to_string();
            Some(ServicePortSpec {
                name,
                protocol,
                target_port,
            })
        })
        .collect()
}

struct MatchedPod {
    name: String,
    uid: String,
    ip: String,
}

fn find_matching_pods(store: &Store, ns: &str, selector: &Map<String, Value>) -> Vec<MatchedPod> {
    let prefix = format!("k8s/v1/pods/{ns}/");
    let mut out = Vec::new();
    for entry in store.list_prefix(prefix.as_bytes()) {
        let Ok(pod_obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let phase = pod_obj
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if phase == "Failed" || phase == "Succeeded" {
            continue;
        }
        let Some(labels) = pod_obj
            .get("metadata")
            .and_then(|m| m.get("labels"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        let matched = selector
            .iter()
            .all(|(k, v)| labels.get(k).and_then(Value::as_str) == v.as_str());
        if !matched {
            continue;
        }
        let Some(ip) = pod_obj
            .get("status")
            .and_then(|s| s.get("podIP"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let name = pod_obj
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let uid = pod_obj
            .get("metadata")
            .and_then(|m| m.get("uid"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        out.push(MatchedPod {
            name,
            uid,
            ip: ip.to_string(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn k8s_json_to_net_service(obj: &Value) -> Option<(String, NetService)> {
    let md = obj.get("metadata")?;
    let name = md.get("name").and_then(Value::as_str)?.to_string();
    let namespace = md
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let spec = obj.get("spec").and_then(Value::as_object);
    let cluster_ip = match spec
        .and_then(|s| s.get("clusterIP"))
        .and_then(Value::as_str)
    {
        Some(s) if s.eq_ignore_ascii_case("None") => Ipv4Addr::UNSPECIFIED,
        Some(s) => s.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED),
        None => Ipv4Addr::UNSPECIFIED,
    };
    let (port, target_port) = spec
        .and_then(|s| s.get("ports"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .map(|p| {
            let port = p.get("port").and_then(Value::as_u64).unwrap_or(80) as u16;
            let tp = p
                .get("targetPort")
                .and_then(Value::as_u64)
                .map(|v| v as u16)
                .unwrap_or(port);
            (port, tp)
        })
        .unwrap_or((80, 80));
    let mut selector = BTreeMap::new();
    if let Some(sel) = spec
        .and_then(|s| s.get("selector"))
        .and_then(Value::as_object)
    {
        for (k, v) in sel {
            if let Some(vs) = v.as_str() {
                selector.insert(k.clone(), vs.to_string());
            }
        }
    }
    let svc = NetService {
        namespace: namespace.clone(),
        name: name.clone(),
        cluster_ip,
        port,
        target_port,
        selector,
        lb_policy: LbPolicy::RoundRobin,
    };
    Some((format!("services/{namespace}/{name}"), svc))
}

fn k8s_json_to_sched_pod(obj: &Value) -> Option<(String, SchedPod)> {
    let md = obj.get("metadata")?;
    let name = md.get("name").and_then(Value::as_str)?.to_string();
    let namespace = md
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let mut labels = BTreeMap::new();
    if let Some(lbls) = md.get("labels").and_then(Value::as_object) {
        for (k, v) in lbls {
            if let Some(vs) = v.as_str() {
                labels.insert(k.clone(), vs.to_string());
            }
        }
    }
    let status = obj.get("status").and_then(Value::as_object);
    let pod_ip = status
        .and_then(|s| s.get("podIP"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let phase = match status.and_then(|s| s.get("phase")).and_then(Value::as_str) {
        Some("Running") => PodPhase::Running,
        Some("Succeeded") => PodPhase::Succeeded,
        Some("Failed") => PodPhase::Failed,
        Some("Pending") => PodPhase::Pending,
        _ if pod_ip.is_some() => PodPhase::Running,
        _ => PodPhase::Pending,
    };
    let pod_port = obj
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("ports"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|p| p.get("containerPort"))
        .and_then(Value::as_u64)
        .map(|p| p as u16);

    let pod = SchedPod {
        namespace: namespace.clone(),
        name: name.clone(),
        phase,
        created_at_ns: now_ns(),
        labels,
        pod_ip,
        pod_port,
        ..SchedPod::default()
    };
    Some((format!("pods/{namespace}/{name}"), pod))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocator_assigns_deterministic_cluster_ips_and_honors_headless() {
        let alloc = ServiceNetworkAllocator::new(DEFAULT_SERVICE_CIDR);
        let mut s1 = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "s1", "namespace": "default" },
            "spec": { "ports": [{ "port": 80 }] }
        });
        alloc.allocate_for_service(&mut s1);
        assert_eq!(s1["spec"]["clusterIP"], "10.96.0.1");
        assert_eq!(s1["spec"]["clusterIPs"], json!(["10.96.0.1"]));

        let mut headless = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "hl", "namespace": "default" },
            "spec": { "clusterIP": "None", "ports": [{ "port": 80 }] }
        });
        alloc.allocate_for_service(&mut headless);
        assert_eq!(headless["spec"]["clusterIP"], "None");

        let mut np = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "np", "namespace": "default" },
            "spec": { "type": "NodePort", "ports": [{ "port": 80 }] }
        });
        alloc.allocate_for_service(&mut np);
        assert_eq!(np["spec"]["clusterIP"], "10.96.0.2");
        assert_eq!(np["spec"]["ports"][0]["nodePort"], 30000);
    }
    #[test]
    fn service_external_name_to_cluster_ip_allocates_cluster_ip_and_cluster_ips() {
        let alloc = ServiceNetworkAllocator::new("10.96.0.0/24");

        // Initial ExternalName service gets no ClusterIP.
        let mut svc = json!({
            "metadata": { "name": "ext-svc", "namespace": "default" },
            "spec": {
                "type": "ExternalName",
                "externalName": "example.com"
            }
        });
        alloc.allocate_for_service(&mut svc);
        assert!(svc["spec"].get("clusterIP").is_none());

        // Transition ExternalName -> ClusterIP with empty clusterIP.
        svc["spec"]["type"] = json!("ClusterIP");
        svc["spec"]["ports"] = json!([{ "port": 80 }]);
        alloc.allocate_for_service_update(Some("ExternalName"), &mut svc);
        let cip1 = svc["spec"]["clusterIP"].as_str().unwrap().to_string();
        assert_eq!(cip1, "10.96.0.1");
        assert_eq!(svc["spec"]["clusterIPs"], json!(["10.96.0.1"]));

        // Transition ExternalName -> NodePort with clusterIP: "None" also allocates a valid ClusterIP + nodePort.
        let mut svc2 = json!({
            "metadata": { "name": "ext-svc-2", "namespace": "default" },
            "spec": {
                "type": "NodePort",
                "clusterIP": "None",
                "ports": [{ "port": 8080 }]
            }
        });
        alloc.allocate_for_service_update(Some("ExternalName"), &mut svc2);
        assert_eq!(svc2["spec"]["clusterIP"], "10.96.0.2");
        assert_eq!(svc2["spec"]["clusterIPs"], json!(["10.96.0.2"]));
        let np = svc2["spec"]["ports"][0]["nodePort"].as_u64().unwrap();
        assert!((NODE_PORT_MIN as u64..=NODE_PORT_MAX as u64).contains(&np));
    }
}
