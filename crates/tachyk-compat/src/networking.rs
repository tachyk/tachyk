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
const MIRROR_MANAGER: &str = "endpointslice-mirroring-controller.k8s.io";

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

    /// Populates spec.type, spec.clusterIP / spec.clusterIPs, spec.ports[].nodePort, and
    /// standard Service defaults on creation (honoring headless clusterIP: "None", ExternalName,
    /// and explicit user allocations).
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

        spec_map
            .entry("sessionAffinity".to_string())
            .or_insert_with(|| Value::String("None".to_string()));

        if svc_type != "ExternalName" {
            spec_map
                .entry("internalTrafficPolicy".to_string())
                .or_insert_with(|| Value::String("Cluster".to_string()));
            spec_map
                .entry("ipFamilies".to_string())
                .or_insert_with(|| json!(["IPv4"]));
            spec_map
                .entry("ipFamilyPolicy".to_string())
                .or_insert_with(|| Value::String("SingleStack".to_string()));
        }

        if let Some(ports) = spec_map.get_mut("ports").and_then(Value::as_array_mut) {
            for port_val in ports {
                if let Some(port_obj) = port_val.as_object_mut() {
                    port_obj
                        .entry("protocol".to_string())
                        .or_insert_with(|| Value::String("TCP".to_string()));
                    let target_missing_or_zero = match port_obj.get("targetPort") {
                        None => true,
                        Some(tp) => tp.as_u64() == Some(0) || tp.as_str() == Some("0"),
                    };
                    if target_missing_or_zero && let Some(port_num) = port_obj.get("port").cloned()
                    {
                        port_obj.insert("targetPort".to_string(), port_num);
                    }
                }
            }
        }

        if svc_type == "ExternalName" {
            spec_map.remove("clusterIP");
            spec_map.remove("clusterIPs");
            spec_map.remove("ipFamilies");
            spec_map.remove("ipFamilyPolicy");
            return;
        }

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
        } else if let Some(ip) = self.alloc_ip() {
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

    /// Ensures Service network fields are allocated or released on update/patch, including
    /// transitions between `ExternalName`, `ClusterIP`, `NodePort`, and `LoadBalancer`.
    pub(crate) fn allocate_for_service_update(&self, old_svc_type: Option<&str>, obj: &mut Value) {
        let new_svc_type = obj
            .get("spec")
            .and_then(|s| s.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("ClusterIP")
            .to_string();

        // Transitioning to ExternalName releases any ClusterIP and NodePorts and clears them.
        if new_svc_type == "ExternalName" {
            self.release_service(obj);
            if let Some(spec_map) = obj.get_mut("spec").and_then(Value::as_object_mut) {
                spec_map.remove("clusterIP");
                spec_map.remove("clusterIPs");
                spec_map.remove("ipFamilies");
                spec_map.remove("ipFamilyPolicy");
                spec_map.remove("internalTrafficPolicy");
                spec_map.remove("externalTrafficPolicy");
                spec_map.remove("allocateLoadBalancerNodePorts");
                spec_map.remove("healthCheckNodePort");
                if let Some(ports) = spec_map.get_mut("ports").and_then(Value::as_array_mut) {
                    for p in ports {
                        if let Some(pm) = p.as_object_mut() {
                            pm.remove("nodePort");
                        }
                    }
                }
            }
            self.allocate_for_service(obj);
            return;
        }

        // Transitioning from NodePort/LoadBalancer to ClusterIP releases allocated NodePorts.
        if matches!(old_svc_type, Some("NodePort" | "LoadBalancer"))
            && new_svc_type == "ClusterIP"
            && let Some(ports) = obj
                .get_mut("spec")
                .and_then(|s| s.get_mut("ports"))
                .and_then(Value::as_array_mut)
        {
            let mut st = self.state.lock();
            for p in ports {
                if let Some(pm) = p.as_object_mut()
                    && let Some(np) = pm.remove("nodePort").and_then(|v| v.as_u64())
                {
                    st.used_node_ports.remove(&(np as u16));
                }
            }
        }

        // Transitioning from ExternalName to ClusterIP/NodePort/LoadBalancer allocates a ClusterIP.
        if old_svc_type == Some("ExternalName")
            && new_svc_type != "ExternalName"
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
    let mut external_names = Vec::new();
    for entry in store.list_prefix(b"k8s/v1/services/") {
        if let Ok(obj) = serde_json::from_slice::<Value>(&entry.value) {
            if let Some((key, svc)) = k8s_json_to_net_service(&obj) {
                services.push((key, svc));
            }
            if let Some((ns, name, target)) = extract_external_name(&obj) {
                external_names.push((ns, name, target));
            }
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
    for (ns, name, target) in external_names {
        registry.upsert_external_name(ns, name, target);
    }
    for entry in store.list_prefix(b"k8s/v1/namespaces/_cluster/") {
        if let Ok(key) = std::str::from_utf8(&entry.key)
            && let Some(ns_name) = key.strip_prefix("k8s/v1/namespaces/_cluster/")
        {
            registry.upsert_k8s_namespace_json(ns_name.to_string(), &entry.value);
        }
    }
    for entry in store.list_prefix(b"k8s/networking.k8s.io/v1/networkpolicies/") {
        if let Ok(key) = std::str::from_utf8(&entry.key) {
            registry.upsert_k8s_network_policy_json(key.to_string(), &entry.value);
        }
    }
}

fn extract_external_name(svc_obj: &Value) -> Option<(String, String, String)> {
    let spec = svc_obj.get("spec")?;
    if spec.get("type").and_then(Value::as_str) != Some("ExternalName") {
        return None;
    }
    let target = spec
        .get("externalName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    let md = svc_obj.get("metadata")?;
    let name = md.get("name").and_then(Value::as_str)?;
    let ns = md
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("default");
    Some((ns.to_string(), name.to_string(), target.to_string()))
}

fn sync_service_ip_address(store: &Store, ns: &str, svc_name: &str, svc_obj: &Value, ts: &str) {
    let Some(cip) = svc_obj
        .get("spec")
        .and_then(|s| s.get("clusterIP"))
        .and_then(Value::as_str)
        .filter(|ip| !ip.is_empty() && !ip.eq_ignore_ascii_case("None"))
    else {
        return;
    };
    let key = format!("k8s/networking.k8s.io/v1/ipaddresses/_cluster/{cip}");
    let ip_obj = json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "IPAddress",
        "metadata": {
            "name": cip,
            "uid": format!("ip-{cip}"),
            "creationTimestamp": ts,
            "resourceVersion": (store.status().revision + 1).to_string(),
            "labels": {
                "kubernetes.io/service-name": svc_name,
                "kubernetes.io/service-namespace": ns
            }
        },
        "spec": {
            "parentRef": {
                "group": "",
                "resource": "services",
                "namespace": ns,
                "name": svc_name
            }
        }
    });
    if let Ok(encoded) = serde_json::to_vec(&ip_obj) {
        let _ = store.put(key.into_bytes(), encoded);
    }
}

fn delete_service_ip_address(store: &Store, svc_obj: &Value) {
    if let Some(cip) = svc_obj
        .get("spec")
        .and_then(|s| s.get("clusterIP"))
        .and_then(Value::as_str)
        .filter(|ip| !ip.is_empty() && !ip.eq_ignore_ascii_case("None"))
    {
        let key = format!("k8s/networking.k8s.io/v1/ipaddresses/_cluster/{cip}");
        let _ = store.delete(key.as_bytes());
    }
}

/// Reconciles Endpoints, discovery.k8s.io/v1 EndpointSlice, networking.k8s.io/v1 IPAddress,
/// and tachyk-net EndpointRegistry after a Service mutation.
fn delete_controller_managed_slices(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    svc_name: &str,
    keep_names: &[String],
) {
    let prefix = format!("k8s/discovery.k8s.io/v1/endpointslices/{ns}/");
    for entry in store.list_prefix(prefix.as_bytes()) {
        let Ok(obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let md = obj.get("metadata");
        let labels = md.and_then(|m| m.get("labels"));
        let is_for_svc = labels
            .and_then(|l| l.get("kubernetes.io/service-name"))
            .and_then(Value::as_str)
            == Some(svc_name);
        let managed_by_ctrl = labels
            .and_then(|l| l.get("endpointslice.kubernetes.io/managed-by"))
            .and_then(Value::as_str)
            == Some("endpointslice-controller.k8s.io");
        if !is_for_svc || !managed_by_ctrl {
            continue;
        }
        let name = md
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !keep_names.iter().any(|k| k == name) {
            let _ = store.delete(&entry.key);
            if let Ok(key_str) = std::str::from_utf8(&entry.key) {
                registry.remove_k8s_endpoint_slice(key_str);
            }
        }
    }
}

pub(crate) fn reconcile_service(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    svc_name: &str,
    svc_obj: &Value,
    ts: &str,
) {
    let is_external_name = extract_external_name(svc_obj).is_some();
    if let Some((ens, ename, target)) = extract_external_name(svc_obj) {
        registry.upsert_external_name(ens, ename, target);
        registry.remove_service(&format!("services/{ns}/{svc_name}"));
        registry.remove_k8s_service(&format!("k8s/v1/services/{ns}/{svc_name}"));
    } else {
        registry.remove_external_name(ns, svc_name);
        if let Some((key, net_svc)) = k8s_json_to_net_service(svc_obj) {
            registry.upsert_service(key, net_svc);
        }
    }
    if !is_external_name && let Ok(raw) = serde_json::to_vec(svc_obj) {
        registry.upsert_k8s_service_json(format!("k8s/v1/services/{ns}/{svc_name}"), &raw);
    }

    sync_service_ip_address(store, ns, svc_name, svc_obj, ts);

    if is_external_name {
        let ep_key = format!("k8s/v1/endpoints/{ns}/{svc_name}");
        let _ = store.delete(ep_key.as_bytes());
        delete_controller_managed_slices(store, registry, ns, svc_name, &[]);
        return;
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
    let publish_not_ready = svc_obj
        .get("spec")
        .and_then(|s| s.get("publishNotReadyAddresses"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let svc_ports = extract_service_ports(svc_obj);
    let matched_pods = find_matching_pods(store, ns, selector);

    // Group matched pods by their per-pod resolved port set (name, protocol, target_port).
    // Pods that do not declare a named targetPort omit that port rather than inheriting another pod's port.
    type PortTuple = (String, String, u16);
    let mut groups: BTreeMap<Vec<PortTuple>, Vec<&MatchedPod>> = BTreeMap::new();
    for pod in &matched_pods {
        let resolved: Vec<PortTuple> = svc_ports
            .iter()
            .filter_map(|sp| {
                resolve_target_port_for_pod(sp, pod)
                    .map(|p| (sp.name.clone(), sp.protocol.clone(), p))
            })
            .collect();
        if !svc_ports.is_empty() && resolved.is_empty() {
            continue;
        }
        groups.entry(resolved).or_default().push(pod);
    }

    // 1. Upsert v1/Endpoints (one subset per distinct resolved port set)
    let ep_key = format!("k8s/v1/endpoints/{ns}/{svc_name}");
    let mut subsets = Vec::with_capacity(groups.len());
    for (port_tuples, pods) in &groups {
        let mut ready_addrs = Vec::new();
        let mut not_ready_addrs = Vec::new();
        for p in pods {
            let mut addr = json!({
                "ip": p.ip,
                "targetRef": {
                    "kind": "Pod",
                    "namespace": ns,
                    "name": p.name,
                    "uid": p.uid
                }
            });
            if !p.node_name.is_empty()
                && let Some(m) = addr.as_object_mut()
            {
                m.insert("nodeName".to_string(), json!(p.node_name));
            }
            if let Some(ref h) = p.hostname
                && let Some(m) = addr.as_object_mut()
            {
                m.insert("hostname".to_string(), json!(h));
            }
            if p.ready || publish_not_ready {
                ready_addrs.push(addr);
            } else {
                not_ready_addrs.push(addr);
            }
        }
        let ports: Vec<Value> = port_tuples
            .iter()
            .map(|(pname, proto, port)| {
                let mut m = Map::new();
                if !pname.is_empty() {
                    m.insert("name".to_string(), json!(pname));
                }
                m.insert("port".to_string(), json!(port));
                m.insert("protocol".to_string(), json!(proto));
                Value::Object(m)
            })
            .collect();
        let mut subset = Map::new();
        if !ready_addrs.is_empty() {
            subset.insert("addresses".to_string(), Value::Array(ready_addrs));
        }
        if !not_ready_addrs.is_empty() {
            subset.insert(
                "notReadyAddresses".to_string(),
                Value::Array(not_ready_addrs),
            );
        }
        subset.insert("ports".to_string(), Value::Array(ports));
        subsets.push(Value::Object(subset));
    }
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

    // 2. Upsert discovery.k8s.io/v1 EndpointSlice(s) — one slice per distinct port group.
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

    let mut written_slice_names: Vec<String> = Vec::new();
    if groups.is_empty() {
        let slice_name = svc_name.to_string();
        let slice_key = format!("k8s/discovery.k8s.io/v1/endpointslices/{ns}/{slice_name}");
        let slice_ports: Vec<Value> = svc_ports
            .iter()
            .filter(|sp| sp.target_port_name.is_none())
            .map(|sp| {
                json!({
                    "name": sp.name,
                    "protocol": sp.protocol,
                    "port": sp.target_port
                })
            })
            .collect();
        let slice_obj = json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "name": slice_name,
                "namespace": ns,
                "uid": format!("es-{ns}-{slice_name}"),
                "creationTimestamp": ts,
                "resourceVersion": (store.status().revision + 1).to_string(),
                "labels": {
                    "kubernetes.io/service-name": svc_name,
                    "endpointslice.kubernetes.io/managed-by": "endpointslice-controller.k8s.io"
                },
                "ownerReferences": owner_refs
            },
            "addressType": "IPv4",
            "endpoints": [],
            "ports": slice_ports
        });
        let raw = serde_json::to_vec(&slice_obj).unwrap_or_default();
        registry.upsert_k8s_endpoint_slice_json(slice_key.clone(), &raw);
        let _ = store.put(slice_key.into_bytes(), raw);
        written_slice_names.push(slice_name);
    } else {
        for (idx, (port_tuples, pods)) in groups.iter().enumerate() {
            let slice_name = if idx == 0 {
                svc_name.to_string()
            } else {
                format!("{svc_name}-{idx}")
            };
            let slice_key = format!("k8s/discovery.k8s.io/v1/endpointslices/{ns}/{slice_name}");
            let endpoints: Vec<Value> = pods
                .iter()
                .map(|p| {
                    let mut ep = json!({
                        "addresses": [p.ip],
                        "conditions": {
                            "ready": (p.ready || publish_not_ready) && !p.terminating,
                            "serving": p.ready,
                            "terminating": p.terminating
                        },
                        "targetRef": {
                            "kind": "Pod",
                            "namespace": ns,
                            "name": p.name,
                            "uid": p.uid
                        }
                    });
                    if !p.node_name.is_empty()
                        && let Some(m) = ep.as_object_mut()
                    {
                        m.insert("nodeName".to_string(), json!(p.node_name));
                    }
                    if let Some(ref h) = p.hostname
                        && let Some(m) = ep.as_object_mut()
                    {
                        m.insert("hostname".to_string(), json!(h));
                    }
                    ep
                })
                .collect();
            let slice_ports: Vec<Value> = port_tuples
                .iter()
                .map(|(pname, proto, port)| {
                    json!({
                        "name": pname,
                        "protocol": proto,
                        "port": port
                    })
                })
                .collect();
            let slice_obj = json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": slice_name,
                    "namespace": ns,
                    "uid": format!("es-{ns}-{slice_name}"),
                    "creationTimestamp": ts,
                    "resourceVersion": (store.status().revision + 1).to_string(),
                    "labels": {
                        "kubernetes.io/service-name": svc_name,
                        "endpointslice.kubernetes.io/managed-by": "endpointslice-controller.k8s.io"
                    },
                    "ownerReferences": owner_refs
                },
                "addressType": "IPv4",
                "endpoints": endpoints,
                "ports": slice_ports
            });
            let raw = serde_json::to_vec(&slice_obj).unwrap_or_default();
            registry.upsert_k8s_endpoint_slice_json(slice_key.clone(), &raw);
            let _ = store.put(slice_key.into_bytes(), raw);
            written_slice_names.push(slice_name);
        }
    }
    delete_controller_managed_slices(store, registry, ns, svc_name, &written_slice_names);
}

/// Mirrors a custom (selectorless or standalone) `v1/Endpoints` resource into a
/// `discovery.k8s.io/v1/EndpointSlice` matching Kubernetes EndpointSliceMirroring semantics.
pub(crate) fn mirror_custom_endpoints(
    store: &Store,
    ns: &str,
    ep_name: &str,
    ep_obj: &Value,
    ts: &str,
) {
    // Honor skip-mirror opt-out label.
    if ep_obj
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(|l| l.get("endpointslice.kubernetes.io/skip-mirror"))
        .and_then(Value::as_str)
        == Some("true")
    {
        delete_mirrored_endpoint_slice(store, ns, ep_name);
        return;
    }

    // Do not overwrite an EndpointSlice owned by a selector-based Service.
    let svc_key = format!("k8s/v1/services/{ns}/{ep_name}");
    if let Some(svc_rec) = store.get(svc_key.as_bytes())
        && let Ok(svc_obj) = serde_json::from_slice::<Value>(&svc_rec.value)
        && svc_obj
            .get("spec")
            .and_then(|s| s.get("selector"))
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty())
    {
        return;
    }

    let mut endpoints = Vec::new();
    let mut ports = Vec::new();
    let mut address_type = "IPv4";

    if let Some(subsets) = ep_obj.get("subsets").and_then(Value::as_array) {
        for subset in subsets {
            if let Some(addrs) = subset.get("addresses").and_then(Value::as_array) {
                for addr in addrs {
                    if let Some(ip) = addr.get("ip").and_then(Value::as_str) {
                        if ip.contains(':') {
                            address_type = "IPv6";
                        }
                        let mut ep = json!({
                            "addresses": [ip],
                            "conditions": { "ready": true }
                        });
                        if let Some(tr) = addr.get("targetRef")
                            && let Some(m) = ep.as_object_mut()
                        {
                            m.insert("targetRef".to_string(), tr.clone());
                        }
                        if let Some(nn) = addr.get("nodeName")
                            && let Some(m) = ep.as_object_mut()
                        {
                            m.insert("nodeName".to_string(), nn.clone());
                        }
                        if let Some(hn) = addr.get("hostname")
                            && let Some(m) = ep.as_object_mut()
                        {
                            m.insert("hostname".to_string(), hn.clone());
                        }
                        endpoints.push(ep);
                    }
                }
            }
            if let Some(addrs) = subset.get("notReadyAddresses").and_then(Value::as_array) {
                for addr in addrs {
                    if let Some(ip) = addr.get("ip").and_then(Value::as_str) {
                        if ip.contains(':') {
                            address_type = "IPv6";
                        }
                        let mut ep = json!({
                            "addresses": [ip],
                            "conditions": { "ready": false }
                        });
                        if let Some(tr) = addr.get("targetRef")
                            && let Some(m) = ep.as_object_mut()
                        {
                            m.insert("targetRef".to_string(), tr.clone());
                        }
                        if let Some(nn) = addr.get("nodeName")
                            && let Some(m) = ep.as_object_mut()
                        {
                            m.insert("nodeName".to_string(), nn.clone());
                        }
                        endpoints.push(ep);
                    }
                }
            }
            if ports.is_empty()
                && let Some(ps) = subset.get("ports").and_then(Value::as_array)
            {
                for p in ps {
                    let mut pm = Map::new();
                    pm.insert(
                        "name".to_string(),
                        json!(p.get("name").and_then(Value::as_str).unwrap_or("")),
                    );
                    pm.insert(
                        "protocol".to_string(),
                        json!(p.get("protocol").and_then(Value::as_str).unwrap_or("TCP")),
                    );
                    if let Some(port) = p.get("port") {
                        pm.insert("port".to_string(), port.clone());
                    }
                    if let Some(ap) = p.get("appProtocol") {
                        pm.insert("appProtocol".to_string(), ap.clone());
                    }
                    ports.push(Value::Object(pm));
                }
            }
        }
    }

    let ep_uid = ep_obj
        .get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut owner_refs = Vec::new();
    if !ep_uid.is_empty() {
        owner_refs.push(json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "name": ep_name,
            "uid": ep_uid,
            "controller": true,
            "blockOwnerDeletion": true
        }));
    }

    let mut labels = Map::new();
    if let Some(src_labels) = ep_obj
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
    {
        for (k, v) in src_labels {
            labels.insert(k.clone(), v.clone());
        }
    }
    labels.insert("kubernetes.io/service-name".to_string(), json!(ep_name));
    labels.insert(
        "endpointslice.kubernetes.io/managed-by".to_string(),
        json!(MIRROR_MANAGER),
    );

    let slice_name = format!("{ep_name}-mirror");
    let slice_key = format!("k8s/discovery.k8s.io/v1/endpointslices/{ns}/{slice_name}");
    let slice_obj = json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": slice_name,
            "namespace": ns,
            "uid": format!("es-mirror-{ns}-{ep_name}"),
            "creationTimestamp": ts,
            "resourceVersion": (store.status().revision + 1).to_string(),
            "labels": Value::Object(labels),
            "ownerReferences": owner_refs
        },
        "addressType": address_type,
        "endpoints": endpoints,
        "ports": ports
    });
    let _ = store.put(
        slice_key.into_bytes(),
        serde_json::to_vec(&slice_obj).unwrap_or_default(),
    );
}

/// Deletes any mirrored `EndpointSlice` created for a custom `v1/Endpoints` resource.
pub(crate) fn delete_mirrored_endpoint_slice(store: &Store, ns: &str, ep_name: &str) {
    let slice_key = format!("k8s/discovery.k8s.io/v1/endpointslices/{ns}/{ep_name}-mirror");
    let _ = store.delete(slice_key.as_bytes());
}

/// Cleans up auto-managed Endpoints, EndpointSlice, IPAddress, and EndpointRegistry entry
/// when a Service is deleted.
pub(crate) fn on_service_deleted(
    store: &Store,
    allocator: &ServiceNetworkAllocator,
    registry: &EndpointRegistry,
    ns: &str,
    svc_name: &str,
    svc_obj: &Value,
) {
    allocator.release_service(svc_obj);
    delete_service_ip_address(store, svc_obj);
    registry.remove_service(&format!("services/{ns}/{svc_name}"));
    registry.remove_k8s_service(&format!("k8s/v1/services/{ns}/{svc_name}"));
    registry.remove_external_name(ns, svc_name);
    let ep_key = format!("k8s/v1/endpoints/{ns}/{svc_name}");
    let _ = store.delete(ep_key.as_bytes());
    delete_controller_managed_slices(store, registry, ns, svc_name, &[]);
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
    if let Some(pod_name) = pod_obj
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        && let Ok(raw) = serde_json::to_vec(pod_obj)
    {
        registry.upsert_k8s_pod_json(format!("k8s/v1/pods/{ns}/{pod_name}"), &raw);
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
    registry.remove_k8s_pod(&format!("k8s/v1/pods/{ns}/{pod_name}"));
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
    target_port_name: Option<String>,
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
            let mut target_port_name = None;
            let target_port = match p.get("targetPort") {
                Some(tp) if tp.as_u64().is_some() => {
                    let n = u16::try_from(tp.as_u64().unwrap_or(u64::from(port))).unwrap_or(port);
                    if n == 0 { port } else { n }
                }
                Some(tp) if tp.as_str().is_some() => {
                    let s = tp.as_str().unwrap_or("");
                    if let Ok(num) = s.parse::<u16>() {
                        num
                    } else {
                        if !s.is_empty() {
                            target_port_name = Some(s.to_string());
                        }
                        port
                    }
                }
                _ => port,
            };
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
                target_port_name,
            })
        })
        .collect()
}

fn resolve_target_port_for_pod(sp: &ServicePortSpec, pod: &MatchedPod) -> Option<u16> {
    if let Some(ref port_name) = sp.target_port_name {
        let proto = sp.protocol.to_ascii_uppercase();
        return pod.named_ports.get(&(port_name.clone(), proto)).copied();
    }
    Some(sp.target_port)
}

struct MatchedPod {
    name: String,
    uid: String,
    ip: String,
    node_name: String,
    hostname: Option<String>,
    ready: bool,
    terminating: bool,
    named_ports: BTreeMap<(String, String), u16>,
}

fn is_pod_ready(pod_obj: &Value) -> bool {
    if let Some(conditions) = pod_obj
        .get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
    {
        for c in conditions {
            if c.get("type").and_then(Value::as_str) == Some("Ready") {
                return c.get("status").and_then(Value::as_str) == Some("True");
            }
        }
    }
    // Fallback for pods without explicit conditions yet: Running phase with podIP is ready.
    pod_obj
        .get("status")
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        == Some("Running")
}

fn extract_pod_named_ports(pod_obj: &Value) -> BTreeMap<(String, String), u16> {
    let mut map = BTreeMap::new();
    if let Some(containers) = pod_obj
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
    {
        for c in containers {
            if let Some(ports) = c.get("ports").and_then(Value::as_array) {
                for p in ports {
                    if let (Some(name), Some(cp)) = (
                        p.get("name")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty()),
                        p.get("containerPort").and_then(Value::as_u64),
                    ) && let Ok(port_u16) = u16::try_from(cp)
                    {
                        let proto = p
                            .get("protocol")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("TCP")
                            .to_ascii_uppercase();
                        map.insert((name.to_string(), proto), port_u16);
                    }
                }
            }
        }
    }
    map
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
        let node_name = pod_obj
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let terminating = pod_obj
            .get("metadata")
            .and_then(|m| m.get("deletionTimestamp"))
            .is_some();
        let hostname = pod_obj
            .get("spec")
            .and_then(|s| s.get("hostname"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let ready = !terminating && is_pod_ready(&pod_obj);
        let named_ports = extract_pod_named_ports(&pod_obj);
        out.push(MatchedPod {
            name,
            uid,
            ip: ip.to_string(),
            node_name,
            hostname,
            ready,
            terminating,
            named_ports,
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
    let lb_policy = match spec
        .and_then(|s| s.get("sessionAffinity"))
        .and_then(Value::as_str)
    {
        Some("ClientIP") => LbPolicy::ClientIp,
        _ => LbPolicy::RoundRobin,
    };
    let svc = NetService {
        namespace: namespace.clone(),
        name: name.clone(),
        cluster_ip,
        port,
        target_port,
        selector,
        lb_policy,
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
        Some("Running") if is_pod_ready(obj) => PodPhase::Running,
        Some("Running") => PodPhase::Pending,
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
    use tachyk_net::{DNS_TYPE_A, DNS_TYPE_CNAME, build_dns_query, handle_dns_packet};
    use tachyk_store::StoreConfig;

    fn temp_store(tag: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("tachyk-net-test-{tag}-{}", now_ns()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::open(&dir, StoreConfig::default()).expect("open temp store")
    }

    #[test]
    fn service_target_port_zero_defaults_to_service_port() {
        let alloc = ServiceNetworkAllocator::new(DEFAULT_SERVICE_CIDR);
        let mut svc = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "endpoint-test2", "namespace": "default" },
            "spec": { "ports": [{ "port": 80, "targetPort": 0, "protocol": "TCP" }] }
        });
        alloc.allocate_for_service(&mut svc);
        assert_eq!(svc["spec"]["ports"][0]["targetPort"], 80);

        let stored = json!({
            "spec": { "ports": [{ "port": 80, "targetPort": 0, "protocol": "TCP" }] }
        });
        let ports = extract_service_ports(&stored);
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].target_port, 80);
    }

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
        assert_eq!(s1["spec"]["sessionAffinity"], "None");
        assert_eq!(s1["spec"]["ports"][0]["protocol"], "TCP");
        assert_eq!(s1["spec"]["ports"][0]["targetPort"], 80);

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
    fn service_type_transitions_allocate_and_release_cluster_ip_and_node_ports() {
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

        // Transition ExternalName -> ClusterIP allocates ClusterIP.
        svc["spec"]["type"] = json!("ClusterIP");
        svc["spec"]["ports"] = json!([{ "port": 80 }]);
        alloc.allocate_for_service_update(Some("ExternalName"), &mut svc);
        assert_eq!(svc["spec"]["clusterIP"], "10.96.0.1");
        assert_eq!(svc["spec"]["clusterIPs"], json!(["10.96.0.1"]));

        // Transition ClusterIP -> ExternalName clears ClusterIP and releases it.
        svc["spec"]["type"] = json!("ExternalName");
        svc["spec"]["externalName"] = json!("example.org");
        alloc.allocate_for_service_update(Some("ClusterIP"), &mut svc);
        assert!(svc["spec"].get("clusterIP").is_none());
        assert!(svc["spec"].get("clusterIPs").is_none());

        // Transition ExternalName -> NodePort allocates ClusterIP + nodePort.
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
        let np = svc2["spec"]["ports"][0]["nodePort"].as_u64().unwrap();
        assert!((NODE_PORT_MIN as u64..=NODE_PORT_MAX as u64).contains(&np));

        // Transition NodePort -> ClusterIP clears nodePort.
        svc2["spec"]["type"] = json!("ClusterIP");
        alloc.allocate_for_service_update(Some("NodePort"), &mut svc2);
        assert!(svc2["spec"]["ports"][0].get("nodePort").is_none());
    }

    #[test]
    fn endpoints_readiness_and_named_target_port_sync() {
        let store = temp_store("readiness");
        let registry = EndpointRegistry::new();
        let ready_pod = json!({
            "metadata": { "name": "web-0", "namespace": "default", "uid": "u0", "labels": { "app": "web" } },
            "spec": {
                "nodeName": "node-1",
                "containers": [{ "name": "c", "ports": [{ "name": "http", "containerPort": 8080 }] }]
            },
            "status": {
                "phase": "Running",
                "podIP": "10.244.0.10",
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        });
        let unready_pod = json!({
            "metadata": { "name": "web-1", "namespace": "default", "uid": "u1", "labels": { "app": "web" } },
            "spec": {
                "nodeName": "node-2",
                "containers": [{ "name": "c", "ports": [{ "name": "http", "containerPort": 8080 }] }]
            },
            "status": {
                "phase": "Running",
                "podIP": "10.244.0.11",
                "conditions": [{ "type": "Ready", "status": "False" }]
            }
        });
        store
            .put(
                b"k8s/v1/pods/default/web-0".to_vec(),
                serde_json::to_vec(&ready_pod).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/pods/default/web-1".to_vec(),
                serde_json::to_vec(&unready_pod).unwrap(),
            )
            .unwrap();

        let svc = json!({
            "metadata": { "name": "web", "namespace": "default", "uid": "svc-u1" },
            "spec": {
                "clusterIP": "10.96.0.50",
                "selector": { "app": "web" },
                "sessionAffinity": "ClientIP",
                "ports": [{ "name": "http", "port": 80, "targetPort": "http" }]
            }
        });
        reconcile_service(
            &store,
            &registry,
            "default",
            "web",
            &svc,
            "2026-12-24T00:00:00Z",
        );

        let ep: Value =
            serde_json::from_slice(&store.get(b"k8s/v1/endpoints/default/web").unwrap().value)
                .unwrap();
        assert_eq!(ep["subsets"][0]["addresses"][0]["ip"], "10.244.0.10");
        assert_eq!(
            ep["subsets"][0]["notReadyAddresses"][0]["ip"],
            "10.244.0.11"
        );
        assert_eq!(ep["subsets"][0]["ports"][0]["port"], 8080);

        let es: Value = serde_json::from_slice(
            &store
                .get(b"k8s/discovery.k8s.io/v1/endpointslices/default/web")
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(es["endpoints"][0]["conditions"]["ready"], true);
        assert_eq!(es["endpoints"][1]["conditions"]["ready"], false);
        assert_eq!(es["ports"][0]["port"], 8080);

        // IPAddress synced for ClusterIP
        let ip_rec = store.get(b"k8s/networking.k8s.io/v1/ipaddresses/_cluster/10.96.0.50");
        assert!(ip_rec.is_some());
    }

    #[test]
    fn custom_endpoints_mirror_to_endpoint_slice_and_dns_resolves_external_name() {
        let store = temp_store("mirror");
        let ep = json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": { "name": "custom-ep", "namespace": "ns1", "uid": "ep-uid-1" },
            "subsets": [{
                "addresses": [{ "ip": "192.0.2.10" }],
                "notReadyAddresses": [{ "ip": "192.0.2.11" }],
                "ports": [{ "name": "http", "port": 8080, "protocol": "TCP" }]
            }]
        });
        mirror_custom_endpoints(&store, "ns1", "custom-ep", &ep, "2026-12-24T00:00:00Z");
        let es: Value = serde_json::from_slice(
            &store
                .get(b"k8s/discovery.k8s.io/v1/endpointslices/ns1/custom-ep-mirror")
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(
            es["metadata"]["labels"]["kubernetes.io/service-name"],
            "custom-ep"
        );
        assert_eq!(es["endpoints"][0]["conditions"]["ready"], true);
        assert_eq!(es["endpoints"][1]["conditions"]["ready"], false);

        delete_mirrored_endpoint_slice(&store, "ns1", "custom-ep");
        assert!(
            store
                .get(b"k8s/discovery.k8s.io/v1/endpointslices/ns1/custom-ep-mirror")
                .is_none()
        );

        // ExternalName DNS CNAME + pod IP DNS
        let registry = EndpointRegistry::new();
        let ext_svc = json!({
            "metadata": { "name": "ext", "namespace": "default" },
            "spec": { "type": "ExternalName", "externalName": "target.example.com" }
        });
        reconcile_service(
            &store,
            &registry,
            "default",
            "ext",
            &ext_svc,
            "2026-12-24T00:00:00Z",
        );
        let snap = registry.snapshot();
        let mut out = Vec::new();
        let q = build_dns_query(0x1234, "ext.default.svc.cluster.local", DNS_TYPE_CNAME);
        assert!(handle_dns_packet(&q, &snap, &mut out));
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1); // 1 CNAME answer

        let q_pod = build_dns_query(0x1235, "10-244-0-10.default.pod.cluster.local", DNS_TYPE_A);
        assert!(handle_dns_packet(&q_pod, &snap, &mut out));
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 1); // 1 A answer
        assert_eq!(&out[out.len() - 4..], &[10, 244, 0, 10]);
    }

    #[test]
    fn multiport_service_groups_endpoints_and_slices_per_pod_resolved_ports() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();

        // pod1 only defines named port "portname1" (80), pod2 only defines "portname2" (81)
        let pod1 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "pod1", "namespace": "mp", "uid": "u1", "labels": { "app": "mp" } },
            "spec": { "containers": [{ "name": "c", "ports": [{ "name": "portname1", "containerPort": 80 }] }] },
            "status": { "phase": "Running", "podIP": "10.244.0.11", "conditions": [{ "type": "Ready", "status": "True" }] }
        });
        let pod2 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "pod2", "namespace": "mp", "uid": "u2", "labels": { "app": "mp" } },
            "spec": { "containers": [{ "name": "c", "ports": [{ "name": "portname2", "containerPort": 81 }] }] },
            "status": { "phase": "Running", "podIP": "10.244.0.12", "conditions": [{ "type": "Ready", "status": "True" }] }
        });
        store
            .put(
                b"k8s/v1/pods/mp/pod1".to_vec(),
                serde_json::to_vec(&pod1).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/pods/mp/pod2".to_vec(),
                serde_json::to_vec(&pod2).unwrap(),
            )
            .unwrap();

        let svc = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "multiport", "namespace": "mp", "uid": "svc-u1" },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "10.96.0.50",
                "selector": { "app": "mp" },
                "ports": [
                    { "name": "portname1", "protocol": "TCP", "port": 80, "targetPort": "portname1" },
                    { "name": "portname2", "protocol": "TCP", "port": 81, "targetPort": "portname2" }
                ]
            }
        });
        reconcile_service(
            &store,
            &registry,
            "mp",
            "multiport",
            &svc,
            "2026-12-24T00:00:00Z",
        );

        // Must produce 2 EndpointSlices: pod1 -> portname1:80 ONLY, pod2 -> portname2:81 ONLY
        let slices: Vec<Value> = store
            .list_prefix(b"k8s/discovery.k8s.io/v1/endpointslices/mp/")
            .into_iter()
            .map(|e| serde_json::from_slice::<Value>(&e.value).unwrap())
            .collect();
        assert_eq!(
            slices.len(),
            2,
            "must emit one EndpointSlice per distinct port group"
        );
        for sl in &slices {
            let ports = sl["ports"].as_array().unwrap();
            let eps = sl["endpoints"].as_array().unwrap();
            assert_eq!(ports.len(), 1);
            assert_eq!(eps.len(), 1);
            let pname = ports[0]["name"].as_str().unwrap();
            let pod_name = eps[0]["targetRef"]["name"].as_str().unwrap();
            if pod_name == "pod1" {
                assert_eq!(pname, "portname1");
                assert_eq!(ports[0]["port"], 80);
            } else {
                assert_eq!(pod_name, "pod2");
                assert_eq!(pname, "portname2");
                assert_eq!(ports[0]["port"], 81);
            }
        }

        // Transitioning Service to ExternalName must clean up both slices and Endpoints
        let ext_svc = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "multiport", "namespace": "mp", "uid": "svc-u1" },
            "spec": { "type": "ExternalName", "externalName": "example.com" }
        });
        reconcile_service(
            &store,
            &registry,
            "mp",
            "multiport",
            &ext_svc,
            "2026-12-24T00:00:01Z",
        );
        assert!(store.get(b"k8s/v1/endpoints/mp/multiport").is_none());
        assert!(
            store
                .list_prefix(b"k8s/discovery.k8s.io/v1/endpointslices/mp/")
                .is_empty()
        );
    }
    #[test]
    fn endpointslice_named_port_matches_protocol() {
        let tmp = tempfile::TempDir::new().unwrap();
        let store = Store::open(tmp.path(), tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();

        let pod1 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "pod1", "namespace": "default", "uid": "u1", "labels": { "app": "demo" } },
            "spec": { "containers": [{ "name": "c", "ports": [{ "name": "example", "containerPort": 3000, "protocol": "TCP" }] }] },
            "status": { "phase": "Running", "podIP": "10.244.0.10", "conditions": [{ "type": "Ready", "status": "True" }] }
        });
        let pod2 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "pod2", "namespace": "default", "uid": "u2", "labels": { "app": "demo" } },
            "spec": { "containers": [{ "name": "c", "ports": [{ "name": "example", "containerPort": 3001, "protocol": "UDP" }] }] },
            "status": { "phase": "Running", "podIP": "10.244.0.11", "conditions": [{ "type": "Ready", "status": "True" }] }
        });
        store
            .put(
                b"k8s/v1/pods/default/pod1".to_vec(),
                serde_json::to_vec(&pod1).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/pods/default/pod2".to_vec(),
                serde_json::to_vec(&pod2).unwrap(),
            )
            .unwrap();

        let svc = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "udp-svc", "namespace": "default", "uid": "s1" },
            "spec": {
                "selector": { "app": "demo" },
                "ports": [{ "name": "p", "port": 80, "targetPort": "example", "protocol": "UDP" }]
            }
        });
        reconcile_service(
            &store,
            &registry,
            "default",
            "udp-svc",
            &svc,
            "2026-01-01T00:00:00Z",
        );

        let slice_raw = store
            .get(b"k8s/discovery.k8s.io/v1/endpointslices/default/udp-svc")
            .unwrap();
        let slice: Value = serde_json::from_slice(&slice_raw.value).unwrap();
        let eps = slice["endpoints"].as_array().unwrap();
        assert_eq!(eps.len(), 1);
        assert_eq!(eps[0]["targetRef"]["name"], "pod2");
        assert_eq!(slice["ports"][0]["port"], 3001);
        assert_eq!(slice["ports"][0]["protocol"], "UDP");
    }

    #[test]
    fn external_name_transition_clears_ip_nodeport_and_registry_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let alloc = ServiceNetworkAllocator::new(DEFAULT_SERVICE_CIDR);

        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "backend-1",
                "namespace": "default",
                "uid": "u1",
                "labels": { "app": "ext-test" }
            },
            "spec": { "containers": [{ "name": "c", "ports": [{ "containerPort": 80 }] }] },
            "status": {
                "phase": "Running",
                "podIP": "10.244.0.9",
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        });
        store
            .put(
                b"k8s/v1/pods/default/backend-1".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();

        let mut svc = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "tr-svc", "namespace": "default", "uid": "s-tr" },
            "spec": {
                "type": "NodePort",
                "selector": { "app": "ext-test" },
                "internalTrafficPolicy": "Cluster",
                "externalTrafficPolicy": "Cluster",
                "ports": [{ "port": 80, "targetPort": 80 }]
            }
        });
        alloc.allocate_for_service(&mut svc);
        assert!(svc["spec"]["clusterIP"].as_str().is_some());
        assert!(svc["spec"]["ports"][0]["nodePort"].as_u64().is_some());
        reconcile_service(
            &store,
            &registry,
            "default",
            "tr-svc",
            &svc,
            "2026-01-01T00:00:00Z",
        );
        assert!(
            registry
                .snapshot()
                .get_service("default", "tr-svc")
                .is_some()
        );

        // Transition NodePort -> ExternalName
        svc["spec"]["type"] = json!("ExternalName");
        svc["spec"]["externalName"] = json!("example.com");
        svc["spec"].as_object_mut().unwrap().remove("selector");
        alloc.allocate_for_service_update(Some("NodePort"), &mut svc);
        assert!(svc["spec"].get("clusterIP").is_none());
        assert!(svc["spec"].get("internalTrafficPolicy").is_none());
        assert!(svc["spec"].get("externalTrafficPolicy").is_none());
        assert!(svc["spec"]["ports"][0].get("nodePort").is_none());

        reconcile_service(
            &store,
            &registry,
            "default",
            "tr-svc",
            &svc,
            "2026-01-01T00:00:01Z",
        );
        let snap = registry.snapshot();
        assert_eq!(
            snap.get_external_name("default", "tr-svc"),
            Some("example.com")
        );
        assert!(snap.get_service("default", "tr-svc").is_none());
        assert!(store.get(b"k8s/v1/endpoints/default/tr-svc").is_none());
        assert!(
            store
                .get(b"k8s/discovery.k8s.io/v1/endpointslices/default/tr-svc")
                .is_none()
        );
    }
}
