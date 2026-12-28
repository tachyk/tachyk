use crate::dns_config::DnsRuntimeConfig;
use crate::model::{AlignedAtomicUsize, EndpointTarget, LbPolicy, SERVICES_PREFIX, Service};
use crate::policy::{
    NetworkPolicy, NetworkPolicyEngine, TENANT_ISOLATION_KEY, TENANT_ISOLATION_STRICT,
    parse_k8s_network_policy,
};
use parking_lot::RwLock;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::{Client, Endpoint};
use tachyk_scheduler::{PODS_PREFIX, Pod, PodPhase};
use tachyk_store::WatchEventKind;
use tokio::sync::watch;

pub const K8S_SERVICES_PREFIX: &[u8] = b"k8s/v1/services/";
pub const K8S_PODS_PREFIX: &[u8] = b"k8s/v1/pods/";
pub const K8S_ENDPOINTSLICES_PREFIX: &[u8] = b"k8s/discovery.k8s.io/v1/endpointslices/";
pub const K8S_DNS_CONFIGMAPS_PREFIX: &[u8] = b"k8s/v1/configmaps/kube-system/";

/// A single port entry on a Kubernetes or native Service, including resolved endpoints.
#[derive(Debug, Clone)]
pub struct ServicePortEntry {
    pub name: String,
    pub protocol: String,
    pub port: u16,
    pub target_port: u16,
    pub node_port: Option<u16>,
    pub endpoints: Vec<EndpointTarget>,
}

/// DNS identity record for a Running/Ready Pod (supports dual-stack IPv4 + IPv6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodDnsRecord {
    pub namespace: String,
    pub name: String,
    pub ip: Ipv4Addr,
    pub ips_v6: Vec<Ipv6Addr>,
    pub hostname: Option<String>,
    pub subdomain: Option<String>,
    pub ready: bool,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct ServiceEndpoints {
    pub service: Service,
    pub cluster_ips_v6: Vec<Ipv6Addr>,
    pub is_headless: bool,
    pub endpoints: Vec<EndpointTarget>,
    pub ports: Vec<ServicePortEntry>,
    pub session_affinity_timeout_secs: u32,
    pub publish_not_ready_addresses: bool,
    rr_index: AlignedAtomicUsize,
}

impl ServiceEndpoints {
    pub fn new(service: Service, endpoints: Vec<EndpointTarget>) -> Self {
        let is_headless = service.is_headless();
        let default_port = ServicePortEntry {
            name: String::new(),
            protocol: "TCP".to_string(),
            port: service.port,
            target_port: service.target_port,
            node_port: None,
            endpoints: endpoints.clone(),
        };
        Self {
            service,
            cluster_ips_v6: Vec::new(),
            is_headless,
            endpoints,
            ports: vec![default_port],
            session_affinity_timeout_secs: 10_800,
            publish_not_ready_addresses: false,
            rr_index: AlignedAtomicUsize::default(),
        }
    }

    pub fn with_ports(
        service: Service,
        endpoints: Vec<EndpointTarget>,
        ports: Vec<ServicePortEntry>,
        session_affinity_timeout_secs: u32,
        publish_not_ready_addresses: bool,
    ) -> Self {
        let is_headless = service.is_headless();
        Self {
            service,
            cluster_ips_v6: Vec::new(),
            is_headless,
            endpoints,
            ports,
            session_affinity_timeout_secs,
            publish_not_ready_addresses,
            rr_index: AlignedAtomicUsize::default(),
        }
    }

    pub fn with_ports_dual_stack(
        service: Service,
        cluster_ips_v6: Vec<Ipv6Addr>,
        is_headless: bool,
        endpoints: Vec<EndpointTarget>,
        ports: Vec<ServicePortEntry>,
        session_affinity_timeout_secs: u32,
        publish_not_ready_addresses: bool,
    ) -> Self {
        Self {
            service,
            cluster_ips_v6,
            is_headless,
            endpoints,
            ports,
            session_affinity_timeout_secs,
            publish_not_ready_addresses,
            rr_index: AlignedAtomicUsize::default(),
        }
    }

    pub fn is_headless(&self) -> bool {
        self.is_headless
    }

    /// Selects a healthy backend index & target according to `lb_policy`, optionally skipping
    /// a failed index during connect failover.
    pub fn pick_backend(&self, skip_mask: u64) -> Option<(usize, EndpointTarget)> {
        self.pick_backend_for_client(None, skip_mask)
    }

    /// Selects a healthy backend, honoring `LbPolicy::ClientIp` session affinity when `peer_ip` is provided.
    pub fn pick_backend_for_client(
        &self,
        peer_ip: Option<IpAddr>,
        skip_mask: u64,
    ) -> Option<(usize, EndpointTarget)> {
        let len = self.endpoints.len();
        if len == 0 {
            return None;
        }
        match self.service.lb_policy {
            LbPolicy::RoundRobin => {
                let start = self.rr_index.fetch_add(1) % len;
                for offset in 0..len {
                    let idx = (start + offset) % len;
                    if idx < 64 && (skip_mask & (1u64 << idx)) != 0 {
                        continue;
                    }
                    return Some((idx, self.endpoints[idx].clone()));
                }
                None
            }
            LbPolicy::LeastConn => {
                let mut best: Option<(usize, usize)> = None;
                let tie_break = self.rr_index.fetch_add(1) % len;
                for offset in 0..len {
                    let idx = (tie_break + offset) % len;
                    if idx < 64 && (skip_mask & (1u64 << idx)) != 0 {
                        continue;
                    }
                    let conns = self.endpoints[idx].active_conns.load();
                    if best.is_none_or(|(_, bc)| conns < bc) {
                        best = Some((idx, conns));
                    }
                }
                best.map(|(idx, _)| (idx, self.endpoints[idx].clone()))
            }
            LbPolicy::ClientIp => {
                let start = match peer_ip {
                    Some(ip) => fnv1a_ip(ip) % len,
                    None => self.rr_index.fetch_add(1) % len,
                };
                for offset in 0..len {
                    let idx = (start + offset) % len;
                    if idx < 64 && (skip_mask & (1u64 << idx)) != 0 {
                        continue;
                    }
                    return Some((idx, self.endpoints[idx].clone()));
                }
                None
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct RegistrySnapshot {
    pub by_name: HashMap<(String, String), Arc<ServiceEndpoints>>,
    pub by_port: HashMap<u16, Arc<ServiceEndpoints>>,
    pub by_cluster_ip: HashMap<Ipv4Addr, (String, String)>,
    pub by_cluster_ip_v6: HashMap<Ipv6Addr, (String, String)>,
    pub pod_records: HashMap<Ipv4Addr, PodDnsRecord>,
    pub pod_records_v6: HashMap<Ipv6Addr, PodDnsRecord>,
    pub by_subdomain: HashMap<(String, String), Vec<PodDnsRecord>>,
    pub external_names: HashMap<(String, String), String>,
    pub dns_config: Arc<DnsRuntimeConfig>,
    pub multi_tenancy_isolation: bool,
    pub strict_namespaces: BTreeSet<String>,
    pub namespace_labels: HashMap<String, BTreeMap<String, String>>,
    pub policy_engine: NetworkPolicyEngine,
}

impl RegistrySnapshot {
    pub fn get_service(&self, namespace: &str, name: &str) -> Option<Arc<ServiceEndpoints>> {
        self.by_name
            .get(&(namespace.to_string(), name.to_string()))
            .cloned()
    }

    pub fn get_by_port(&self, port: u16) -> Option<Arc<ServiceEndpoints>> {
        self.by_port.get(&port).cloned()
    }

    pub fn first_service(&self) -> Option<Arc<ServiceEndpoints>> {
        self.by_name.values().next().cloned()
    }

    pub fn get_external_name(&self, namespace: &str, name: &str) -> Option<&str> {
        self.external_names
            .get(&(namespace.to_string(), name.to_string()))
            .map(String::as_str)
    }

    pub fn lookup_cluster_ip(&self, ip: Ipv4Addr) -> Option<(&str, &str)> {
        self.by_cluster_ip
            .get(&ip)
            .map(|(ns, name)| (ns.as_str(), name.as_str()))
    }

    pub fn lookup_cluster_ip_v6(&self, ip: Ipv6Addr) -> Option<(&str, &str)> {
        self.by_cluster_ip_v6
            .get(&ip)
            .map(|(ns, name)| (ns.as_str(), name.as_str()))
    }

    pub fn lookup_pod_ip(&self, ip: Ipv4Addr) -> Option<&PodDnsRecord> {
        self.pod_records.get(&ip)
    }

    pub fn lookup_pod_ip_v6(&self, ip: Ipv6Addr) -> Option<&PodDnsRecord> {
        self.pod_records_v6.get(&ip)
    }

    pub fn lookup_subdomain_pods(&self, namespace: &str, subdomain: &str) -> &[PodDnsRecord] {
        self.by_subdomain
            .get(&(namespace.to_string(), subdomain.to_string()))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

#[derive(Debug, Clone)]
struct K8sServicePortDef {
    name: String,
    protocol: String,
    port: u16,
    target_port_num: Option<u16>,
    target_port_name: Option<String>,
    node_port: Option<u16>,
}

#[derive(Debug, Clone)]
struct K8sServiceRecord {
    namespace: String,
    name: String,
    svc_type: String,
    cluster_ip: Ipv4Addr,
    cluster_ips_v6: Vec<Ipv6Addr>,
    headless: bool,
    external_name: Option<String>,
    selector: BTreeMap<String, String>,
    ports: Vec<K8sServicePortDef>,
    lb_policy: LbPolicy,
    session_affinity_timeout_secs: u32,
    publish_not_ready_addresses: bool,
}

#[derive(Debug, Clone)]
struct K8sPodRecord {
    namespace: String,
    name: String,
    labels: BTreeMap<String, String>,
    pod_ip: Option<Ipv4Addr>,
    pod_ips_v6: Vec<Ipv6Addr>,
    hostname: Option<String>,
    subdomain: Option<String>,
    ready: bool,
    terminating: bool,
    phase: String,
    named_ports: BTreeMap<String, u16>,
}

#[derive(Debug, Clone)]
struct K8sEndpointSlicePort {
    name: String,
    protocol: String,
    port: u16,
}

#[derive(Debug, Clone)]
struct K8sEndpointSliceEndpoint {
    ip: IpAddr,
    hostname: Option<String>,
    pod_name: Option<String>,
    ready: bool,
}

#[derive(Debug, Clone)]
struct K8sEndpointSliceRecord {
    namespace: String,
    service_name: String,
    ports: Vec<K8sEndpointSlicePort>,
    endpoints: Vec<K8sEndpointSliceEndpoint>,
}

struct RegistryState {
    services: HashMap<String, Service>,
    pods: HashMap<String, Pod>,
    external_names: HashMap<(String, String), String>,
    k8s_services: HashMap<String, K8sServiceRecord>,
    k8s_pods: HashMap<String, K8sPodRecord>,
    k8s_slices: HashMap<String, K8sEndpointSliceRecord>,
    dns_configmaps: HashMap<String, DnsRuntimeConfig>,
    explicit_dns_config: Option<DnsRuntimeConfig>,
    multi_tenancy_isolation: bool,
    strict_namespaces: BTreeSet<String>,
    namespace_labels: HashMap<String, BTreeMap<String, String>>,
    k8s_network_policies: HashMap<String, NetworkPolicy>,
}

/// Lock-free read / atomic-swap endpoint registry fed by zero-polling Watch streams.
pub struct EndpointRegistry {
    snapshot: RwLock<Arc<RegistrySnapshot>>,
    state: RwLock<RegistryState>,
    gen_tx: watch::Sender<u64>,
}

impl EndpointRegistry {
    pub fn new() -> Arc<Self> {
        let (gen_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            snapshot: RwLock::new(Arc::new(RegistrySnapshot::default())),
            state: RwLock::new(RegistryState {
                services: HashMap::new(),
                pods: HashMap::new(),
                external_names: HashMap::new(),
                k8s_services: HashMap::new(),
                k8s_pods: HashMap::new(),
                k8s_slices: HashMap::new(),
                dns_configmaps: HashMap::new(),
                explicit_dns_config: None,
                multi_tenancy_isolation: false,
                strict_namespaces: BTreeSet::new(),
                namespace_labels: HashMap::new(),
                k8s_network_policies: HashMap::new(),
            }),
            gen_tx,
        })
    }

    #[inline]
    pub fn snapshot(&self) -> Arc<RegistrySnapshot> {
        Arc::clone(&self.snapshot.read())
    }

    pub fn subscribe_generation(&self) -> watch::Receiver<u64> {
        self.gen_tx.subscribe()
    }

    pub fn replace_all(&self, services: Vec<(String, Service)>, pods: Vec<(String, Pod)>) {
        let mut st = self.state.write();
        st.services.clear();
        for (k, s) in services {
            st.services.insert(k, s);
        }
        st.pods.clear();
        for (k, p) in pods {
            st.pods.insert(k, p);
        }
        self.rebuild_locked(&st);
    }

    pub fn replace_k8s_all(
        &self,
        k8s_services: Vec<(String, Vec<u8>)>,
        k8s_pods: Vec<(String, Vec<u8>)>,
        k8s_slices: Vec<(String, Vec<u8>)>,
    ) {
        let mut st = self.state.write();
        st.k8s_services.clear();
        for (k, raw) in k8s_services {
            if let Some(rec) = parse_k8s_service(&raw) {
                st.k8s_services.insert(k, rec);
            }
        }
        st.k8s_pods.clear();
        for (k, raw) in k8s_pods {
            if let Some(rec) = parse_k8s_pod(&raw) {
                st.k8s_pods.insert(k, rec);
            }
        }
        st.k8s_slices.clear();
        for (k, raw) in k8s_slices {
            if let Some(rec) = parse_k8s_endpoint_slice(&raw) {
                st.k8s_slices.insert(k, rec);
            }
        }
        self.rebuild_locked(&st);
    }

    pub fn upsert_service(&self, key: String, svc: Service) {
        let mut st = self.state.write();
        st.services.insert(key, svc);
        self.rebuild_locked(&st);
    }

    pub fn remove_service(&self, key: &str) {
        let mut st = self.state.write();
        if st.services.remove(key).is_some() {
            self.rebuild_locked(&st);
        }
    }

    pub fn upsert_external_name(&self, namespace: String, name: String, target: String) {
        let mut st = self.state.write();
        st.external_names.insert((namespace, name), target);
        self.rebuild_locked(&st);
    }

    pub fn remove_external_name(&self, namespace: &str, name: &str) {
        let mut st = self.state.write();
        if st
            .external_names
            .remove(&(namespace.to_string(), name.to_string()))
            .is_some()
        {
            self.rebuild_locked(&st);
        }
    }

    pub fn upsert_pod(&self, key: String, pod: Pod) {
        let mut st = self.state.write();
        st.pods.insert(key, pod);
        self.rebuild_locked(&st);
    }

    pub fn remove_pod(&self, key: &str) {
        let mut st = self.state.write();
        if st.pods.remove(key).is_some() {
            self.rebuild_locked(&st);
        }
    }

    pub fn upsert_k8s_service_json(&self, key: String, raw: &[u8]) {
        if let Some(rec) = parse_k8s_service(raw) {
            let mut st = self.state.write();
            st.k8s_services.insert(key, rec);
            self.rebuild_locked(&st);
        }
    }

    pub fn remove_k8s_service(&self, key: &str) {
        let mut st = self.state.write();
        if st.k8s_services.remove(key).is_some() {
            self.rebuild_locked(&st);
        }
    }

    pub fn upsert_k8s_pod_json(&self, key: String, raw: &[u8]) {
        if let Some(rec) = parse_k8s_pod(raw) {
            let mut st = self.state.write();
            st.k8s_pods.insert(key, rec);
            self.rebuild_locked(&st);
        }
    }

    pub fn remove_k8s_pod(&self, key: &str) {
        let mut st = self.state.write();
        if st.k8s_pods.remove(key).is_some() {
            self.rebuild_locked(&st);
        }
    }

    pub fn upsert_k8s_endpoint_slice_json(&self, key: String, raw: &[u8]) {
        if let Some(rec) = parse_k8s_endpoint_slice(raw) {
            let mut st = self.state.write();
            st.k8s_slices.insert(key, rec);
            self.rebuild_locked(&st);
        }
    }

    pub fn remove_k8s_endpoint_slice(&self, key: &str) {
        let mut st = self.state.write();
        if st.k8s_slices.remove(key).is_some() {
            self.rebuild_locked(&st);
        }
    }

    /// Hot-reloads a DNS ConfigMap (`kube-system/tachyk-dns` or `kube-system/coredns`).
    pub fn upsert_k8s_configmap_json(&self, key: String, raw: &[u8]) {
        if !is_dns_configmap_key(&key) {
            return;
        }
        if let Some(cfg) = DnsRuntimeConfig::from_configmap_json(raw) {
            let mut st = self.state.write();
            st.dns_configmaps.insert(key, cfg);
            self.rebuild_locked(&st);
        }
    }

    /// Removes a previously loaded DNS ConfigMap and falls back to remaining config/defaults.
    pub fn remove_k8s_configmap(&self, key: &str) {
        let mut st = self.state.write();
        if st.dns_configmaps.remove(key).is_some() {
            self.rebuild_locked(&st);
        }
    }

    /// Explicitly sets in-memory DNS runtime configuration (useful for tests and direct wiring).
    pub fn set_dns_config(&self, cfg: DnsRuntimeConfig) {
        let mut st = self.state.write();
        st.explicit_dns_config = Some(cfg);
        self.rebuild_locked(&st);
    }

    /// Returns the active hot-reloaded DNS runtime configuration.
    pub fn dns_config(&self) -> Arc<DnsRuntimeConfig> {
        Arc::clone(&self.snapshot.read().dns_config)
    }

    pub fn set_multi_tenancy_isolation(&self, enabled: bool) {
        let mut st = self.state.write();
        st.multi_tenancy_isolation = enabled;
        self.rebuild_locked(&st);
    }

    pub fn multi_tenancy_isolation(&self) -> bool {
        self.state.read().multi_tenancy_isolation
    }

    pub fn upsert_k8s_namespace_json(&self, name: String, raw: &[u8]) {
        let Ok(obj) = serde_json::from_slice::<Value>(raw) else {
            return;
        };
        let mut labels = BTreeMap::new();
        labels.insert("kubernetes.io/metadata.name".to_string(), name.clone());
        let mut is_strict = false;
        if let Some(md_labels) = obj
            .get("metadata")
            .and_then(|m| m.get("labels"))
            .and_then(Value::as_object)
        {
            for (k, v) in md_labels {
                if let Some(s) = v.as_str() {
                    labels.insert(k.clone(), s.to_string());
                    if k == TENANT_ISOLATION_KEY && s.eq_ignore_ascii_case(TENANT_ISOLATION_STRICT)
                    {
                        is_strict = true;
                    }
                }
            }
        }
        if let Some(md_ann) = obj
            .get("metadata")
            .and_then(|m| m.get("annotations"))
            .and_then(Value::as_object)
            && md_ann
                .get(TENANT_ISOLATION_KEY)
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case(TENANT_ISOLATION_STRICT))
        {
            is_strict = true;
        }
        let mut st = self.state.write();
        st.namespace_labels.insert(name.clone(), labels);
        if is_strict {
            st.strict_namespaces.insert(name);
        } else {
            st.strict_namespaces.remove(&name);
        }
        self.rebuild_locked(&st);
    }

    pub fn remove_k8s_namespace(&self, name: &str) {
        let mut st = self.state.write();
        let changed =
            st.namespace_labels.remove(name).is_some() | st.strict_namespaces.remove(name);
        if changed {
            self.rebuild_locked(&st);
        }
    }

    pub fn upsert_k8s_network_policy_json(&self, key: String, raw: &[u8]) {
        let Ok(obj) = serde_json::from_slice::<Value>(raw) else {
            return;
        };
        if let Some(pol) = parse_k8s_network_policy(&obj) {
            let mut st = self.state.write();
            st.k8s_network_policies.insert(key, pol);
            self.rebuild_locked(&st);
        }
    }

    pub fn remove_k8s_network_policy(&self, key: &str) {
        let mut st = self.state.write();
        if st.k8s_network_policies.remove(key).is_some() {
            self.rebuild_locked(&st);
        }
    }

    fn rebuild_locked(&self, st: &RegistryState) {
        // Carry over active connection counters for existing backend SocketAddrs.
        let prev = self.snapshot.read();
        let mut existing_conns: HashMap<SocketAddr, Arc<AlignedAtomicUsize>> = HashMap::new();
        for se in prev.by_name.values() {
            for ep in &se.endpoints {
                existing_conns.insert(ep.addr, Arc::clone(&ep.active_conns));
            }
        }
        drop(prev);

        let mut by_name: HashMap<(String, String), Arc<ServiceEndpoints>> =
            HashMap::with_capacity(st.services.len() + st.k8s_services.len());
        let mut by_port: HashMap<u16, Arc<ServiceEndpoints>> =
            HashMap::with_capacity(st.services.len() + st.k8s_services.len());
        let mut by_cluster_ip: HashMap<Ipv4Addr, (String, String)> = HashMap::new();
        let mut by_cluster_ip_v6: HashMap<Ipv6Addr, (String, String)> = HashMap::new();
        let mut pod_records: HashMap<Ipv4Addr, PodDnsRecord> = HashMap::new();
        let mut pod_records_v6: HashMap<Ipv6Addr, PodDnsRecord> = HashMap::new();
        let mut by_subdomain: HashMap<(String, String), Vec<PodDnsRecord>> = HashMap::new();
        let mut external_names = st.external_names.clone();

        // 1. Index native Pods for DNS records
        for pod in st.pods.values() {
            if pod.phase != PodPhase::Running {
                continue;
            }
            if let Some(ip_str) = &pod.pod_ip {
                match ip_str.parse::<IpAddr>() {
                    Ok(IpAddr::V4(ipv4)) => {
                        pod_records.insert(
                            ipv4,
                            PodDnsRecord {
                                namespace: pod.namespace.clone(),
                                name: pod.name.clone(),
                                ip: ipv4,
                                ips_v6: Vec::new(),
                                hostname: None,
                                subdomain: None,
                                ready: true,
                                labels: pod.labels.clone(),
                            },
                        );
                    }
                    Ok(IpAddr::V6(ipv6)) => {
                        pod_records_v6.insert(
                            ipv6,
                            PodDnsRecord {
                                namespace: pod.namespace.clone(),
                                name: pod.name.clone(),
                                ip: Ipv4Addr::UNSPECIFIED,
                                ips_v6: vec![ipv6],
                                hostname: None,
                                subdomain: None,
                                ready: true,
                                labels: pod.labels.clone(),
                            },
                        );
                    }
                    Err(_) => {}
                }
            }
        }

        // 2. Index K8s Pods for DNS (overrides native pod metadata with hostname/subdomain/ready)
        for kpod in st.k8s_pods.values() {
            if kpod.phase == "Failed" || kpod.phase == "Succeeded" || kpod.terminating {
                continue;
            }
            if kpod.pod_ip.is_some() || !kpod.pod_ips_v6.is_empty() {
                let rec = PodDnsRecord {
                    namespace: kpod.namespace.clone(),
                    name: kpod.name.clone(),
                    ip: kpod.pod_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
                    ips_v6: kpod.pod_ips_v6.clone(),
                    hostname: kpod.hostname.clone(),
                    subdomain: kpod.subdomain.clone(),
                    ready: kpod.ready,
                    labels: kpod.labels.clone(),
                };
                if let Some(ref sub) = rec.subdomain {
                    by_subdomain
                        .entry((rec.namespace.clone(), sub.clone()))
                        .or_default()
                        .push(rec.clone());
                }
                if let Some(ip) = kpod.pod_ip {
                    pod_records.insert(ip, rec.clone());
                }
                for &ip6 in &kpod.pod_ips_v6 {
                    pod_records_v6.insert(ip6, rec.clone());
                }
            }
        }
        for list in by_subdomain.values_mut() {
            list.sort_by(|a, b| a.name.cmp(&b.name));
        }

        // 3. Build native Services
        for svc in st.services.values() {
            let mut endpoints = Vec::new();
            for (pod_key, pod) in &st.pods {
                if pod.namespace != svc.namespace || pod.phase != PodPhase::Running {
                    continue;
                }
                if !svc.matches_labels(&pod.labels) {
                    continue;
                }
                let Some(ip_str) = &pod.pod_ip else {
                    continue;
                };
                let Ok(ip) = ip_str.parse::<IpAddr>() else {
                    continue;
                };
                let port = pod.pod_port.unwrap_or(svc.target_port);
                let addr = SocketAddr::new(ip, port);
                let active_conns = existing_conns
                    .get(&addr)
                    .cloned()
                    .unwrap_or_else(|| Arc::new(AlignedAtomicUsize::default()));
                endpoints.push(EndpointTarget {
                    addr,
                    pod_key: pod_key.clone(),
                    active_conns,
                });
            }
            endpoints.sort_by(|a, b| a.pod_key.cmp(&b.pod_key));
            let se = Arc::new(ServiceEndpoints::new(svc.clone(), endpoints));
            if !svc.cluster_ip.is_unspecified() {
                by_cluster_ip.insert(svc.cluster_ip, (svc.namespace.clone(), svc.name.clone()));
            }
            by_port.insert(svc.port, Arc::clone(&se));
            by_name.insert((svc.namespace.clone(), svc.name.clone()), se);
        }

        // 4. Group K8s EndpointSlices by (namespace, service_name)
        let mut slices_by_svc: HashMap<(String, String), Vec<&K8sEndpointSliceRecord>> =
            HashMap::new();
        for sl in st.k8s_slices.values() {
            if !sl.service_name.is_empty() {
                slices_by_svc
                    .entry((sl.namespace.clone(), sl.service_name.clone()))
                    .or_default()
                    .push(sl);
            }
        }

        // 5. Build K8s Services (richer metadata: multi-port, NodePort, ExternalName, EndpointSlices)
        for ksvc in st.k8s_services.values() {
            let ns_name = (ksvc.namespace.clone(), ksvc.name.clone());
            if ksvc.svc_type == "ExternalName" {
                if let Some(ref ext) = ksvc.external_name
                    && !ext.is_empty()
                {
                    external_names.insert(ns_name.clone(), ext.clone());
                }
                by_name.remove(&ns_name);
                continue;
            }
            external_names.remove(&ns_name);

            let slices = slices_by_svc.get(&ns_name);
            let mut port_entries: Vec<ServicePortEntry> = Vec::new();
            let mut all_endpoints: Vec<EndpointTarget> = Vec::new();

            let defs: Vec<K8sServicePortDef> = if ksvc.ports.is_empty() {
                vec![K8sServicePortDef {
                    name: String::new(),
                    protocol: "TCP".to_string(),
                    port: 80,
                    target_port_num: Some(80),
                    target_port_name: None,
                    node_port: None,
                }]
            } else {
                ksvc.ports.clone()
            };

            for pdef in &defs {
                let mut port_eps: Vec<EndpointTarget> = Vec::new();

                // Prefer explicit EndpointSlices (supports selectorless services and multi-slice ports)
                if let Some(svc_slices) = slices {
                    for sl in svc_slices {
                        let matched_slice_port = sl.ports.iter().find(|sp| {
                            let proto_match = sp.protocol.eq_ignore_ascii_case(&pdef.protocol);
                            let name_match = if !pdef.name.is_empty() {
                                sp.name == pdef.name
                            } else {
                                sp.name.is_empty() || sl.ports.len() == 1
                            };
                            proto_match && name_match
                        });
                        let Some(sp) = matched_slice_port else {
                            continue;
                        };
                        for ep in &sl.endpoints {
                            if !ep.ready && !ksvc.publish_not_ready_addresses {
                                continue;
                            }
                            let addr = SocketAddr::new(ep.ip, sp.port);
                            let active_conns = existing_conns
                                .get(&addr)
                                .cloned()
                                .unwrap_or_else(|| Arc::new(AlignedAtomicUsize::default()));
                            let label_key = ep
                                .hostname
                                .as_deref()
                                .or(ep.pod_name.as_deref())
                                .map(|h| format!("pods/{}/{h}", ksvc.namespace))
                                .unwrap_or_else(|| format!("pods/{}/{}", ksvc.namespace, ep.ip));
                            port_eps.push(EndpointTarget {
                                addr,
                                pod_key: label_key,
                                active_conns,
                            });
                        }
                    }
                }

                // Fallback to direct K8s pod selector matching if no EndpointSlice matched
                if port_eps.is_empty() && !ksvc.selector.is_empty() {
                    for kpod in st.k8s_pods.values() {
                        if kpod.namespace != ksvc.namespace
                            || kpod.terminating
                            || kpod.phase == "Failed"
                            || kpod.phase == "Succeeded"
                        {
                            continue;
                        }
                        if !kpod.ready && !ksvc.publish_not_ready_addresses {
                            continue;
                        }
                        let matched = ksvc
                            .selector
                            .iter()
                            .all(|(k, v)| kpod.labels.get(k).is_some_and(|pv| pv == v));
                        if !matched {
                            continue;
                        }
                        let resolved_port = if let Some(ref pname) = pdef.target_port_name {
                            match kpod.named_ports.get(pname) {
                                Some(&p) => p,
                                None => continue,
                            }
                        } else {
                            pdef.target_port_num.unwrap_or(pdef.port)
                        };
                        let host_ident = kpod.hostname.as_deref().unwrap_or(&kpod.name);
                        let mut pod_ips: Vec<IpAddr> =
                            Vec::with_capacity(1 + kpod.pod_ips_v6.len());
                        if let Some(ip4) = kpod.pod_ip {
                            pod_ips.push(IpAddr::V4(ip4));
                        }
                        for &ip6 in &kpod.pod_ips_v6 {
                            pod_ips.push(IpAddr::V6(ip6));
                        }
                        for ip in pod_ips {
                            let addr = SocketAddr::new(ip, resolved_port);
                            let active_conns = existing_conns
                                .get(&addr)
                                .cloned()
                                .unwrap_or_else(|| Arc::new(AlignedAtomicUsize::default()));
                            port_eps.push(EndpointTarget {
                                addr,
                                pod_key: format!("pods/{}/{host_ident}", ksvc.namespace),
                                active_conns,
                            });
                        }
                    }
                }

                port_eps.sort_by(|a, b| a.addr.cmp(&b.addr).then(a.pod_key.cmp(&b.pod_key)));
                port_eps.dedup_by(|a, b| a.addr == b.addr);

                if all_endpoints.is_empty() {
                    all_endpoints = port_eps.clone();
                } else {
                    for ep in &port_eps {
                        if !all_endpoints.iter().any(|e| e.addr == ep.addr) {
                            all_endpoints.push(ep.clone());
                        }
                    }
                }

                port_entries.push(ServicePortEntry {
                    name: pdef.name.clone(),
                    protocol: pdef.protocol.clone(),
                    port: pdef.port,
                    target_port: pdef.target_port_num.unwrap_or(pdef.port),
                    node_port: pdef.node_port,
                    endpoints: port_eps,
                });
            }

            let primary = &defs[0];
            let net_svc = Service {
                namespace: ksvc.namespace.clone(),
                name: ksvc.name.clone(),
                cluster_ip: ksvc.cluster_ip,
                port: primary.port,
                target_port: primary.target_port_num.unwrap_or(primary.port),
                selector: ksvc.selector.clone(),
                lb_policy: ksvc.lb_policy,
            };
            let se = Arc::new(ServiceEndpoints::with_ports_dual_stack(
                net_svc,
                ksvc.cluster_ips_v6.clone(),
                ksvc.headless,
                all_endpoints,
                port_entries,
                ksvc.session_affinity_timeout_secs,
                ksvc.publish_not_ready_addresses,
            ));
            if !ksvc.cluster_ip.is_unspecified() {
                by_cluster_ip.insert(ksvc.cluster_ip, ns_name.clone());
            }
            for &ip6 in &ksvc.cluster_ips_v6 {
                by_cluster_ip_v6.insert(ip6, ns_name.clone());
            }
            for pe in &se.ports {
                by_port.entry(pe.port).or_insert_with(|| Arc::clone(&se));
            }
            by_name.insert(ns_name, se);
        }

        let dns_config = Arc::new(resolve_effective_dns_config(st));

        let mut policy_engine =
            NetworkPolicyEngine::new(st.k8s_network_policies.values().cloned().collect())
                .with_multi_tenancy_isolation(st.multi_tenancy_isolation);
        for ns in &st.strict_namespaces {
            policy_engine.set_strict_namespace(ns.clone(), true);
        }

        let new_snap = Arc::new(RegistrySnapshot {
            by_name,
            by_port,
            by_cluster_ip,
            by_cluster_ip_v6,
            pod_records,
            pod_records_v6,
            by_subdomain,
            external_names,
            dns_config,
            multi_tenancy_isolation: st.multi_tenancy_isolation,
            strict_namespaces: st.strict_namespaces.clone(),
            namespace_labels: st.namespace_labels.clone(),
            policy_engine,
        });
        *self.snapshot.write() = new_snap;
        let next_gen = self.gen_tx.borrow().wrapping_add(1);
        let _ = self.gen_tx.send(next_gen);
    }
}

fn parse_k8s_service(raw: &[u8]) -> Option<K8sServiceRecord> {
    let obj: Value = serde_json::from_slice(raw).ok()?;
    let md = obj.get("metadata")?;
    let name = md.get("name")?.as_str()?.to_string();
    let namespace = md
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let spec = obj.get("spec")?;
    let svc_type = spec
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("ClusterIP")
        .to_string();
    let external_name = spec
        .get("externalName")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let explicit_none = spec.get("clusterIP").and_then(Value::as_str) == Some("None");
    let mut cluster_ip = Ipv4Addr::UNSPECIFIED;
    let mut cluster_ips_v6: Vec<Ipv6Addr> = Vec::new();
    if !explicit_none {
        if let Some(s) = spec.get("clusterIP").and_then(Value::as_str) {
            match s.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) => cluster_ip = v4,
                Ok(IpAddr::V6(v6)) => cluster_ips_v6.push(v6),
                Err(_) => {}
            }
        }
        if let Some(arr) = spec.get("clusterIPs").and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    match s.parse::<IpAddr>() {
                        Ok(IpAddr::V4(v4)) if cluster_ip.is_unspecified() => cluster_ip = v4,
                        Ok(IpAddr::V6(v6)) if !cluster_ips_v6.contains(&v6) => {
                            cluster_ips_v6.push(v6);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    let headless = explicit_none || (cluster_ip.is_unspecified() && cluster_ips_v6.is_empty());
    let mut selector = BTreeMap::new();
    if let Some(sel) = spec.get("selector").and_then(Value::as_object) {
        for (k, v) in sel {
            if let Some(vs) = v.as_str() {
                selector.insert(k.clone(), vs.to_string());
            }
        }
    }
    let mut ports = Vec::new();
    if let Some(arr) = spec.get("ports").and_then(Value::as_array) {
        for p in arr {
            let port = p.get("port").and_then(Value::as_u64).unwrap_or(80) as u16;
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let protocol = p
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("TCP")
                .to_ascii_uppercase();
            let (target_port_num, target_port_name) = match p.get("targetPort") {
                Some(Value::Number(n)) => (n.as_u64().map(|v| v as u16), None),
                Some(Value::String(s)) if !s.is_empty() => match s.parse::<u16>() {
                    Ok(n) => (Some(n), None),
                    Err(_) => (None, Some(s.clone())),
                },
                _ => (Some(port), None),
            };
            let node_port = p
                .get("nodePort")
                .and_then(Value::as_u64)
                .filter(|&v| v > 0 && v <= u16::MAX as u64)
                .map(|v| v as u16);
            ports.push(K8sServicePortDef {
                name,
                protocol,
                port,
                target_port_num,
                target_port_name,
                node_port,
            });
        }
    }
    let lb_policy = match spec.get("sessionAffinity").and_then(Value::as_str) {
        Some("ClientIP") => LbPolicy::ClientIp,
        _ => LbPolicy::RoundRobin,
    };
    let session_affinity_timeout_secs = spec
        .get("sessionAffinityConfig")
        .and_then(|c| c.get("clientIP"))
        .and_then(|c| c.get("timeoutSeconds"))
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .map(|v| v.min(u32::MAX as u64) as u32)
        .unwrap_or(10_800);
    let publish_not_ready_addresses = spec
        .get("publishNotReadyAddresses")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Some(K8sServiceRecord {
        namespace,
        name,
        svc_type,
        cluster_ip,
        cluster_ips_v6,
        headless,
        external_name,
        selector,
        ports,
        lb_policy,
        session_affinity_timeout_secs,
        publish_not_ready_addresses,
    })
}

fn parse_k8s_pod(raw: &[u8]) -> Option<K8sPodRecord> {
    let obj: Value = serde_json::from_slice(raw).ok()?;
    let md = obj.get("metadata")?;
    let name = md.get("name")?.as_str()?.to_string();
    let namespace = md
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let terminating = md.get("deletionTimestamp").is_some();
    let mut labels = BTreeMap::new();
    if let Some(lm) = md.get("labels").and_then(Value::as_object) {
        for (k, v) in lm {
            if let Some(vs) = v.as_str() {
                labels.insert(k.clone(), vs.to_string());
            }
        }
    }
    let spec = obj.get("spec");
    let hostname = spec
        .and_then(|s| s.get("hostname"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let subdomain = spec
        .and_then(|s| s.get("subdomain"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let mut named_ports = BTreeMap::new();
    if let Some(containers) = spec
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
    {
        for c in containers {
            if let Some(ports) = c.get("ports").and_then(Value::as_array) {
                for p in ports {
                    if let (Some(pname), Some(cp)) = (
                        p.get("name")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty()),
                        p.get("containerPort").and_then(Value::as_u64),
                    ) {
                        named_ports.insert(pname.to_string(), cp as u16);
                    }
                }
            }
        }
    }
    let status = obj.get("status");
    let phase = status
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        .unwrap_or("Pending")
        .to_string();
    let mut pod_ip: Option<Ipv4Addr> = None;
    let mut pod_ips_v6: Vec<Ipv6Addr> = Vec::new();
    if let Some(s) = status.and_then(|s| s.get("podIP")).and_then(Value::as_str) {
        match s.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => pod_ip = Some(v4),
            Ok(IpAddr::V6(v6)) => pod_ips_v6.push(v6),
            Err(_) => {}
        }
    }
    if let Some(arr) = status
        .and_then(|s| s.get("podIPs"))
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(s) = item.get("ip").and_then(Value::as_str) {
                match s.parse::<IpAddr>() {
                    Ok(IpAddr::V4(v4)) if pod_ip.is_none() => pod_ip = Some(v4),
                    Ok(IpAddr::V6(v6)) if !pod_ips_v6.contains(&v6) => pod_ips_v6.push(v6),
                    _ => {}
                }
            }
        }
    }
    let ready = status
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
        .is_some_and(|conds| {
            conds.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some("Ready")
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        });

    Some(K8sPodRecord {
        namespace,
        name,
        labels,
        pod_ip,
        pod_ips_v6,
        hostname,
        subdomain,
        ready,
        terminating,
        phase,
        named_ports,
    })
}

fn parse_k8s_endpoint_slice(raw: &[u8]) -> Option<K8sEndpointSliceRecord> {
    let obj: Value = serde_json::from_slice(raw).ok()?;
    let md = obj.get("metadata")?;
    let namespace = md
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let service_name = md
        .get("labels")
        .and_then(|l| l.get("kubernetes.io/service-name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if service_name.is_empty() {
        return None;
    }
    let mut ports = Vec::new();
    if let Some(arr) = obj.get("ports").and_then(Value::as_array) {
        for p in arr {
            if let Some(port) = p.get("port").and_then(Value::as_u64) {
                ports.push(K8sEndpointSlicePort {
                    name: p
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    protocol: p
                        .get("protocol")
                        .and_then(Value::as_str)
                        .unwrap_or("TCP")
                        .to_ascii_uppercase(),
                    port: port as u16,
                });
            }
        }
    }
    let mut endpoints = Vec::new();
    if let Some(arr) = obj.get("endpoints").and_then(Value::as_array) {
        for ep in arr {
            let ready = ep
                .get("conditions")
                .and_then(|c| c.get("ready"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let hostname = ep
                .get("hostname")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let pod_name = ep
                .get("targetRef")
                .and_then(|tr| tr.get("name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            if let Some(addrs) = ep.get("addresses").and_then(Value::as_array) {
                for a in addrs {
                    if let Some(ip) = a.as_str().and_then(|s| s.parse::<IpAddr>().ok()) {
                        endpoints.push(K8sEndpointSliceEndpoint {
                            ip,
                            hostname: hostname.clone(),
                            pod_name: pod_name.clone(),
                            ready,
                        });
                    }
                }
            }
        }
    }
    Some(K8sEndpointSliceRecord {
        namespace,
        service_name,
        ports,
        endpoints,
    })
}

/// Runs the zero-polling Watch loop on both native (`services/`, `pods/`) and Kubernetes
/// (`k8s/v1/services/`, `k8s/v1/pods/`, `k8s/discovery.k8s.io/v1/endpointslices/`) prefixes
/// with initial `ListPrefix` reconciliation and automatic Watch-lag resync.
pub async fn run_registry_sync<F>(endpoint: Endpoint, registry: Arc<EndpointRegistry>, shutdown: F)
where
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown);

    'reconnect: loop {
        // Subscribe to all watches BEFORE ListPrefix so zero events can be missed.
        let (svc_cli, pod_cli, k8s_svc_cli, k8s_pod_cli, k8s_es_cli, k8s_cm_cli) = match tokio::try_join!(
            Client::connect(&endpoint),
            Client::connect(&endpoint),
            Client::connect(&endpoint),
            Client::connect(&endpoint),
            Client::connect(&endpoint),
            Client::connect(&endpoint),
        ) {
            Ok(tuple) => tuple,
            Err(_) => {
                tokio::select! {
                    biased;
                    () = &mut shutdown => break 'reconnect,
                    () = tokio::time::sleep(Duration::from_millis(50)) => continue 'reconnect,
                }
            }
        };

        let (
            mut svc_stream,
            mut pod_stream,
            mut k8s_svc_stream,
            mut k8s_pod_stream,
            mut k8s_es_stream,
            mut k8s_cm_stream,
        ) = match tokio::try_join!(
            svc_cli.watch(SERVICES_PREFIX),
            pod_cli.watch(PODS_PREFIX),
            k8s_svc_cli.watch(K8S_SERVICES_PREFIX),
            k8s_pod_cli.watch(K8S_PODS_PREFIX),
            k8s_es_cli.watch(K8S_ENDPOINTSLICES_PREFIX),
            k8s_cm_cli.watch(K8S_DNS_CONFIGMAPS_PREFIX),
        ) {
            Ok(tuple) => tuple,
            Err(_) => {
                tokio::select! {
                    biased;
                    () = &mut shutdown => break 'reconnect,
                    () = tokio::time::sleep(Duration::from_millis(50)) => continue 'reconnect,
                }
            }
        };

        // Full ListPrefix reconciliation (native + K8s)
        if let Ok(mut list_cli) = Client::connect(&endpoint).await {
            if let (Ok(svc_entries), Ok(pod_entries)) = (
                list_cli.list_prefix(SERVICES_PREFIX).await,
                list_cli.list_prefix(PODS_PREFIX).await,
            ) {
                let services = svc_entries
                    .into_iter()
                    .filter_map(|e| {
                        let k = String::from_utf8_lossy(&e.key).into_owned();
                        Service::decode(&e.value).ok().map(|s| (k, s))
                    })
                    .collect();
                let pods = pod_entries
                    .into_iter()
                    .filter_map(|e| {
                        let k = String::from_utf8_lossy(&e.key).into_owned();
                        Pod::decode(&e.value).ok().map(|p| (k, p))
                    })
                    .collect();
                registry.replace_all(services, pods);
            }
            if let (Ok(ks_entries), Ok(kp_entries), Ok(ke_entries)) = (
                list_cli.list_prefix(K8S_SERVICES_PREFIX).await,
                list_cli.list_prefix(K8S_PODS_PREFIX).await,
                list_cli.list_prefix(K8S_ENDPOINTSLICES_PREFIX).await,
            ) {
                let ksvcs = ks_entries
                    .into_iter()
                    .map(|e| {
                        (
                            String::from_utf8_lossy(&e.key).into_owned(),
                            e.value.to_vec(),
                        )
                    })
                    .collect();
                let kpods = kp_entries
                    .into_iter()
                    .map(|e| {
                        (
                            String::from_utf8_lossy(&e.key).into_owned(),
                            e.value.to_vec(),
                        )
                    })
                    .collect();
                let kslices = ke_entries
                    .into_iter()
                    .map(|e| {
                        (
                            String::from_utf8_lossy(&e.key).into_owned(),
                            e.value.to_vec(),
                        )
                    })
                    .collect();
                registry.replace_k8s_all(ksvcs, kpods, kslices);
            }
            if let Ok(cm_entries) = list_cli.list_prefix(K8S_DNS_CONFIGMAPS_PREFIX).await {
                for e in cm_entries {
                    let k = String::from_utf8_lossy(&e.key).into_owned();
                    registry.upsert_k8s_configmap_json(k, &e.value);
                }
            }
        }

        loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break 'reconnect,
                ev = svc_stream.recv() => {
                    match ev {
                        Ok(event) => {
                            let key = String::from_utf8_lossy(&event.key).into_owned();
                            match event.kind {
                                WatchEventKind::Put => {
                                    if let Some(val) = &event.value && let Ok(svc) = Service::decode(val) {
                                        registry.upsert_service(key, svc);
                                    }
                                }
                                WatchEventKind::Delete => registry.remove_service(&key),
                            }
                        }
                        Err(_) => {
                            tokio::select! {
                                biased;
                                () = &mut shutdown => break 'reconnect,
                                () = tokio::time::sleep(Duration::from_millis(15)) => continue 'reconnect,
                            }
                        }
                    }
                }
                ev = pod_stream.recv() => {
                    match ev {
                        Ok(event) => {
                            let key = String::from_utf8_lossy(&event.key).into_owned();
                            match event.kind {
                                WatchEventKind::Put => {
                                    if let Some(val) = &event.value && let Ok(pod) = Pod::decode(val) {
                                        registry.upsert_pod(key, pod);
                                    }
                                }
                                WatchEventKind::Delete => registry.remove_pod(&key),
                            }
                        }
                        Err(_) => {
                            tokio::select! {
                                biased;
                                () = &mut shutdown => break 'reconnect,
                                () = tokio::time::sleep(Duration::from_millis(15)) => continue 'reconnect,
                            }
                        }
                    }
                }
                ev = k8s_svc_stream.recv() => {
                    match ev {
                        Ok(event) => {
                            let key = String::from_utf8_lossy(&event.key).into_owned();
                            match event.kind {
                                WatchEventKind::Put => {
                                    if let Some(val) = &event.value {
                                        registry.upsert_k8s_service_json(key, val);
                                    }
                                }
                                WatchEventKind::Delete => registry.remove_k8s_service(&key),
                            }
                        }
                        Err(_) => {
                            tokio::select! {
                                biased;
                                () = &mut shutdown => break 'reconnect,
                                () = tokio::time::sleep(Duration::from_millis(15)) => continue 'reconnect,
                            }
                        }
                    }
                }
                ev = k8s_pod_stream.recv() => {
                    match ev {
                        Ok(event) => {
                            let key = String::from_utf8_lossy(&event.key).into_owned();
                            match event.kind {
                                WatchEventKind::Put => {
                                    if let Some(val) = &event.value {
                                        registry.upsert_k8s_pod_json(key, val);
                                    }
                                }
                                WatchEventKind::Delete => registry.remove_k8s_pod(&key),
                            }
                        }
                        Err(_) => {
                            tokio::select! {
                                biased;
                                () = &mut shutdown => break 'reconnect,
                                () = tokio::time::sleep(Duration::from_millis(15)) => continue 'reconnect,
                            }
                        }
                    }
                }
                ev = k8s_es_stream.recv() => {
                    match ev {
                        Ok(event) => {
                            let key = String::from_utf8_lossy(&event.key).into_owned();
                            match event.kind {
                                WatchEventKind::Put => {
                                    if let Some(val) = &event.value {
                                        registry.upsert_k8s_endpoint_slice_json(key, val);
                                    }
                                }
                                WatchEventKind::Delete => registry.remove_k8s_endpoint_slice(&key),
                            }
                        }
                        Err(_) => {
                            tokio::select! {
                                biased;
                                () = &mut shutdown => break 'reconnect,
                                () = tokio::time::sleep(Duration::from_millis(15)) => continue 'reconnect,
                            }
                        }
                    }
                }
                ev = k8s_cm_stream.recv() => {
                    match ev {
                        Ok(event) => {
                            let key = String::from_utf8_lossy(&event.key).into_owned();
                            match event.kind {
                                WatchEventKind::Put => {
                                    if let Some(val) = &event.value {
                                        registry.upsert_k8s_configmap_json(key, val);
                                    }
                                }
                                WatchEventKind::Delete => registry.remove_k8s_configmap(&key),
                            }
                        }
                        Err(_) => {
                            tokio::select! {
                                biased;
                                () = &mut shutdown => break 'reconnect,
                                () = tokio::time::sleep(Duration::from_millis(15)) => continue 'reconnect,
                            }
                        }
                    }
                }
            }
        }
    }
}

fn is_dns_configmap_key(key: &str) -> bool {
    key == "k8s/v1/configmaps/kube-system/tachyk-dns"
        || key == "k8s/v1/configmaps/kube-system/coredns"
}

fn resolve_effective_dns_config(st: &RegistryState) -> DnsRuntimeConfig {
    if let Some(ref cfg) = st.explicit_dns_config {
        return cfg.clone();
    }
    if let Some(cfg) = st
        .dns_configmaps
        .get("k8s/v1/configmaps/kube-system/tachyk-dns")
    {
        return cfg.clone();
    }
    if let Some(cfg) = st
        .dns_configmaps
        .get("k8s/v1/configmaps/kube-system/coredns")
    {
        return cfg.clone();
    }
    DnsRuntimeConfig::default()
}

#[inline]
fn fnv1a_ip(ip: IpAddr) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    match ip {
        IpAddr::V4(v4) => {
            for b in v4.octets() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    h as usize
}
