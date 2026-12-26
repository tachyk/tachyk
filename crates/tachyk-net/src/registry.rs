use crate::model::{AlignedAtomicUsize, EndpointTarget, LbPolicy, SERVICES_PREFIX, Service};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::{Client, Endpoint};
use tachyk_scheduler::{PODS_PREFIX, Pod, PodPhase};
use tachyk_store::WatchEventKind;
use tokio::sync::watch;

#[derive(Debug)]
pub struct ServiceEndpoints {
    pub service: Service,
    pub endpoints: Vec<EndpointTarget>,
    rr_index: AlignedAtomicUsize,
}

impl ServiceEndpoints {
    pub fn new(service: Service, endpoints: Vec<EndpointTarget>) -> Self {
        Self {
            service,
            endpoints,
            rr_index: AlignedAtomicUsize::default(),
        }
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
    pub external_names: HashMap<(String, String), String>,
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
}

struct RegistryState {
    services: HashMap<String, Service>,
    pods: HashMap<String, Pod>,
    external_names: HashMap<(String, String), String>,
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

    fn rebuild_locked(&self, st: &RegistryState) {
        let prev = self.snapshot();
        let mut by_name = HashMap::with_capacity(st.services.len());
        let mut by_port = HashMap::with_capacity(st.services.len());

        for svc in st.services.values() {
            // Preserve active_conns counters for unchanged endpoints so LeastConn stays accurate across swaps
            let prev_conns: HashMap<(String, SocketAddr), Arc<AlignedAtomicUsize>> = prev
                .get_service(&svc.namespace, &svc.name)
                .map(|se| {
                    se.endpoints
                        .iter()
                        .map(|e| ((e.pod_key.clone(), e.addr), Arc::clone(&e.active_conns)))
                        .collect()
                })
                .unwrap_or_default();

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
                let target_port = pod.pod_port.unwrap_or(svc.target_port);
                let addr = SocketAddr::new(ip, target_port);
                let active_conns = prev_conns
                    .get(&(pod_key.clone(), addr))
                    .cloned()
                    .unwrap_or_else(|| Arc::new(AlignedAtomicUsize::default()));
                endpoints.push(EndpointTarget {
                    addr,
                    pod_key: pod_key.clone(),
                    active_conns,
                });
            }
            // Deterministic endpoint ordering for clean RoundRobin & reproducible tests
            endpoints.sort_by(|a, b| a.pod_key.cmp(&b.pod_key));
            let se = Arc::new(ServiceEndpoints::new(svc.clone(), endpoints));
            by_port.insert(svc.port, Arc::clone(&se));
            by_name.insert((svc.namespace.clone(), svc.name.clone()), se);
        }

        let new_snap = Arc::new(RegistrySnapshot {
            by_name,
            by_port,
            external_names: st.external_names.clone(),
        });
        *self.snapshot.write() = new_snap;
        let next_gen = self.gen_tx.borrow().wrapping_add(1);
        let _ = self.gen_tx.send(next_gen);
    }
}

/// Runs the zero-polling Watch loop on `services/` and `pods/` with initial `ListPrefix`
/// reconciliation and automatic Watch-lag resync.
pub async fn run_registry_sync<F>(endpoint: Endpoint, registry: Arc<EndpointRegistry>, shutdown: F)
where
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown);

    'reconnect: loop {
        // Subscribe to BOTH watches BEFORE ListPrefix so zero events can be missed.
        let (svc_cli, pod_cli) =
            match tokio::try_join!(Client::connect(&endpoint), Client::connect(&endpoint),) {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break 'reconnect,
                        () = tokio::time::sleep(Duration::from_millis(50)) => continue 'reconnect,
                    }
                }
            };

        let (mut svc_stream, mut pod_stream) =
            match tokio::try_join!(svc_cli.watch(SERVICES_PREFIX), pod_cli.watch(PODS_PREFIX),) {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break 'reconnect,
                        () = tokio::time::sleep(Duration::from_millis(50)) => continue 'reconnect,
                    }
                }
            };

        // Full ListPrefix reconciliation
        if let Ok(mut list_cli) = Client::connect(&endpoint).await
            && let (Ok(svc_entries), Ok(pod_entries)) = (
                list_cli.list_prefix(SERVICES_PREFIX).await,
                list_cli.list_prefix(PODS_PREFIX).await,
            )
        {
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
            }
        }
    }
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
