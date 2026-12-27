use crate::constraints::{PodAffinityTerm, UnsatisfiableAction};
use crate::model::{NODES_PREFIX, Node, PODS_PREFIX, Pod, PodPhase, TaintEffect, now_ns};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use tachyk_store::{Store, WatchError, WatchEvent, WatchEventKind};

const LABEL_PSI_PRESSURE_LEVEL: &str = "tachyk.dev/psi-pressure-level";
const LABEL_PSI_CPU_SOME_AVG10: &str = "tachyk.dev/psi-cpu-some-avg10";
const LABEL_PSI_MEM_SOME_AVG10: &str = "tachyk.dev/psi-mem-some-avg10";
const LABEL_PSI_IO_SOME_AVG10: &str = "tachyk.dev/psi-io-some-avg10";

/// Computes a deterministic scheduling penalty (0..=4000) from node PSI pressure hint labels.
fn psi_pressure_penalty(labels: &std::collections::BTreeMap<String, String>) -> i64 {
    let level_penalty = match labels.get(LABEL_PSI_PRESSURE_LEVEL).map(String::as_str) {
        Some("critical") => 3_500,
        Some("elevated") => 1_500,
        _ => 0,
    };
    let parse_x100 = |k: &str| -> i64 {
        labels
            .get(k)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0)
            .clamp(0, 10_000)
    };
    // Convert hundredths of percent (0..10_000) into a weighted penalty up to 1_500.
    let mem = parse_x100(LABEL_PSI_MEM_SOME_AVG10);
    let cpu = parse_x100(LABEL_PSI_CPU_SOME_AVG10);
    let io = parse_x100(LABEL_PSI_IO_SOME_AVG10);
    let weighted = (mem * 2 + cpu + io) / 4; // 0..10_000
    (level_penalty + (weighted * 1_500) / 10_000).min(4_000)
}

fn pod_tolerates_critical_psi(pod: &Pod) -> bool {
    pod.tolerations.iter().any(|t| {
        t.key == "node.kubernetes.io/memory-pressure" || t.key == "tachyk.dev/psi-critical"
    })
}

#[derive(Debug, Clone, Default)]
pub struct SchedulerConfig {
    /// When true, awaits `store.wait_durable(last_rev).await` after each scheduling batch.
    pub durable_bindings: bool,
}

#[derive(Debug, Clone)]
struct NodeState {
    spec: Node,
    used_cpu_millis: u64,
    used_mem_mib: u64,
    used_extended: HashMap<String, u64>,
    bound_pods: HashSet<String>,
}

impl NodeState {
    fn new(spec: Node) -> Self {
        Self {
            spec,
            used_cpu_millis: 0,
            used_mem_mib: 0,
            used_extended: HashMap::new(),
            bound_pods: HashSet::new(),
        }
    }

    fn reserve(&mut self, pod: &Pod) {
        self.used_cpu_millis += pod.cpu_millis;
        self.used_mem_mib += pod.mem_mib;
        for (res, qty) in &pod.extended_resources {
            *self.used_extended.entry(res.clone()).or_insert(0) += *qty;
        }
    }

    fn release(&mut self, pod: &Pod) {
        self.used_cpu_millis = self.used_cpu_millis.saturating_sub(pod.cpu_millis);
        self.used_mem_mib = self.used_mem_mib.saturating_sub(pod.mem_mib);
        for (res, qty) in &pod.extended_resources {
            if let Some(slot) = self.used_extended.get_mut(res) {
                *slot = slot.saturating_sub(*qty);
            }
        }
    }

    fn fits_node_local(&self, pod: &Pod) -> bool {
        if !self.spec.ready {
            return false;
        }
        if self
            .spec
            .labels
            .get(LABEL_PSI_PRESSURE_LEVEL)
            .is_some_and(|v| v == "critical")
            && !pod_tolerates_critical_psi(pod)
        {
            return false;
        }
        if self.used_cpu_millis.saturating_add(pod.cpu_millis) > self.spec.cpu_allocatable_millis {
            return false;
        }
        if self.used_mem_mib.saturating_add(pod.mem_mib) > self.spec.mem_allocatable_mib {
            return false;
        }
        for (res, &req) in &pod.extended_resources {
            let alloc = self
                .spec
                .extended_allocatable
                .get(res)
                .copied()
                .unwrap_or(0);
            let used = self.used_extended.get(res).copied().unwrap_or(0);
            if used.saturating_add(req) > alloc {
                return false;
            }
        }
        for (k, v) in &pod.node_selector {
            if self.spec.labels.get(k) != Some(v) {
                return false;
            }
        }
        for taint in &self.spec.taints {
            if taint.effect != TaintEffect::PreferNoSchedule && !pod.tolerates_taint(taint) {
                return false;
            }
        }
        if let Some(ref na) = pod.node_affinity
            && !na.matches_required(&self.spec.labels)
        {
            return false;
        }
        true
    }

    fn untolerated_prefer_no_schedule_count(&self, pod: &Pod) -> i64 {
        self.spec
            .taints
            .iter()
            .filter(|t| t.effect == TaintEffect::PreferNoSchedule && !pod.tolerates_taint(t))
            .count() as i64
    }

    /// Least-Allocated / Spread score in range [0, 10_000].
    fn score(&self, pod: &Pod) -> u64 {
        let alloc_cpu = self.spec.cpu_allocatable_millis.max(1) as f64;
        let alloc_mem = self.spec.mem_allocatable_mib.max(1) as f64;
        let rem_cpu = self
            .spec
            .cpu_allocatable_millis
            .saturating_sub(self.used_cpu_millis.saturating_add(pod.cpu_millis))
            as f64;
        let rem_mem =
            self.spec
                .mem_allocatable_mib
                .saturating_sub(self.used_mem_mib.saturating_add(pod.mem_mib)) as f64;
        (((rem_cpu / alloc_cpu) + (rem_mem / alloc_mem)) * 5000.0) as u64
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct PendingItem {
    priority: i32,
    created_at_ns: u64,
    key: String,
}

impl Ord for PendingItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Higher priority first; earlier created_at_ns first; lexicographically smaller key first.
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.created_at_ns.cmp(&self.created_at_ns))
            .then_with(|| other.key.cmp(&self.key))
    }
}

impl PartialOrd for PendingItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct ClusterCache {
    nodes: HashMap<String, NodeState>,
    pods: HashMap<String, Pod>,
    pending_heap: BinaryHeap<PendingItem>,
    unschedulable: HashSet<String>,
}

impl ClusterCache {
    fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            pods: HashMap::new(),
            pending_heap: BinaryHeap::new(),
            unschedulable: HashSet::new(),
        }
    }

    fn rebuild_from_store(&mut self, store: &Store) {
        self.nodes.clear();
        self.pods.clear();
        self.pending_heap.clear();
        self.unschedulable.clear();

        for entry in store.list_prefix(NODES_PREFIX) {
            if let Ok(node) = Node::decode(&entry.value) {
                self.nodes.insert(node.name.clone(), NodeState::new(node));
            }
        }

        for entry in store.list_prefix(PODS_PREFIX) {
            if let Ok(pod) = Pod::decode(&entry.value) {
                let key = pod.key();
                if pod.is_bound()
                    && let Some(node_name) = &pod.node_name
                    && let Some(ns) = self.nodes.get_mut(node_name)
                    && ns.bound_pods.insert(key.clone())
                {
                    ns.reserve(&pod);
                } else if pod.phase == PodPhase::Pending {
                    self.pending_heap.push(PendingItem {
                        priority: pod.priority,
                        created_at_ns: pod.created_at_ns,
                        key: key.clone(),
                    });
                }
                self.pods.insert(key, pod);
            }
        }
    }

    fn wake_unschedulable(&mut self) {
        for key in self.unschedulable.drain() {
            if let Some(pod) = self.pods.get(&key)
                && pod.phase == PodPhase::Pending
            {
                self.pending_heap.push(PendingItem {
                    priority: pod.priority,
                    created_at_ns: pod.created_at_ns,
                    key,
                });
            }
        }
    }

    fn release_pod_from_node(&mut self, key: &str, prev: &Pod) -> bool {
        if prev.is_bound()
            && let Some(old_node) = &prev.node_name
            && let Some(ns) = self.nodes.get_mut(old_node)
            && ns.bound_pods.remove(key)
        {
            ns.release(prev);
            return true;
        }
        false
    }

    fn apply_event(&mut self, ev: WatchEvent) {
        if ev.key.starts_with(NODES_PREFIX) {
            let name = String::from_utf8_lossy(&ev.key[NODES_PREFIX.len()..]).into_owned();
            match ev.kind {
                WatchEventKind::Put => {
                    if let Some(val) = ev.value
                        && let Ok(node) = Node::decode(&val)
                    {
                        if let Some(existing) = self.nodes.get_mut(&node.name) {
                            existing.spec = node;
                        } else {
                            self.nodes.insert(node.name.clone(), NodeState::new(node));
                        }
                        self.wake_unschedulable();
                    }
                }
                WatchEventKind::Delete => {
                    self.nodes.remove(&name);
                }
            }
            return;
        }

        if ev.key.starts_with(PODS_PREFIX) {
            let key = String::from_utf8_lossy(&ev.key).into_owned();
            match ev.kind {
                WatchEventKind::Put => {
                    if let Some(val) = ev.value
                        && let Ok(pod) = Pod::decode(&val)
                    {
                        let mut freed = false;
                        if let Some(prev) = self.pods.get(&key).cloned() {
                            let same_binding = prev.is_bound()
                                && pod.is_bound()
                                && prev.node_name == pod.node_name
                                && prev.cpu_millis == pod.cpu_millis
                                && prev.mem_mib == pod.mem_mib
                                && prev.extended_resources == pod.extended_resources;
                            if !same_binding {
                                freed = self.release_pod_from_node(&key, &prev);
                            }
                        }

                        if pod.is_bound()
                            && let Some(node_name) = &pod.node_name
                            && let Some(ns) = self.nodes.get_mut(node_name)
                            && ns.bound_pods.insert(key.clone())
                        {
                            ns.reserve(&pod);
                        } else if pod.phase == PodPhase::Pending {
                            self.unschedulable.remove(&key);
                            self.pending_heap.push(PendingItem {
                                priority: pod.priority,
                                created_at_ns: pod.created_at_ns,
                                key: key.clone(),
                            });
                        }

                        self.pods.insert(key, pod);
                        if freed {
                            self.wake_unschedulable();
                        }
                    }
                }
                WatchEventKind::Delete => {
                    self.unschedulable.remove(&key);
                    if let Some(prev) = self.pods.remove(&key)
                        && self.release_pod_from_node(&key, &prev)
                    {
                        self.wake_unschedulable();
                    }
                }
            }
        }
    }

    fn has_matching_pod_in_topology(&self, candidate: &NodeState, term: &PodAffinityTerm) -> bool {
        let Some(cand_domain) = candidate.spec.labels.get(&term.topology_key) else {
            return false;
        };
        for other in self.pods.values() {
            if !other.is_bound() || !term.matches_pod_labels(&other.labels) {
                continue;
            }
            if let Some(other_node_name) = &other.node_name
                && let Some(other_ns) = self.nodes.get(other_node_name)
                && other_ns.spec.labels.get(&term.topology_key) == Some(cand_domain)
            {
                return true;
            }
        }
        false
    }

    fn topology_domain_counts(
        &self,
        topology_key: &str,
        label_selector: &std::collections::BTreeMap<String, String>,
    ) -> HashMap<String, u32> {
        let mut counts: HashMap<String, u32> = HashMap::new();
        for ns in self.nodes.values() {
            if ns.spec.ready
                && let Some(dom) = ns.spec.labels.get(topology_key)
            {
                counts.entry(dom.clone()).or_insert(0);
            }
        }
        for p in self.pods.values() {
            if !p.is_bound() {
                continue;
            }
            if !label_selector
                .iter()
                .all(|(k, v)| p.labels.get(k) == Some(v))
            {
                continue;
            }
            if let Some(nn) = &p.node_name
                && let Some(ns) = self.nodes.get(nn)
                && let Some(dom) = ns.spec.labels.get(topology_key)
            {
                *counts.entry(dom.clone()).or_insert(0) += 1;
            }
        }
        counts
    }

    fn fits_cluster_constraints(&self, candidate: &NodeState, pod: &Pod) -> bool {
        if !candidate.fits_node_local(pod) {
            return false;
        }
        if let Some(ref pa) = pod.pod_affinity {
            for term in &pa.required {
                if !self.has_matching_pod_in_topology(candidate, term) {
                    return false;
                }
            }
        }
        if let Some(ref paa) = pod.pod_anti_affinity {
            for term in &paa.required {
                if self.has_matching_pod_in_topology(candidate, term) {
                    return false;
                }
            }
        }
        for tsc in &pod.topology_spread_constraints {
            if tsc.when_unsatisfiable != UnsatisfiableAction::DoNotSchedule {
                continue;
            }
            let Some(cand_dom) = candidate.spec.labels.get(&tsc.topology_key) else {
                return false;
            };
            let counts = self.topology_domain_counts(&tsc.topology_key, &tsc.label_selector);
            let min_count = counts.values().copied().min().unwrap_or(0);
            let cand_count = counts.get(cand_dom).copied().unwrap_or(0);
            if cand_count.saturating_add(1).saturating_sub(min_count) > tsc.max_skew {
                return false;
            }
        }
        true
    }

    fn score_candidate(&self, candidate: &NodeState, pod: &Pod) -> i64 {
        let mut sc = candidate.score(pod) as i64;
        // Soft penalty for untolerated PreferNoSchedule taints.
        sc -= candidate.untolerated_prefer_no_schedule_count(pod) * 2_000;
        // Soft penalty for sustained Linux PSI pressure hints.
        sc -= psi_pressure_penalty(&candidate.spec.labels);
        // Preferred node affinity bonus.
        if let Some(ref na) = pod.node_affinity {
            sc += na.preferred_score(&candidate.spec.labels) * 25;
        }
        // Preferred pod affinity bonus.
        if let Some(ref pa) = pod.pod_affinity {
            for wt in &pa.preferred {
                if self.has_matching_pod_in_topology(candidate, &wt.term) {
                    sc += i64::from(wt.weight.clamp(1, 100)) * 25;
                }
            }
        }
        // Preferred pod anti-affinity penalty.
        if let Some(ref paa) = pod.pod_anti_affinity {
            for wt in &paa.preferred {
                if self.has_matching_pod_in_topology(candidate, &wt.term) {
                    sc -= i64::from(wt.weight.clamp(1, 100)) * 25;
                }
            }
        }
        // Topology spread balance bonus (favor domains with fewer matching pods).
        for tsc in &pod.topology_spread_constraints {
            if let Some(cand_dom) = candidate.spec.labels.get(&tsc.topology_key) {
                let counts = self.topology_domain_counts(&tsc.topology_key, &tsc.label_selector);
                let max_count = counts.values().copied().max().unwrap_or(0);
                let cand_count = counts.get(cand_dom).copied().unwrap_or(0);
                sc += i64::from(max_count.saturating_sub(cand_count)) * 500;
            }
        }
        sc
    }

    fn select_best_node(&self, pod: &Pod) -> Option<String> {
        let mut best: Option<(i64, &str)> = None;
        for ns in self.nodes.values() {
            if !self.fits_cluster_constraints(ns, pod) {
                continue;
            }
            let sc = self.score_candidate(ns, pod);
            let name = ns.spec.name.as_str();
            let better = match best {
                None => true,
                Some((best_sc, best_name)) => sc > best_sc || (sc == best_sc && name < best_name),
            };
            if better {
                best = Some((sc, name));
            }
        }
        best.map(|(_, name)| name.to_owned())
    }
}

/// Event-driven, 100% in-memory scheduler with zero polling and strict zero-overcommit accounting.
pub struct Scheduler {
    store: Arc<Store>,
    config: SchedulerConfig,
}

impl Scheduler {
    pub fn new(store: Arc<Store>, config: SchedulerConfig) -> Self {
        Self { store, config }
    }

    pub async fn run<F>(self, shutdown: F)
    where
        F: Future<Output = ()>,
    {
        // Subscribe BEFORE initial snapshot load so zero events are missed.
        let mut watch = self.store.watch(b"".as_slice());
        let mut cache = ClusterCache::new();
        cache.rebuild_from_store(&self.store);
        self.schedule_pending(&mut cache).await;

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break,
                ev_res = watch.recv() => {
                    let mut need_resync = false;
                    match ev_res {
                        Ok(ev) => cache.apply_event(ev),
                        Err(WatchError::Lagged(_)) => need_resync = true,
                        Err(WatchError::Closed) => break,
                    }

                    // Drain any burst events already queued before scheduling.
                    if !need_resync {
                        loop {
                            match watch.try_recv() {
                                Ok(Some(ev)) => cache.apply_event(ev),
                                Ok(None) => break,
                                Err(WatchError::Lagged(_)) => {
                                    need_resync = true;
                                    break;
                                }
                                Err(WatchError::Closed) => return,
                            }
                        }
                    }

                    if need_resync {
                        cache.rebuild_from_store(&self.store);
                    }
                    self.schedule_pending(&mut cache).await;
                }
            }
        }
    }

    async fn schedule_pending(&self, cache: &mut ClusterCache) {
        let mut last_rev = 0u64;

        while let Some(item) = cache.pending_heap.pop() {
            let Some(mut pod) = cache.pods.get(&item.key).cloned() else {
                continue;
            };
            if pod.phase != PodPhase::Pending {
                continue;
            }

            if let Some(node_name) = cache.select_best_node(&pod) {
                // Immediately reserve CPU/memory in RAM before writing binding to store.
                if let Some(ns) = cache.nodes.get_mut(&node_name)
                    && ns.bound_pods.insert(item.key.clone())
                {
                    ns.reserve(&pod);
                }

                pod.phase = PodPhase::Scheduled;
                pod.node_name = Some(node_name);
                pod.scheduled_at_ns = now_ns();
                let encoded = pod.encode();
                cache.pods.insert(item.key.clone(), pod);

                if let Ok(receipt) = self.store.put(item.key, encoded) {
                    last_rev = last_rev.max(receipt.revision);
                }
            } else {
                cache.unschedulable.insert(item.key);
            }
        }

        if self.config.durable_bindings && last_rev > 0 {
            let _ = self.store.wait_durable(last_rev).await;
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ClusterUsageSummary {
    pub node_count: usize,
    pub scheduled_pods: usize,
    pub pending_pods: usize,
    pub total_used_cpu_millis: u64,
    pub total_used_mem_mib: u64,
}

/// Independent invariant verifier: inspects the live `tachyk-store` directly and asserts
/// 0 CPU overcommits, 0 memory overcommits, and 0 double-bindings across all nodes.
pub fn verify_no_overcommit(store: &Store) -> Result<ClusterUsageSummary, String> {
    let mut nodes: HashMap<String, (Node, u64, u64)> = HashMap::new();
    for entry in store.list_prefix(NODES_PREFIX) {
        let node = Node::decode(&entry.value).map_err(|e| format!("decode node: {e}"))?;
        nodes.insert(node.name.clone(), (node, 0, 0));
    }

    let mut summary = ClusterUsageSummary {
        node_count: nodes.len(),
        ..ClusterUsageSummary::default()
    };
    let mut seen_pods: HashSet<String> = HashSet::new();

    for entry in store.list_prefix(PODS_PREFIX) {
        let pod = Pod::decode(&entry.value).map_err(|e| format!("decode pod: {e}"))?;
        let key = pod.key();
        if !seen_pods.insert(key.clone()) {
            return Err(format!("duplicate pod detected: {key}"));
        }
        if pod.is_bound() {
            let node_name = pod
                .node_name
                .as_ref()
                .ok_or_else(|| format!("bound pod {key} missing node_name"))?;
            let (node, used_cpu, used_mem) = nodes
                .get_mut(node_name)
                .ok_or_else(|| format!("pod {key} bound to unknown node {node_name}"))?;
            *used_cpu += pod.cpu_millis;
            *used_mem += pod.mem_mib;
            if *used_cpu > node.cpu_allocatable_millis {
                return Err(format!(
                    "CPU overcommit on node {}: used {} > allocatable {}",
                    node.name, *used_cpu, node.cpu_allocatable_millis
                ));
            }
            if *used_mem > node.mem_allocatable_mib {
                return Err(format!(
                    "Memory overcommit on node {}: used {} > allocatable {}",
                    node.name, *used_mem, node.mem_allocatable_mib
                ));
            }
            summary.scheduled_pods += 1;
            summary.total_used_cpu_millis += pod.cpu_millis;
            summary.total_used_mem_mib += pod.mem_mib;
        } else if pod.phase == PodPhase::Pending {
            summary.pending_pods += 1;
        }
    }

    Ok(summary)
}

#[cfg(test)]
mod psi_scheduling_tests {
    use super::*;
    use crate::model::{Node, Pod, Toleration};
    use std::collections::BTreeMap;

    fn mk_node(name: &str, labels: BTreeMap<String, String>) -> Node {
        Node {
            name: name.to_string(),
            cpu_capacity_millis: 4000,
            mem_capacity_mib: 8192,
            cpu_allocatable_millis: 4000,
            mem_allocatable_mib: 8192,
            labels,
            ready: true,
            ..Default::default()
        }
    }

    fn mk_pod(name: &str) -> Pod {
        Pod {
            namespace: "default".into(),
            name: name.into(),
            cpu_millis: 500,
            mem_mib: 512,
            phase: PodPhase::Pending,
            ..Default::default()
        }
    }

    #[test]
    fn scheduler_prefers_low_psi_node_and_avoids_critical_psi_node() {
        let mut cache = ClusterCache::new();
        let mut stressed_labels = BTreeMap::new();
        stressed_labels.insert(LABEL_PSI_PRESSURE_LEVEL.into(), "elevated".into());
        stressed_labels.insert(LABEL_PSI_MEM_SOME_AVG10.into(), "3000".into());

        let mut crit_labels = BTreeMap::new();
        crit_labels.insert(LABEL_PSI_PRESSURE_LEVEL.into(), "critical".into());
        crit_labels.insert(LABEL_PSI_MEM_SOME_AVG10.into(), "6000".into());

        cache.nodes.insert(
            "node-a-stressed".into(),
            NodeState::new(mk_node("node-a-stressed", stressed_labels)),
        );
        cache.nodes.insert(
            "node-b-healthy".into(),
            NodeState::new(mk_node("node-b-healthy", BTreeMap::new())),
        );
        cache.nodes.insert(
            "node-c-critical".into(),
            NodeState::new(mk_node("node-c-critical", crit_labels)),
        );

        let pod = mk_pod("web");
        // Must pick healthy node over elevated-PSI node, and never pick critical node.
        assert_eq!(
            cache.select_best_node(&pod).as_deref(),
            Some("node-b-healthy")
        );

        // If only critical node remains, untolerated pod cannot schedule; tolerated pod can.
        cache.nodes.remove("node-a-stressed");
        cache.nodes.remove("node-b-healthy");
        assert_eq!(cache.select_best_node(&pod), None);

        let mut tolerated_pod = mk_pod("critical-daemon");
        tolerated_pod.tolerations.push(Toleration {
            key: "tachyk.dev/psi-critical".into(),
            value: None,
            effect: None,
        });
        assert_eq!(
            cache.select_best_node(&tolerated_pod).as_deref(),
            Some("node-c-critical")
        );
    }
}
