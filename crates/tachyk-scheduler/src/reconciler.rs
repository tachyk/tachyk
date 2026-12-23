use crate::model::{
    DEPLOYMENTS_PREFIX, Deployment, NODES_PREFIX, Node, PODS_PREFIX, Pod, PodPhase, TaintEffect,
    now_ns,
};
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use tachyk_store::{Store, WatchError, WatchEvent, WatchEventKind};

#[derive(Debug, Clone, Default)]
pub struct ReconcilerConfig {
    pub durable: bool,
}

/// Event-driven Deployment Reconciliation Loop.
/// Watches `deployments/`, `pods/`, and `nodes/` (zero polling), scales pods to
/// `desired_replicas`, self-heals deleted/failed pods, and evicts/reschedules pods on NotReady
/// or non-tolerated `NoExecute` nodes.
pub struct DeploymentReconciler {
    store: Arc<Store>,
    config: ReconcilerConfig,
}

impl DeploymentReconciler {
    pub fn new(store: Arc<Store>, config: ReconcilerConfig) -> Self {
        Self { store, config }
    }

    pub async fn run<F>(self, shutdown: F)
    where
        F: Future<Output = ()>,
    {
        let mut watch = self.store.watch(b"".as_slice());
        let mut deployments: HashMap<String, Deployment> = HashMap::new();
        let mut pods: HashMap<String, Pod> = HashMap::new();
        let mut nodes: HashMap<String, Node> = HashMap::new();
        let mut next_seq: u64 = 1;

        resync_all(
            &self.store,
            &mut deployments,
            &mut pods,
            &mut nodes,
            &mut next_seq,
        );
        self.reconcile_all(&deployments, &mut pods, &nodes, &mut next_seq)
            .await;

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break,
                ev_res = watch.recv() => {
                    let mut need_resync = false;
                    let mut relevant = false;

                    let apply = |ev: WatchEvent,
                                 deploys: &mut HashMap<String, Deployment>,
                                 pods_map: &mut HashMap<String, Pod>,
                                 nodes_map: &mut HashMap<String, Node>| -> bool {
                        if ev.key.starts_with(DEPLOYMENTS_PREFIX) {
                            let k = String::from_utf8_lossy(&ev.key).into_owned();
                            match ev.kind {
                                WatchEventKind::Put => {
                                    if let Some(v) = ev.value
                                        && let Ok(d) = Deployment::decode(&v)
                                    {
                                        deploys.insert(k, d);
                                    }
                                }
                                WatchEventKind::Delete => {
                                    deploys.remove(&k);
                                }
                            }
                            return true;
                        }
                        if ev.key.starts_with(PODS_PREFIX) {
                            let k = String::from_utf8_lossy(&ev.key).into_owned();
                            match ev.kind {
                                WatchEventKind::Put => {
                                    if let Some(v) = ev.value
                                        && let Ok(p) = Pod::decode(&v)
                                    {
                                        pods_map.insert(k, p);
                                    }
                                }
                                WatchEventKind::Delete => {
                                    pods_map.remove(&k);
                                }
                            }
                            return true;
                        }
                        if ev.key.starts_with(NODES_PREFIX) {
                            let name = String::from_utf8_lossy(&ev.key[NODES_PREFIX.len()..]).into_owned();
                            match ev.kind {
                                WatchEventKind::Put => {
                                    if let Some(v) = ev.value
                                        && let Ok(n) = Node::decode(&v)
                                    {
                                        nodes_map.insert(n.name.clone(), n);
                                    }
                                }
                                WatchEventKind::Delete => {
                                    nodes_map.remove(&name);
                                }
                            }
                            return true;
                        }
                        false
                    };

                    match ev_res {
                        Ok(ev) => relevant |= apply(ev, &mut deployments, &mut pods, &mut nodes),
                        Err(WatchError::Lagged(_)) => need_resync = true,
                        Err(WatchError::Closed) => break,
                    }

                    if !need_resync {
                        loop {
                            match watch.try_recv() {
                                Ok(Some(ev)) => {
                                    relevant |= apply(ev, &mut deployments, &mut pods, &mut nodes);
                                }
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
                        resync_all(&self.store, &mut deployments, &mut pods, &mut nodes, &mut next_seq);
                        relevant = true;
                    }
                    if relevant {
                        self.reconcile_all(&deployments, &mut pods, &nodes, &mut next_seq)
                            .await;
                    }
                }
            }
        }
    }

    async fn reconcile_all(
        &self,
        deployments: &HashMap<String, Deployment>,
        pods: &mut HashMap<String, Pod>,
        nodes: &HashMap<String, Node>,
        next_seq: &mut u64,
    ) {
        let mut last_rev = 0u64;

        // 1. Evict Failed pods or pods bound to NotReady / missing / NoExecute-tainted nodes
        let mut to_evict = Vec::new();
        for (k, pod) in pods.iter() {
            let owned = pod.owner_deployment.is_some();
            if !owned {
                continue;
            }
            if pod.phase == PodPhase::Failed {
                to_evict.push(k.clone());
                continue;
            }
            if pod.is_bound()
                && let Some(node_name) = &pod.node_name
            {
                let unhealthy = match nodes.get(node_name) {
                    None => true,
                    Some(node) => {
                        !node.ready
                            || node.taints.iter().any(|t| {
                                t.effect == TaintEffect::NoExecute && !pod.tolerates_taint(t)
                            })
                    }
                };
                if unhealthy {
                    to_evict.push(k.clone());
                }
            }
        }

        for k in to_evict {
            pods.remove(&k);
            if let Ok(Some(r)) = self.store.delete(k.as_bytes()) {
                last_rev = last_rev.max(r.revision);
            }
        }

        // 2. Reconcile replica counts for every deployment
        for deploy in deployments.values() {
            let mut owned: Vec<(String, PodPhase)> = pods
                .iter()
                .filter(|(_, p)| {
                    p.namespace == deploy.namespace
                        && p.owner_deployment.as_deref() == Some(deploy.name.as_str())
                })
                .map(|(k, p)| (k.clone(), p.phase))
                .collect();

            let desired = deploy.desired_replicas as usize;
            if owned.len() < desired {
                let to_create = desired - owned.len();
                for _ in 0..to_create {
                    let seq = *next_seq;
                    *next_seq += 1;
                    let pod_name = format!("{}-{seq:06}", deploy.name);
                    let pod = Pod {
                        namespace: deploy.namespace.clone(),
                        name: pod_name,
                        owner_deployment: Some(deploy.name.clone()),
                        cpu_millis: deploy.template.cpu_millis,
                        mem_mib: deploy.template.mem_mib,
                        priority: deploy.template.priority,
                        node_selector: deploy.template.node_selector.clone(),
                        tolerations: deploy.template.tolerations.clone(),
                        phase: PodPhase::Pending,
                        node_name: None,
                        created_at_ns: now_ns(),
                        scheduled_at_ns: 0,
                        ..Pod::default()
                    };
                    let key = pod.key();
                    let encoded = pod.encode();
                    pods.insert(key.clone(), pod);
                    if let Ok(r) = self.store.put(key, encoded) {
                        last_rev = last_rev.max(r.revision);
                    }
                }
            } else if owned.len() > desired {
                // Trim Pending pods first, then highest lexicographical key
                owned.sort_by(|a, b| {
                    let a_pend = u8::from(a.1 == PodPhase::Pending);
                    let b_pend = u8::from(b.1 == PodPhase::Pending);
                    b_pend.cmp(&a_pend).then_with(|| b.0.cmp(&a.0))
                });
                let to_remove = owned.len() - desired;
                for (k, _) in owned.into_iter().take(to_remove) {
                    pods.remove(&k);
                    if let Ok(Some(r)) = self.store.delete(k.as_bytes()) {
                        last_rev = last_rev.max(r.revision);
                    }
                }
            }
        }

        if self.config.durable && last_rev > 0 {
            let _ = self.store.wait_durable(last_rev).await;
        }
    }
}

fn resync_all(
    store: &Store,
    deployments: &mut HashMap<String, Deployment>,
    pods: &mut HashMap<String, Pod>,
    nodes: &mut HashMap<String, Node>,
    next_seq: &mut u64,
) {
    deployments.clear();
    pods.clear();
    nodes.clear();

    for e in store.list_prefix(DEPLOYMENTS_PREFIX) {
        if let Ok(d) = Deployment::decode(&e.value) {
            deployments.insert(d.key(), d);
        }
    }
    for e in store.list_prefix(NODES_PREFIX) {
        if let Ok(n) = Node::decode(&e.value) {
            nodes.insert(n.name.clone(), n);
        }
    }
    for e in store.list_prefix(PODS_PREFIX) {
        if let Ok(p) = Pod::decode(&e.value) {
            if let Some(suffix) = p.name.rsplit('-').next()
                && let Ok(num) = suffix.parse::<u64>()
                && num >= *next_seq
            {
                *next_seq = num + 1;
            }
            pods.insert(p.key(), p);
        }
    }
}
