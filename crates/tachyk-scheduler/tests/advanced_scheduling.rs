use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tachyk_scheduler::{
    MatchExpression, Node, NodeAffinity, NodeSelectorTerm, Pod, PodAffinity, PodAffinityTerm,
    PodAntiAffinity, PodPhase, PreferredSchedulingTerm, Scheduler, SchedulerConfig,
    SelectorOperator, Taint, TaintEffect, Toleration, TopologySpreadConstraint,
    UnsatisfiableAction, node_key, now_ns,
};
use tachyk_store::{Store, StoreConfig};

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn ext_res(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
    pairs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect()
}

fn make_node(
    name: &str,
    node_labels: &[(&str, &str)],
    taints: Vec<Taint>,
    gpus: &[(&str, u64)],
) -> Node {
    Node {
        name: name.to_string(),
        cpu_capacity_millis: 8_000,
        mem_capacity_mib: 16_384,
        cpu_allocatable_millis: 8_000,
        mem_allocatable_mib: 16_384,
        labels: labels(node_labels),
        taints,
        ready: true,
        extended_allocatable: ext_res(gpus),
    }
}

async fn wait_scheduled(store: &Store, key: &str) -> Pod {
    for _ in 0..80 {
        if let Some(e) = store.get(key.as_bytes())
            && let Ok(p) = Pod::decode(&e.value)
            && p.phase == PodPhase::Scheduled
        {
            return p;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("pod {key} was not scheduled in time");
}

#[tokio::test]
async fn scheduler_enforces_node_affinity_taints_and_gpu_extended_resources() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());

    // Node A: CPU-only in zone-a, PreferNoSchedule taint
    let n_a = make_node(
        "node-a",
        &[("topology.kubernetes.io/zone", "zone-a"), ("tier", "cpu")],
        vec![Taint {
            key: "spot".to_string(),
            value: "true".to_string(),
            effect: TaintEffect::PreferNoSchedule,
        }],
        &[],
    );
    // Node B: 2 NVIDIA GPUs in zone-b, NoSchedule taint for gpu=nvidia
    let n_b = make_node(
        "node-b",
        &[("topology.kubernetes.io/zone", "zone-b"), ("tier", "gpu")],
        vec![Taint {
            key: "gpu".to_string(),
            value: "nvidia".to_string(),
            effect: TaintEffect::NoSchedule,
        }],
        &[("nvidia.com/gpu", 2)],
    );
    // Node C: CPU-only in zone-b, no taints
    let n_c = make_node(
        "node-c",
        &[("topology.kubernetes.io/zone", "zone-b"), ("tier", "cpu")],
        vec![],
        &[],
    );

    for n in [&n_a, &n_b, &n_c] {
        store.put(node_key(&n.name), n.encode()).unwrap();
    }

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let sched = Scheduler::new(Arc::clone(&store), SchedulerConfig::default());
    let task = tokio::spawn(async move {
        sched
            .run(async {
                let _ = rx.await;
            })
            .await;
    });

    // 1. GPU pod with toleration and required nodeAffinity -> must land on node-b
    let gpu_pod = Pod {
        namespace: "ml".to_string(),
        name: "trainer-1".to_string(),
        cpu_millis: 1000,
        mem_mib: 1024,
        created_at_ns: now_ns(),
        tolerations: vec![Toleration {
            key: "gpu".to_string(),
            value: Some("nvidia".to_string()),
            effect: Some(TaintEffect::NoSchedule),
        }],
        extended_resources: ext_res(&[("nvidia.com/gpu", 2)]),
        node_affinity: Some(NodeAffinity {
            required: vec![NodeSelectorTerm {
                match_expressions: vec![MatchExpression {
                    key: "tier".to_string(),
                    operator: SelectorOperator::In,
                    values: vec!["gpu".to_string()],
                }],
            }],
            preferred: vec![],
        }),
        ..Default::default()
    };
    store.put(gpu_pod.key(), gpu_pod.encode()).unwrap();
    let placed_gpu = wait_scheduled(&store, &gpu_pod.key()).await;
    assert_eq!(placed_gpu.node_name.as_deref(), Some("node-b"));

    // 2. Second GPU pod requesting 1 nvidia.com/gpu -> must remain Pending (2/2 GPUs used)
    let gpu_pod_2 = Pod {
        namespace: "ml".to_string(),
        name: "trainer-2".to_string(),
        cpu_millis: 500,
        mem_mib: 512,
        created_at_ns: now_ns(),
        tolerations: vec![Toleration {
            key: "gpu".to_string(),
            value: Some("nvidia".to_string()),
            effect: Some(TaintEffect::NoSchedule),
        }],
        extended_resources: ext_res(&[("nvidia.com/gpu", 1)]),
        ..Default::default()
    };
    store.put(gpu_pod_2.key(), gpu_pod_2.encode()).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let p2 = Pod::decode(&store.get(gpu_pod_2.key().as_bytes()).unwrap().value).unwrap();
    assert_eq!(p2.phase, PodPhase::Pending);

    // 3. Regular pod without tolerating PreferNoSchedule -> prefers node-c over node-a
    let web_pod = Pod {
        namespace: "default".to_string(),
        name: "web-1".to_string(),
        cpu_millis: 500,
        mem_mib: 512,
        created_at_ns: now_ns(),
        node_affinity: Some(NodeAffinity {
            required: vec![],
            preferred: vec![PreferredSchedulingTerm {
                weight: 50,
                preference: NodeSelectorTerm {
                    match_expressions: vec![MatchExpression {
                        key: "topology.kubernetes.io/zone".to_string(),
                        operator: SelectorOperator::In,
                        values: vec!["zone-b".to_string()],
                    }],
                },
            }],
        }),
        ..Default::default()
    };
    store.put(web_pod.key(), web_pod.encode()).unwrap();
    let placed_web = wait_scheduled(&store, &web_pod.key()).await;
    assert_eq!(placed_web.node_name.as_deref(), Some("node-c"));

    let _ = tx.send(());
    let _ = task.await;
}

#[tokio::test]
async fn scheduler_enforces_pod_affinity_anti_affinity_and_topology_spread() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());

    let n1 = make_node("z1-node", &[("zone", "z1")], vec![], &[]);
    let n2 = make_node("z2-node", &[("zone", "z2")], vec![], &[]);
    store.put(node_key(&n1.name), n1.encode()).unwrap();
    store.put(node_key(&n2.name), n2.encode()).unwrap();

    // Pre-place cache pod in z1
    let cache_pod = Pod {
        namespace: "prod".to_string(),
        name: "redis-1".to_string(),
        cpu_millis: 500,
        mem_mib: 256,
        labels: labels(&[("app", "redis")]),
        phase: PodPhase::Running,
        node_name: Some("z1-node".to_string()),
        ..Default::default()
    };
    store.put(cache_pod.key(), cache_pod.encode()).unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let sched = Scheduler::new(Arc::clone(&store), SchedulerConfig::default());
    let task = tokio::spawn(async move {
        sched
            .run(async {
                let _ = rx.await;
            })
            .await;
    });

    // 1. Pod with required podAffinity to app=redis on topologyKey=zone -> must land on z1-node
    let app_near_redis = Pod {
        namespace: "prod".to_string(),
        name: "api-1".to_string(),
        cpu_millis: 500,
        mem_mib: 256,
        labels: labels(&[("app", "api")]),
        created_at_ns: now_ns(),
        pod_affinity: Some(PodAffinity {
            required: vec![PodAffinityTerm {
                label_selector: labels(&[("app", "redis")]),
                match_expressions: vec![],
                topology_key: "zone".to_string(),
            }],
            preferred: vec![],
        }),
        ..Default::default()
    };
    store
        .put(app_near_redis.key(), app_near_redis.encode())
        .unwrap();
    let placed_api1 = wait_scheduled(&store, &app_near_redis.key()).await;
    assert_eq!(placed_api1.node_name.as_deref(), Some("z1-node"));

    // 2. Pod with required podAntiAffinity against app=api on topologyKey=zone -> must land on z2-node
    let app_spread = Pod {
        namespace: "prod".to_string(),
        name: "api-2".to_string(),
        cpu_millis: 500,
        mem_mib: 256,
        labels: labels(&[("app", "api")]),
        created_at_ns: now_ns(),
        pod_anti_affinity: Some(PodAntiAffinity {
            required: vec![PodAffinityTerm {
                label_selector: labels(&[("app", "api")]),
                match_expressions: vec![],
                topology_key: "zone".to_string(),
            }],
            preferred: vec![],
        }),
        ..Default::default()
    };
    store.put(app_spread.key(), app_spread.encode()).unwrap();
    let placed_api2 = wait_scheduled(&store, &app_spread.key()).await;
    assert_eq!(placed_api2.node_name.as_deref(), Some("z2-node"));

    // 3. TopologySpreadConstraint (maxSkew=1, topologyKey=zone, DoNotSchedule) spreads 2 workers 1 per zone
    let mut placed_zones = Vec::new();
    for i in 1..=2 {
        let w = Pod {
            namespace: "prod".to_string(),
            name: format!("worker-{i}"),
            cpu_millis: 500,
            mem_mib: 256,
            labels: labels(&[("app", "worker")]),
            created_at_ns: now_ns() + i,
            topology_spread_constraints: vec![TopologySpreadConstraint {
                max_skew: 1,
                topology_key: "zone".to_string(),
                when_unsatisfiable: UnsatisfiableAction::DoNotSchedule,
                label_selector: labels(&[("app", "worker")]),
            }],
            ..Default::default()
        };
        store.put(w.key(), w.encode()).unwrap();
        let placed = wait_scheduled(&store, &w.key()).await;
        placed_zones.push(placed.node_name.unwrap());
    }
    placed_zones.sort();
    assert_eq!(placed_zones, vec!["z1-node", "z2-node"]);

    let _ = tx.send(());
    let _ = task.await;
}
