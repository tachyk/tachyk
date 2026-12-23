use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tachyk_scheduler::{
    Deployment, DeploymentReconciler, Node, Pod, PodPhase, PodTemplate, ReconcilerConfig,
    Scheduler, SchedulerConfig, Taint, TaintEffect, Toleration, node_key, now_ns,
    verify_no_overcommit,
};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::sync::oneshot;

fn make_node(name: &str, cpu_millis: u64, mem_mib: u64, ready: bool) -> Node {
    Node {
        name: name.to_string(),
        cpu_capacity_millis: cpu_millis,
        mem_capacity_mib: mem_mib,
        cpu_allocatable_millis: cpu_millis,
        mem_allocatable_mib: mem_mib,
        labels: BTreeMap::new(),
        taints: Vec::new(),
        ready,
        extended_allocatable: Default::default(),
    }
}

fn make_pod(ns: &str, name: &str, cpu_millis: u64, mem_mib: u64, priority: i32) -> Pod {
    Pod {
        namespace: ns.to_string(),
        name: name.to_string(),
        owner_deployment: None,
        cpu_millis,
        mem_mib,
        priority,
        node_selector: BTreeMap::new(),
        tolerations: Vec::new(),
        phase: PodPhase::Pending,
        node_name: None,
        created_at_ns: now_ns(),
        scheduled_at_ns: 0,
        ..Pod::default()
    }
}

async fn wait_until<F>(timeout: Duration, mut cond: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    cond()
}

#[tokio::test]
async fn scheduler_filter_score_selectors_taints_priority_and_unschedulable_wake() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());

    // Node A: GPU label + GPU taint (NoSchedule), 4000m CPU, 8192 MiB
    let mut node_gpu = make_node("node-gpu", 4000, 8192, true);
    node_gpu.labels.insert("accel".into(), "gpu".into());
    node_gpu.taints.push(Taint {
        key: "dedicated".into(),
        value: "gpu".into(),
        effect: TaintEffect::NoSchedule,
    });
    store
        .put(node_key(&node_gpu.name), node_gpu.encode())
        .unwrap();

    // Node B & C: general purpose, 2000m CPU, 4096 MiB each
    let node_b = make_node("node-b", 2000, 4096, true);
    let node_c = make_node("node-c", 2000, 4096, true);
    store.put(node_key(&node_b.name), node_b.encode()).unwrap();
    store.put(node_key(&node_c.name), node_c.encode()).unwrap();

    // Node D: NotReady (must never receive pods)
    let node_d = make_node("node-notready", 8000, 16384, false);
    store.put(node_key(&node_d.name), node_d.encode()).unwrap();

    // Pre-seed two pods before starting scheduler to test priority ordering on scarce capacity:
    // Low-priority pod (1500m) + High-priority pod (1500m) + Third pod (1500m) -> only 2 fit on node-b & node-c;
    // high-priority MUST be scheduled!
    let low = make_pod("default", "low-p", 1500, 1024, 1);
    let high = make_pod("default", "high-p", 1500, 1024, 100);
    let extra = make_pod("default", "extra-p", 1500, 1024, 50);

    // GPU pod with selector + toleration -> must land on node-gpu
    let mut gpu_pod = make_pod("default", "gpu-job", 1000, 1024, 10);
    gpu_pod.node_selector.insert("accel".into(), "gpu".into());
    gpu_pod.tolerations.push(Toleration {
        key: "dedicated".into(),
        value: Some("gpu".into()),
        effect: Some(TaintEffect::NoSchedule),
    });

    store.put(low.key(), low.encode()).unwrap();
    store.put(high.key(), high.encode()).unwrap();
    store.put(extra.key(), extra.encode()).unwrap();
    store.put(gpu_pod.key(), gpu_pod.encode()).unwrap();

    let (tx, rx) = oneshot::channel::<()>();
    let sched = Scheduler::new(Arc::clone(&store), SchedulerConfig::default());
    let h = tokio::spawn(sched.run(async {
        let _ = rx.await;
    }));

    assert!(
        wait_until(Duration::from_secs(2), || {
            let s = verify_no_overcommit(&store).unwrap();
            s.scheduled_pods == 3 && s.pending_pods == 1
        })
        .await
    );

    let got_gpu = Pod::decode(&store.get(gpu_pod.key().as_bytes()).unwrap().value).unwrap();
    assert_eq!(got_gpu.node_name.as_deref(), Some("node-gpu"));

    let got_high = Pod::decode(&store.get(high.key().as_bytes()).unwrap().value).unwrap();
    let got_extra = Pod::decode(&store.get(extra.key().as_bytes()).unwrap().value).unwrap();
    let got_low = Pod::decode(&store.get(low.key().as_bytes()).unwrap().value).unwrap();
    assert_eq!(got_high.phase, PodPhase::Scheduled);
    assert_eq!(got_extra.phase, PodPhase::Scheduled);
    // Least-allocated spreading: high and extra must be on DIFFERENT nodes (node-b and node-c)
    assert_ne!(got_high.node_name, got_extra.node_name);
    // Lowest priority pod stays Pending until capacity frees up
    assert_eq!(got_low.phase, PodPhase::Pending);

    // Free capacity by deleting extra-p -> low-p must automatically wake and schedule!
    store.delete(extra.key().as_bytes()).unwrap();
    assert!(
        wait_until(Duration::from_secs(2), || {
            let p = Pod::decode(&store.get(low.key().as_bytes()).unwrap().value).unwrap();
            p.phase == PodPhase::Scheduled
        })
        .await
    );

    verify_no_overcommit(&store).unwrap();
    let _ = tx.send(());
    h.await.unwrap();
}

#[tokio::test]
async fn deployment_reconciler_scale_self_heal_and_node_failover() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());

    let n1 = make_node("node-1", 4000, 8192, true);
    let n2 = make_node("node-2", 4000, 8192, true);
    store.put(node_key(&n1.name), n1.encode()).unwrap();
    store.put(node_key(&n2.name), n2.encode()).unwrap();

    let (tx1, rx1) = oneshot::channel::<()>();
    let (tx2, rx2) = oneshot::channel::<()>();
    let h_sched = tokio::spawn(
        Scheduler::new(Arc::clone(&store), SchedulerConfig::default()).run(async {
            let _ = rx1.await;
        }),
    );
    let h_rec = tokio::spawn(
        DeploymentReconciler::new(Arc::clone(&store), ReconcilerConfig::default()).run(async {
            let _ = rx2.await;
        }),
    );

    // 1. Create Deployment with 4 replicas
    let mut deploy = Deployment {
        namespace: "default".into(),
        name: "web".into(),
        desired_replicas: 4,
        template: PodTemplate {
            cpu_millis: 500,
            mem_mib: 512,
            priority: 10,
            node_selector: BTreeMap::new(),
            tolerations: Vec::new(),
        },
    };
    store.put(deploy.key(), deploy.encode()).unwrap();

    assert!(
        wait_until(Duration::from_secs(3), || {
            let s = verify_no_overcommit(&store).unwrap();
            s.scheduled_pods == 4 && s.pending_pods == 0
        })
        .await
    );

    // 2. Delete one pod -> self-heals back to 4 scheduled pods
    let first_pod = store.list_prefix(b"pods/default/web-")[0].key.clone();
    store.delete(&first_pod).unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || {
            let pods = store.list_prefix(b"pods/default/web-");
            pods.len() == 4
                && pods
                    .iter()
                    .all(|e| Pod::decode(&e.value).unwrap().phase == PodPhase::Scheduled)
        })
        .await
    );

    // 3. Mark node-1 NotReady -> all pods on node-1 must be evicted and rescheduled onto node-2!
    let mut n1_down = n1.clone();
    n1_down.ready = false;
    store
        .put(node_key(&n1_down.name), n1_down.encode())
        .unwrap();

    assert!(
        wait_until(Duration::from_secs(3), || {
            let pods = store.list_prefix(b"pods/default/web-");
            pods.len() == 4
                && pods.iter().all(|e| {
                    let p = Pod::decode(&e.value).unwrap();
                    p.phase == PodPhase::Scheduled && p.node_name.as_deref() == Some("node-2")
                })
        })
        .await
    );

    // 4. Scale down from 4 -> 2 replicas
    deploy.desired_replicas = 2;
    store.put(deploy.key(), deploy.encode()).unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || {
            store.list_prefix(b"pods/default/web-").len() == 2
        })
        .await
    );

    verify_no_overcommit(&store).unwrap();
    let _ = tx1.send(());
    let _ = tx2.send(());
    h_sched.await.unwrap();
    h_rec.await.unwrap();
}

/// Hardening Test 1: 100 Nodes + 10,000-Pod burst (with exact capacity saturation at 8,000 pods)
/// asserting 0 CPU overcommits, 0 memory overcommits, and 0 double-bindings across all 100 nodes.
#[tokio::test]
async fn hardening_10k_pod_burst_zero_overcommit_invariant() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(
        Store::open(
            dir.path(),
            StoreConfig {
                keep_history: false,
                watch_capacity: 16_384,
                ..StoreConfig::default()
            },
        )
        .unwrap(),
    );

    // 100 nodes * 8,000m CPU = 800,000m total allocatable CPU -> exactly 8,000 pods of 100m fit!
    for i in 0..100u32 {
        let n = make_node(&format!("node-{i:03}"), 8_000, 16_384, true);
        store.put(node_key(&n.name), n.encode()).unwrap();
    }

    let (tx, rx) = oneshot::channel::<()>();
    let h = tokio::spawn(
        Scheduler::new(Arc::clone(&store), SchedulerConfig::default()).run(async {
            let _ = rx.await;
        }),
    );

    for i in 0..10_000u32 {
        let p = make_pod("burst", &format!("pod-{i:05}"), 100, 128, (i % 10) as i32);
        store.put(p.key(), p.encode()).unwrap();
    }

    assert!(
        wait_until(Duration::from_secs(10), || {
            let s = verify_no_overcommit(&store).unwrap();
            s.scheduled_pods == 8_000 && s.pending_pods == 2_000
        })
        .await
    );

    let summary = verify_no_overcommit(&store).unwrap();
    assert_eq!(summary.node_count, 100);
    assert_eq!(summary.scheduled_pods, 8_000);
    assert_eq!(summary.pending_pods, 2_000);
    assert_eq!(summary.total_used_cpu_millis, 800_000);
    assert_eq!(summary.total_used_mem_mib, 8_000 * 128);

    let _ = tx.send(());
    h.await.unwrap();
}

/// Hardening Test 3: Deliberately tiny watch buffer (64) blasted with 2,000 rapid Pod puts to
/// force WatchError::Lagged, verifying automatic full resync schedules 100% of Pending Pods.
#[tokio::test]
async fn hardening_watch_lag_automatic_resync_recovery() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(
        Store::open(
            dir.path(),
            StoreConfig {
                keep_history: false,
                watch_capacity: 64, // tiny ringbuffer guarantees Lagged under 2,000-pod burst
                ..StoreConfig::default()
            },
        )
        .unwrap(),
    );

    for i in 0..20u32 {
        let n = make_node(&format!("lag-node-{i:02}"), 32_000, 65_536, true);
        store.put(node_key(&n.name), n.encode()).unwrap();
    }

    let (tx, rx) = oneshot::channel::<()>();
    let h = tokio::spawn(
        Scheduler::new(Arc::clone(&store), SchedulerConfig::default()).run(async {
            let _ = rx.await;
        }),
    );

    // Yield once so scheduler subscribes, then blast 2,000 puts synchronously on this thread
    // so the broadcast buffer (cap=64) overflows massively.
    tokio::task::yield_now().await;
    for i in 0..2_000u32 {
        let p = make_pod("lag", &format!("p-{i:04}"), 100, 128, 0);
        store.put(p.key(), p.encode()).unwrap();
    }

    assert!(
        wait_until(Duration::from_secs(10), || {
            let s = verify_no_overcommit(&store).unwrap();
            s.scheduled_pods == 2_000 && s.pending_pods == 0
        })
        .await
    );

    verify_no_overcommit(&store).unwrap();
    let _ = tx.send(());
    h.await.unwrap();
}
