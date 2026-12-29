use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tachyk_agent::runtime::{RuntimeCapabilities, RuntimeMode, detect_host_resources};
use tachyk_agent::{AgentConfig, NodeAgent};
use tachyk_api::{Client, Endpoint, Server};
use tachyk_scheduler::{
    PODS_PREFIX, Pod, PodPhase, PodRuntimeSpec, RestartPolicy, Scheduler, SchedulerConfig, now_ns,
    pod_key,
};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::sync::oneshot;

async fn start_control_plane(
    watch_capacity: usize,
) -> (
    TempDir,
    Endpoint,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(
        Store::open(
            dir.path(),
            StoreConfig {
                watch_capacity,
                keep_history: false,
                ..StoreConfig::default()
            },
        )
        .unwrap(),
    );
    let sock = dir.path().join("api.sock");
    let ep = Endpoint::Unix(sock);
    let server = Server::bind(&ep, Arc::clone(&store)).await.unwrap();
    let bound = server.local_endpoint().unwrap();

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let (sched_stop_tx, sched_stop_rx) = oneshot::channel::<()>();
    let sched_store = Arc::clone(&store);
    let sched_handle = tokio::spawn(async move {
        let sched = Scheduler::new(sched_store, SchedulerConfig::default());
        sched
            .run(async {
                let _ = sched_stop_rx.await;
            })
            .await;
    });

    let srv_handle = tokio::spawn(async move {
        server
            .serve(async {
                let _ = stop_rx.await;
            })
            .await
            .unwrap();
        let _ = sched_stop_tx.send(());
        let _ = sched_handle.await;
    });

    (dir, bound, stop_tx, srv_handle)
}

async fn wait_for_pod_phase(ep: &Endpoint, key: &str, want: PodPhase, timeout: Duration) -> Pod {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut cli = Client::connect(ep).await.unwrap();
    loop {
        if let Some(e) = cli.get(key.as_bytes()).await.unwrap()
            && let Ok(p) = Pod::decode(&e.value)
            && p.phase == want
        {
            return p;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {key} to reach {want:?}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[test]
fn runtime_capability_probe_and_graceful_fallback() {
    let caps = RuntimeCapabilities::probe();
    let res = detect_host_resources();
    assert!(res.cpu_millis >= 1000);
    assert!(res.mem_mib >= 256);

    // Selecting any mode must never panic and must yield a valid backend string.
    for mode in [
        RuntimeMode::Auto,
        RuntimeMode::Oci,
        RuntimeMode::LinuxNs,
        RuntimeMode::Sandbox,
    ] {
        let be = caps.select_backend(mode);
        assert!(!be.as_str().is_empty());
    }
}

#[tokio::test]
async fn agent_e2e_pod_lifecycle_env_and_log_capture() {
    let (_dir, ep, stop_cp, cp_handle) = start_control_plane(4096).await;
    let work = TempDir::new().unwrap();

    let agent = NodeAgent::new(AgentConfig {
        endpoint: ep.clone(),
        node_name: "node-a".to_string(),
        cpu_millis: Some(4000),
        mem_mib: Some(4096),
        runtime_mode: RuntimeMode::Sandbox,
        work_dir: work.path().to_path_buf(),
        heartbeat_interval: Duration::from_secs(1),
        grace_period: Duration::from_secs(1),
        ..AgentConfig::default()
    })
    .unwrap();

    let (stop_ag, ag_rx) = oneshot::channel::<()>();
    let ag_clone = Arc::clone(&agent);
    let ag_handle = tokio::spawn(async move {
        ag_clone
            .run(async {
                let _ = ag_rx.await;
            })
            .await
            .unwrap();
    });

    // Wait briefly for node registration
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut env = BTreeMap::new();
    env.insert("GREETING".to_string(), "hello-tachyk".to_string());
    let pod = Pod {
        namespace: "default".to_string(),
        name: "echo-pod".to_string(),
        cpu_millis: 100,
        mem_mib: 64,
        phase: PodPhase::Pending,
        created_at_ns: now_ns(),
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/sh".to_string()],
            args: vec![
                "-c".to_string(),
                r#"echo "$GREETING:$TACHYK_POD_NAME:$TACHYK_NODE_NAME""#.to_string(),
            ],
            env,
            restart_policy: RestartPolicy::Never,
        },
        ..Pod::default()
    };
    let key = pod.key();
    let mut cli = Client::connect(&ep).await.unwrap();
    cli.put(key.as_bytes(), &pod.encode(), false).await.unwrap();

    let done = wait_for_pod_phase(&ep, &key, PodPhase::Succeeded, Duration::from_secs(5)).await;
    assert_eq!(done.node_name.as_deref(), Some("node-a"));
    assert_eq!(done.runtime_status.exit_code, Some(0));
    assert!(done.runtime_status.started_at_ms > 0);
    assert!(done.runtime_status.finished_at_ms >= done.runtime_status.started_at_ms);
    assert!(done.runtime_status.runtime_backend.is_some());

    let stdout = std::fs::read_to_string(work.path().join("default_echo-pod/stdout.log")).unwrap();
    assert_eq!(stdout.trim(), "hello-tachyk:echo-pod:node-a");

    let _ = stop_ag.send(());
    ag_handle.await.unwrap();
    let _ = stop_cp.send(());
    cp_handle.await.unwrap();
}

#[tokio::test]
async fn agent_e2e_on_failure_restart_policy_recovers_to_succeeded() {
    let (_dir, ep, stop_cp, cp_handle) = start_control_plane(4096).await;
    let work = TempDir::new().unwrap();

    let agent = NodeAgent::new(AgentConfig {
        endpoint: ep.clone(),
        node_name: "node-restart".to_string(),
        cpu_millis: Some(4000),
        mem_mib: Some(4096),
        runtime_mode: RuntimeMode::Sandbox,
        work_dir: work.path().to_path_buf(),
        ..AgentConfig::default()
    })
    .unwrap();

    let (stop_ag, ag_rx) = oneshot::channel::<()>();
    let ag_clone = Arc::clone(&agent);
    let ag_handle = tokio::spawn(async move {
        ag_clone
            .run(async {
                let _ = ag_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Fails twice (count 1, 2 -> exit 1), succeeds on 3rd attempt (count 3 -> exit 0)
    let script = r#"
c=0
[ -f count ] && c=$(cat count)
c=$((c + 1))
echo "$c" > count
if [ "$c" -lt 3 ]; then exit 1; fi
echo "recovered on attempt $c"
exit 0
"#;
    let pod = Pod {
        namespace: "default".to_string(),
        name: "flaky-job".to_string(),
        cpu_millis: 100,
        mem_mib: 64,
        phase: PodPhase::Pending,
        created_at_ns: now_ns(),
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/sh".to_string()],
            args: vec!["-c".to_string(), script.to_string()],
            env: BTreeMap::new(),
            restart_policy: RestartPolicy::OnFailure,
        },
        ..Pod::default()
    };
    let key = pod.key();
    let mut cli = Client::connect(&ep).await.unwrap();
    cli.put(key.as_bytes(), &pod.encode(), false).await.unwrap();

    let done = wait_for_pod_phase(&ep, &key, PodPhase::Succeeded, Duration::from_secs(5)).await;
    assert_eq!(done.runtime_status.exit_code, Some(0));
    assert!(done.runtime_status.restarts >= 2);

    let _ = stop_ag.send(());
    ag_handle.await.unwrap();
    let _ = stop_cp.send(());
    cp_handle.await.unwrap();
}

#[tokio::test]
async fn agent_e2e_pod_deletion_stops_long_running_process_cleanly() {
    let (_dir, ep, stop_cp, cp_handle) = start_control_plane(4096).await;
    let work = TempDir::new().unwrap();

    let agent = NodeAgent::new(AgentConfig {
        endpoint: ep.clone(),
        node_name: "node-stop".to_string(),
        cpu_millis: Some(4000),
        mem_mib: Some(4096),
        runtime_mode: RuntimeMode::Sandbox,
        work_dir: work.path().to_path_buf(),
        grace_period: Duration::from_millis(300),
        ..AgentConfig::default()
    })
    .unwrap();

    let (stop_ag, ag_rx) = oneshot::channel::<()>();
    let ag_clone = Arc::clone(&agent);
    let ag_handle = tokio::spawn(async move {
        ag_clone
            .run(async {
                let _ = ag_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let pod = Pod {
        namespace: "default".to_string(),
        name: "sleeper".to_string(),
        cpu_millis: 100,
        mem_mib: 64,
        phase: PodPhase::Pending,
        created_at_ns: now_ns(),
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/sleep".to_string()],
            args: vec!["300".to_string()],
            env: BTreeMap::new(),
            restart_policy: RestartPolicy::Never,
        },
        ..Pod::default()
    };
    let key = pod.key();
    let mut cli = Client::connect(&ep).await.unwrap();
    cli.put(key.as_bytes(), &pod.encode(), false).await.unwrap();

    let running = wait_for_pod_phase(&ep, &key, PodPhase::Running, Duration::from_secs(5)).await;
    let pid = running
        .runtime_status
        .pid
        .expect("running pod must have pid");
    assert!(pid > 0);

    // Delete pod -> agent must terminate process group cleanly
    cli.delete(key.as_bytes(), false).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let alive = unsafe { libc::kill(pid as i32, 0) == 0 };
        if !alive {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "child pid {pid} still alive after pod deletion!"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let _ = stop_ag.send(());
    ag_handle.await.unwrap();
    let _ = stop_cp.send(());
    cp_handle.await.unwrap();
}

#[tokio::test]
async fn agent_e2e_100_pod_concurrent_burst() {
    let (_dir, ep, stop_cp, cp_handle) = start_control_plane(16_384).await;
    let work = TempDir::new().unwrap();

    let agent = NodeAgent::new(AgentConfig {
        endpoint: ep.clone(),
        node_name: "node-burst".to_string(),
        cpu_millis: Some(16_000),
        mem_mib: Some(16_384),
        runtime_mode: RuntimeMode::Sandbox,
        work_dir: work.path().to_path_buf(),
        ..AgentConfig::default()
    })
    .unwrap();

    let (stop_ag, ag_rx) = oneshot::channel::<()>();
    let ag_clone = Arc::clone(&agent);
    let ag_handle = tokio::spawn(async move {
        ag_clone
            .run(async {
                let _ = ag_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut cli = Client::connect(&ep).await.unwrap();
    for i in 0..100usize {
        let pod = Pod {
            namespace: "burst".to_string(),
            name: format!("p-{i:03}"),
            cpu_millis: 10,
            mem_mib: 16,
            phase: PodPhase::Pending,
            created_at_ns: now_ns(),
            runtime_spec: PodRuntimeSpec {
                command: vec!["/bin/true".to_string()],
                args: Vec::new(),
                env: BTreeMap::new(),
                restart_policy: RestartPolicy::Never,
            },
            ..Pod::default()
        };
        cli.put(pod.key().as_bytes(), &pod.encode(), false)
            .await
            .unwrap();
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let entries = cli.list_prefix(PODS_PREFIX).await.unwrap();
        let succeeded = entries
            .iter()
            .filter_map(|e| Pod::decode(&e.value).ok())
            .filter(|p| p.phase == PodPhase::Succeeded && p.runtime_status.exit_code == Some(0))
            .count();
        if succeeded == 100 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "only {succeeded}/100 pods succeeded before timeout"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let _ = stop_ag.send(());
    ag_handle.await.unwrap();
    let _ = stop_cp.send(());
    cp_handle.await.unwrap();
}

#[tokio::test]
async fn agent_hardening_watch_lag_resync_recovery() {
    // Tiny watch_capacity = 4 forces WatchError::Lagged under burst traffic
    let (_dir, ep, stop_cp, cp_handle) = start_control_plane(4).await;
    let work = TempDir::new().unwrap();

    let agent = NodeAgent::new(AgentConfig {
        endpoint: ep.clone(),
        node_name: "node-lag".to_string(),
        cpu_millis: Some(4000),
        mem_mib: Some(4096),
        runtime_mode: RuntimeMode::Sandbox,
        work_dir: work.path().to_path_buf(),
        ..AgentConfig::default()
    })
    .unwrap();

    let (stop_ag, ag_rx) = oneshot::channel::<()>();
    let ag_clone = Arc::clone(&agent);
    let ag_handle = tokio::spawn(async move {
        ag_clone
            .run(async {
                let _ = ag_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut cli = Client::connect(&ep).await.unwrap();
    // Flood unrelated keys to overflow the watch channel
    for i in 0..50usize {
        cli.put(format!("noise/{i}").as_bytes(), b"x", false)
            .await
            .unwrap();
    }
    let key = pod_key("default", "post-lag-pod");
    let pod = Pod {
        namespace: "default".to_string(),
        name: "post-lag-pod".to_string(),
        cpu_millis: 50,
        mem_mib: 32,
        phase: PodPhase::Pending,
        created_at_ns: now_ns(),
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/true".to_string()],
            args: Vec::new(),
            env: BTreeMap::new(),
            restart_policy: RestartPolicy::Never,
        },
        ..Pod::default()
    };
    cli.put(key.as_bytes(), &pod.encode(), false).await.unwrap();

    let done = wait_for_pod_phase(&ep, &key, PodPhase::Succeeded, Duration::from_secs(5)).await;
    assert_eq!(done.runtime_status.exit_code, Some(0));

    let _ = stop_ag.send(());
    ag_handle.await.unwrap();
    let _ = stop_cp.send(());
    cp_handle.await.unwrap();
}

#[tokio::test]
async fn agent_e2e_multi_container_shared_emptydir_and_per_container_status() {
    let (_dir, ep, stop_cp, cp_handle) = start_control_plane(4096).await;
    let work = TempDir::new().unwrap();

    let agent = NodeAgent::new(AgentConfig {
        endpoint: ep.clone(),
        node_name: "node-multi".to_string(),
        cpu_millis: Some(4000),
        mem_mib: Some(4096),
        runtime_mode: RuntimeMode::Sandbox,
        work_dir: work.path().to_path_buf(),
        ..AgentConfig::default()
    })
    .unwrap();

    let (stop_ag, ag_rx) = oneshot::channel::<()>();
    let ag_clone = Arc::clone(&agent);
    let ag_handle = tokio::spawn(async move {
        ag_clone
            .run(async {
                let _ = ag_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let shared_dir = work.path().join("default_multi-pod/volumes/results");
    let shared_path = shared_dir.to_string_lossy().into_owned();
    let volumes_json = serde_json::json!([
        { "name": "results", "kind": "emptyDir", "files": [] }
    ])
    .to_string();
    let containers_json = serde_json::json!([
        {
            "name": "writer",
            "image": "",
            "command": ["/bin/sh"],
            "args": ["-c", format!("echo from-writer > {shared_path}/msg.tmp && mv {shared_path}/msg.tmp {shared_path}/msg.txt && echo writer-done")],
            "env": {},
            "volume_mounts": []
        },
        {
            "name": "reader",
            "image": "",
            "command": ["/bin/sh"],
            // The reader polls until the writer atomically publishes the file. The bound
            // only matters if the writer never does; the test itself times out after 5 s.
            "args": ["-c", format!("i=0; while [ ! -f {shared_path}/msg.txt ] && [ $i -lt 200 ]; do i=$((i+1)); sleep 0.05; done; cat {shared_path}/msg.txt; exit 7")],
            "env": {},
            "volume_mounts": []
        }
    ])
    .to_string();

    let mut env = BTreeMap::new();
    env.insert("TACHYK_VOLUMES_JSON".to_string(), volumes_json);
    env.insert("TACHYK_CONTAINERS_JSON".to_string(), containers_json);

    let pod = Pod {
        namespace: "default".to_string(),
        name: "multi-pod".to_string(),
        cpu_millis: 100,
        mem_mib: 64,
        phase: PodPhase::Pending,
        created_at_ns: now_ns(),
        runtime_spec: PodRuntimeSpec {
            command: vec![],
            args: vec![],
            env,
            restart_policy: RestartPolicy::Never,
        },
        ..Pod::default()
    };
    let key = pod.key();
    let mut cli = Client::connect(&ep).await.unwrap();
    cli.put(key.as_bytes(), &pod.encode(), false).await.unwrap();

    // Pod should end in Failed because reader exited 7 while writer exited 0.
    let done = wait_for_pod_phase(&ep, &key, PodPhase::Failed, Duration::from_secs(5)).await;
    assert_eq!(done.runtime_status.exit_code, Some(7));

    let raw_cs = cli
        .get(b"pod_containers/default/multi-pod")
        .await
        .unwrap()
        .expect("pod_containers entry must exist");
    let statuses: Vec<tachyk_agent::ContainerRuntimeStatus> =
        serde_json::from_slice(&raw_cs.value).unwrap();
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[0].name, "writer");
    assert_eq!(statuses[0].state, "terminated");
    assert_eq!(statuses[0].exit_code, Some(0));
    assert_eq!(statuses[1].name, "reader");
    assert_eq!(statuses[1].state, "terminated");
    assert_eq!(statuses[1].exit_code, Some(7));

    let w_log = std::fs::read_to_string(statuses[0].log_path.as_ref().unwrap()).unwrap();
    let r_log = std::fs::read_to_string(statuses[1].log_path.as_ref().unwrap()).unwrap();
    assert!(w_log.contains("writer-done"));
    assert!(r_log.contains("from-writer"));

    let _ = stop_ag.send(());
    ag_handle.await.unwrap();
    let _ = stop_cp.send(());
    cp_handle.await.unwrap();
}

#[tokio::test]
async fn deleting_running_pod_stops_containers_and_cleans_artifacts() {
    let (dir, ep, stop_cp, cp_handle) = start_control_plane(256).await;

    let work_dir = dir.path().join("agent-work-cleanup");
    let cfg = AgentConfig {
        endpoint: ep.clone(),
        node_name: "node-cleanup".to_string(),
        cpu_millis: Some(2000),
        mem_mib: Some(2048),
        runtime_mode: RuntimeMode::Sandbox,
        work_dir: work_dir.clone(),
        heartbeat_interval: Duration::from_millis(100),
        grace_period: Duration::from_millis(200),
        ..AgentConfig::default()
    };
    let agent = NodeAgent::new(cfg).unwrap();
    let (stop_ag, ag_rx) = oneshot::channel::<()>();
    let ag_handle = tokio::spawn(async move {
        agent
            .run(async move {
                let _ = ag_rx.await;
            })
            .await
            .unwrap();
    });

    tokio::time::sleep(Duration::from_millis(150)).await;

    let containers_json = serde_json::json!([
        {
            "name": "sleeper",
            "image": "",
            "command": ["/bin/sh", "-c", "sleep 30"],
            "args": [],
            "env": {},
            "volume_mounts": []
        }
    ])
    .to_string();
    let mut env = BTreeMap::new();
    env.insert("TACHYK_CONTAINERS_JSON".to_string(), containers_json);

    let pod = Pod {
        namespace: "cleanup-ns".to_string(),
        name: "long-pod".to_string(),
        cpu_millis: 100,
        mem_mib: 64,
        phase: PodPhase::Scheduled,
        node_name: Some("node-cleanup".to_string()),
        runtime_spec: PodRuntimeSpec {
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "sleep 30".to_string(),
            ],
            env,
            restart_policy: RestartPolicy::Never,
            ..PodRuntimeSpec::default()
        },
        ..Pod::default()
    };
    let key = pod_key("cleanup-ns", "long-pod");
    let mut cli = Client::connect(&ep).await.unwrap();
    cli.put(key.as_bytes(), &pod.encode(), false).await.unwrap();

    let _ = wait_for_pod_phase(&ep, &key, PodPhase::Running, Duration::from_secs(5)).await;
    assert!(
        cli.get(b"pod_containers/cleanup-ns/long-pod")
            .await
            .unwrap()
            .is_some(),
        "pod_containers record must exist while running"
    );
    let pod_dir = tachyk_agent::runtime::pod_workdir_path(&work_dir, "cleanup-ns", "long-pod");
    assert!(pod_dir.exists(), "pod workdir must exist while running");

    // Delete the Pod and verify container stops, pod_containers is removed, and workdir is cleaned.
    cli.delete(key.as_bytes(), false).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let cs_gone = cli
            .get(b"pod_containers/cleanup-ns/long-pod")
            .await
            .unwrap()
            .is_none();
        if cs_gone && !pod_dir.exists() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pod cleanup did not complete in time (cs_gone={cs_gone}, pod_dir_exists={})",
            pod_dir.exists()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = stop_ag.send(());
    ag_handle.await.unwrap();
    let _ = stop_cp.send(());
    cp_handle.await.unwrap();
}

#[tokio::test]
async fn peer_node_preserves_pod_containers_and_readiness_probe_never_restarts() {
    let (dir, ep, stop_cp, cp_handle) = start_control_plane(256).await;

    let spawn_node = |node_name: &str, subdir: &str| {
        let cfg = AgentConfig {
            endpoint: ep.clone(),
            node_name: node_name.to_string(),
            cpu_millis: Some(2000),
            mem_mib: Some(2048),
            runtime_mode: RuntimeMode::Sandbox,
            work_dir: dir.path().join(subdir),
            heartbeat_interval: Duration::from_millis(100),
            grace_period: Duration::from_millis(200),
            ..AgentConfig::default()
        };
        let agent = NodeAgent::new(cfg).unwrap();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            agent
                .run(async move {
                    let _ = stop_rx.await;
                })
                .await
                .unwrap();
        });
        (stop_tx, handle)
    };

    let (stop_a, ag_a) = spawn_node("node-a", "work-a");
    let (stop_b, ag_b) = spawn_node("node-b", "work-b");
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Failing readiness probe (exec false) must keep container unready and never restart it,
    // and peer node-b must never delete pod_containers/probe-ns/readiness-pod.
    let probes_json = serde_json::json!({
        "readiness": {
            "action": { "Exec": { "command": ["/bin/sh", "-c", "exit 1"], "env": {}, "working_dir": null } },
            "initial_delay_seconds": 0,
            "period_seconds": 1,
            "timeout_seconds": 1,
            "success_threshold": 1,
            "failure_threshold": 1
        }
    })
    .to_string();
    let containers_json = serde_json::json!([
        {
            "name": "app",
            "image": "",
            "command": ["/bin/sh", "-c", "sleep 30"],
            "args": [],
            "env": { "TACHYK_PROBES_JSON": probes_json },
            "volume_mounts": []
        }
    ])
    .to_string();
    let mut env = BTreeMap::new();
    env.insert("TACHYK_CONTAINERS_JSON".to_string(), containers_json);

    let pod = Pod {
        namespace: "probe-ns".to_string(),
        name: "readiness-pod".to_string(),
        cpu_millis: 100,
        mem_mib: 64,
        phase: PodPhase::Scheduled,
        node_name: Some("node-a".to_string()),
        runtime_spec: PodRuntimeSpec {
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "sleep 30".to_string(),
            ],
            env,
            restart_policy: RestartPolicy::Always,
            ..PodRuntimeSpec::default()
        },
        ..Pod::default()
    };
    let key = pod_key("probe-ns", "readiness-pod");
    let mut cli = Client::connect(&ep).await.unwrap();
    cli.put(key.as_bytes(), &pod.encode(), false).await.unwrap();

    let _ = wait_for_pod_phase(&ep, &key, PodPhase::Running, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let raw_cs = cli
        .get(b"pod_containers/probe-ns/readiness-pod")
        .await
        .unwrap()
        .expect("peer node-b must not delete pod_containers record owned by node-a");
    let statuses: Vec<serde_json::Value> = serde_json::from_slice(&raw_cs.value).unwrap();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0]["state"], "running");
    assert_eq!(statuses[0]["ready"], false);
    assert_eq!(statuses[0]["restart_count"], 0);

    cli.delete(key.as_bytes(), false).await.unwrap();
    let _ = stop_a.send(());
    let _ = stop_b.send(());
    ag_a.await.unwrap();
    ag_b.await.unwrap();
    let _ = stop_cp.send(());
    cp_handle.await.unwrap();
}

#[tokio::test]
async fn prestop_http_hook_executes_on_pod_delete_within_grace_window() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let (dir, ep, stop_cp, cp_handle) = start_control_plane(256).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_port = listener.local_addr().unwrap().port();
    let (hook_tx, hook_rx) = oneshot::channel::<String>();
    let hook_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let _ = hook_tx.send(req);
        }
    });

    let cfg = AgentConfig {
        endpoint: ep.clone(),
        node_name: "node-prestop".to_string(),
        cpu_millis: Some(2000),
        mem_mib: Some(2048),
        runtime_mode: RuntimeMode::Sandbox,
        work_dir: dir.path().join("work-prestop"),
        heartbeat_interval: Duration::from_millis(100),
        grace_period: Duration::from_millis(200),
        ..AgentConfig::default()
    };
    let agent = NodeAgent::new(cfg).unwrap();
    let (stop_ag, ag_rx) = oneshot::channel::<()>();
    let ag_handle = tokio::spawn(async move {
        agent
            .run(async move {
                let _ = ag_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let lc_json = serde_json::json!({
        "pre_stop": {
            "action": {
                "HttpGet": {
                    "host": "127.0.0.1",
                    "port": hook_port,
                    "path": "/echo?msg=prestop",
                    "scheme": "Http",
                    "headers": {}
                }
            },
            "sleep_seconds": null
        }
    })
    .to_string();
    let containers_json = serde_json::json!([
        {
            "name": "app",
            "image": "",
            "command": ["/bin/sh", "-c", "sleep 30"],
            "args": [],
            "env": { "TACHYK_LIFECYCLE_JSON": lc_json },
            "volume_mounts": []
        }
    ])
    .to_string();
    let mut env = BTreeMap::new();
    env.insert("TACHYK_CONTAINERS_JSON".to_string(), containers_json);

    let pod = Pod {
        namespace: "hook-ns".to_string(),
        name: "prestop-pod".to_string(),
        cpu_millis: 100,
        mem_mib: 64,
        phase: PodPhase::Scheduled,
        node_name: Some("node-prestop".to_string()),
        runtime_spec: PodRuntimeSpec {
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "sleep 30".to_string(),
            ],
            env,
            restart_policy: RestartPolicy::Never,
            ..PodRuntimeSpec::default()
        },
        ..Pod::default()
    };
    let key = pod_key("hook-ns", "prestop-pod");
    let mut cli = Client::connect(&ep).await.unwrap();
    cli.put(key.as_bytes(), &pod.encode(), false).await.unwrap();
    let _ = wait_for_pod_phase(&ep, &key, PodPhase::Running, Duration::from_secs(5)).await;

    cli.delete(key.as_bytes(), false).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), hook_rx)
        .await
        .expect("preStop HTTP hook must arrive before timeout")
        .expect("preStop HTTP hook channel must receive request");
    assert!(
        received.contains("GET /echo?msg=prestop HTTP/1.1"),
        "unexpected preStop request: {received}"
    );

    let _ = hook_srv.await;
    let _ = stop_ag.send(());
    ag_handle.await.unwrap();
    let _ = stop_cp.send(());
    cp_handle.await.unwrap();
}
