//! Integration tests for zero-config NVIDIA CDI spec parsing, host GPU auto-detection,
//! MIG profile discovery, time-slicing replica accounting, OCI config.json injection,
//! and end-to-end NodeAgent + Scheduler GPU bin-packing and exhaustion enforcement.

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::time::Duration;
use tachyk_agent::gpu::{
    GpuConfig, GpuDeviceManager, GpuInventory, LABEL_GPU_COUNT, LABEL_GPU_MIG, LABEL_GPU_PRESENT,
    LABEL_GPU_PRODUCT, LABEL_GPU_REPLICAS, LABEL_GPU_VENDOR, NVIDIA_GPU_RESOURCE,
    TACHYK_CDI_INJECTION_ENV,
};
use tachyk_agent::runtime::{RuntimeMode, build_oci_config_json};
use tachyk_agent::{AgentConfig, NodeAgent};
use tachyk_api::{Endpoint, Server};
use tachyk_scheduler::{
    Node, Pod, PodPhase, PodRuntimeSpec, RestartPolicy, Scheduler, SchedulerConfig, node_key,
};
use tachyk_store::{Store, StoreConfig};

fn make_temp_store() -> (tempfile::TempDir, Arc<Store>) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    (dir, store)
}

#[test]
fn cdi_json_and_yaml_parsing_with_mig_and_all_alias_exclusion() {
    let dir = tempfile::tempdir().unwrap();
    let cdi_dir = dir.path().join("cdi");
    fs::create_dir_all(&cdi_dir).unwrap();

    // Standard NVIDIA CDI JSON spec with 2 GPUs + an "all" aggregate alias
    let nvidia_json = r#"{
  "cdiVersion": "0.6.0",
  "kind": "nvidia.com/gpu",
  "containerEdits": {
    "env": ["NVIDIA_DRIVER_CAPABILITIES=compute,utility"],
    "deviceNodes": [
      { "path": "/dev/nvidiactl", "type": "c", "major": 195, "minor": 255, "permissions": "rwm" },
      { "path": "/dev/nvidia-uvm", "type": "c", "major": 510, "minor": 0, "permissions": "rwm" }
    ],
    "mounts": [
      {
        "hostPath": "/usr/lib/x86_64-linux-gnu/libcuda.so.1",
        "containerPath": "/usr/lib/x86_64-linux-gnu/libcuda.so.1",
        "type": "bind",
        "options": ["ro", "nosuid", "nodev", "bind"]
      }
    ],
    "hooks": [
      {
        "hookName": "createContainer",
        "path": "/usr/bin/nvidia-cdi-hook",
        "args": ["nvidia-cdi-hook", "create-symlinks"],
        "env": ["NVIDIA_CDI_HOOK=1"],
        "timeout": 10
      }
    ]
  },
  "devices": [
    {
      "name": "0",
      "containerEdits": {
        "deviceNodes": [
          { "path": "/dev/nvidia0", "type": "c", "major": 195, "minor": 0, "permissions": "rwm" }
        ]
      }
    },
    {
      "name": "1",
      "containerEdits": {
        "deviceNodes": [
          { "path": "/dev/nvidia1", "type": "c", "major": 195, "minor": 1, "permissions": "rwm" }
        ]
      }
    },
    {
      "name": "all",
      "containerEdits": {
        "env": ["NVIDIA_VISIBLE_DEVICES=all"]
      }
    }
  ]
}"#;
    fs::write(cdi_dir.join("nvidia.json"), nvidia_json).unwrap();

    // YAML CDI spec for a MIG profile
    let mig_yaml = r#"
cdiVersion: "0.6.0"
kind: "nvidia.com/mig-1g.5gb"
devices:
  - name: "0:0"
    containerEdits:
      env:
        - "NVIDIA_VISIBLE_DEVICES=MIG-0000-0001"
      deviceNodes:
        - path: "/dev/nvidia-caps/nvidia-cap12"
          type: "c"
          major: 509
          minor: 12
          permissions: "rwm"
"#;
    fs::write(cdi_dir.join("mig.yaml"), mig_yaml).unwrap();

    let cfg = GpuConfig {
        enabled: true,
        cdi_dirs: vec![cdi_dir],
        time_slicing_replicas: 1,
        dev_root: dir.path().join("empty-dev"),
        proc_root: dir.path().join("empty-proc"),
    };
    let inv = GpuInventory::discover(&cfg);
    assert!(!inv.is_empty());
    assert_eq!(inv.physical_gpu_count(), 2); // "all" alias excluded

    let alloc = inv.allocatable_resources();
    assert_eq!(alloc.get(NVIDIA_GPU_RESOURCE), Some(&2));
    assert_eq!(alloc.get("nvidia.com/mig-1g.5gb"), Some(&1));

    let labels = inv.node_labels();
    assert_eq!(
        labels.get(LABEL_GPU_PRESENT).map(String::as_str),
        Some("true")
    );
    assert_eq!(labels.get(LABEL_GPU_COUNT).map(String::as_str), Some("2"));
    assert_eq!(
        labels.get(LABEL_GPU_VENDOR).map(String::as_str),
        Some("nvidia")
    );
    assert_eq!(labels.get(LABEL_GPU_MIG).map(String::as_str), Some("true"));
    assert!(inv.mig_profiles.contains(&"mig-1g.5gb".to_string()));
}

#[test]
fn host_dev_and_proc_fallback_autodetection_and_cpu_only_zero_overhead() {
    let dir = tempfile::tempdir().unwrap();
    let empty_cdi = dir.path().join("cdi-empty");
    let dev_root = dir.path().join("dev");
    let proc_root = dir.path().join("proc");
    fs::create_dir_all(&empty_cdi).unwrap();
    fs::create_dir_all(&dev_root).unwrap();
    fs::create_dir_all(proc_root.join("driver/nvidia/gpus/0000:01:00.0")).unwrap();
    fs::create_dir_all(proc_root.join("driver/nvidia/gpus/0000:02:00.0")).unwrap();

    // Synthetic /dev/nvidia* device fixtures
    fs::write(dev_root.join("nvidia0"), b"").unwrap();
    fs::write(dev_root.join("nvidia1"), b"").unwrap();
    fs::write(dev_root.join("nvidiactl"), b"").unwrap();
    fs::write(dev_root.join("nvidia-uvm"), b"").unwrap();

    // Synthetic /proc/driver/nvidia/gpus/*/information fixtures
    fs::write(
        proc_root.join("driver/nvidia/gpus/0000:01:00.0/information"),
        "Model: 		 NVIDIA H100 80GB HBM3\nGPU UUID: 	 GPU-1111-aaaa\nDevice Minor: 	 0\n",
    )
    .unwrap();
    fs::write(
        proc_root.join("driver/nvidia/gpus/0000:02:00.0/information"),
        "Model: 		 NVIDIA H100 80GB HBM3\nGPU UUID: 	 GPU-2222-bbbb\nDevice Minor: 	 1\n",
    )
    .unwrap();

    let cfg = GpuConfig {
        enabled: true,
        cdi_dirs: vec![empty_cdi.clone()],
        time_slicing_replicas: 1,
        dev_root,
        proc_root,
    };
    let mgr = GpuDeviceManager::discover(&cfg);
    assert_eq!(
        mgr.allocatable_resources().get(NVIDIA_GPU_RESOURCE),
        Some(&2)
    );
    let labels = mgr.node_labels();
    assert_eq!(
        labels.get(LABEL_GPU_PRESENT).map(String::as_str),
        Some("true")
    );
    assert_eq!(labels.get(LABEL_GPU_COUNT).map(String::as_str), Some("2"));
    assert_eq!(
        labels.get(LABEL_GPU_VENDOR).map(String::as_str),
        Some("nvidia")
    );
    assert_eq!(
        labels.get(LABEL_GPU_PRODUCT).map(String::as_str),
        Some("NVIDIA-H100-80GB-HBM3")
    );

    // CPU-only host fallback: zero labels, zero extended resources, zero allocation overhead
    let cpu_cfg = GpuConfig {
        enabled: true,
        cdi_dirs: vec![empty_cdi],
        time_slicing_replicas: 1,
        dev_root: dir.path().join("no-dev"),
        proc_root: dir.path().join("no-proc"),
    };
    let cpu_mgr = GpuDeviceManager::discover(&cpu_cfg);
    assert!(cpu_mgr.inventory().is_empty());
    assert!(cpu_mgr.allocatable_resources().is_empty());
    assert!(cpu_mgr.node_labels().is_empty());
    assert_eq!(cpu_mgr.total_slots(), 0);
    assert!(
        cpu_mgr
            .allocate_for_pod("pods/default/cpu-pod", &BTreeMap::new())
            .unwrap()
            .is_none()
    );
}

#[test]
fn time_slicing_replica_accounting_and_raii_release() {
    let dir = tempfile::tempdir().unwrap();
    let dev_root = dir.path().join("dev");
    fs::create_dir_all(&dev_root).unwrap();
    fs::write(dev_root.join("nvidia0"), b"").unwrap();
    fs::write(dev_root.join("nvidia1"), b"").unwrap();

    let cfg = GpuConfig {
        enabled: true,
        cdi_dirs: vec![dir.path().join("no-cdi")],
        time_slicing_replicas: 3,
        dev_root,
        proc_root: dir.path().join("no-proc"),
    };
    let mgr = GpuDeviceManager::discover(&cfg);
    // 2 physical GPUs * 3 replicas = 6 logical slots
    assert_eq!(
        mgr.allocatable_resources().get(NVIDIA_GPU_RESOURCE),
        Some(&6)
    );
    assert_eq!(
        mgr.node_labels()
            .get(LABEL_GPU_REPLICAS)
            .map(String::as_str),
        Some("3")
    );
    assert_eq!(mgr.total_slots(), 6);
    assert_eq!(mgr.allocated_slots(), 0);

    let req_one = BTreeMap::from([(NVIDIA_GPU_RESOURCE.to_string(), 1)]);
    let mut guards = Vec::new();
    let mut assigned_ids = Vec::new();
    for i in 0..6 {
        let (inj, guard) = mgr
            .allocate_for_pod(&format!("pods/default/ts-{i}"), &req_one)
            .unwrap()
            .expect("slot must allocate");
        assigned_ids.push(inj.device_ids[0].clone());
        guards.push(guard);
    }
    assert_eq!(mgr.allocated_slots(), 6);
    // Least-loaded distribution: 3 pods on GPU "0", 3 pods on GPU "1"
    assert_eq!(
        assigned_ids.iter().filter(|id| id.as_str() == "0").count(),
        3
    );
    assert_eq!(
        assigned_ids.iter().filter(|id| id.as_str() == "1").count(),
        3
    );

    // 7th pod must fail cleanly due to exhaustion
    let err = mgr
        .allocate_for_pod("pods/default/ts-overflow", &req_one)
        .unwrap_err();
    assert!(err.contains("insufficient"), "unexpected error: {err}");

    // Prometheus snippet reflects 6/6 allocated
    let prom = mgr.render_prometheus();
    assert!(prom.contains("tachyk_gpu_devices_total 6"));
    assert!(prom.contains("tachyk_gpu_devices_allocated 6"));

    // Dropping 2 guards immediately frees 2 slots
    guards.pop();
    guards.pop();
    assert_eq!(mgr.allocated_slots(), 4);
    assert!(
        mgr.allocate_for_pod("pods/default/ts-after-free", &req_one)
            .unwrap()
            .is_some()
    );
}

#[test]
fn oci_config_json_injects_cdi_devices_mounts_hooks_and_env() {
    let dir = tempfile::tempdir().unwrap();
    let cdi_dir = dir.path().join("cdi");
    fs::create_dir_all(&cdi_dir).unwrap();
    let cdi_spec = r#"{
  "cdiVersion": "0.6.0",
  "kind": "nvidia.com/gpu",
  "containerEdits": {
    "env": ["NVIDIA_DRIVER_CAPABILITIES=compute,utility,video"],
    "deviceNodes": [
      { "path": "/dev/nvidiactl", "type": "c", "major": 195, "minor": 255, "permissions": "rwm" }
    ],
    "mounts": [
      {
        "hostPath": "/usr/lib/libcuda.so.1",
        "containerPath": "/usr/lib/libcuda.so.1",
        "type": "bind",
        "options": ["ro", "bind"]
      }
    ],
    "hooks": [
      {
        "hookName": "createContainer",
        "path": "/usr/bin/nvidia-cdi-hook",
        "args": ["nvidia-cdi-hook", "chmod"],
        "timeout": 15
      }
    ]
  },
  "devices": [
    {
      "name": "0",
      "containerEdits": {
        "deviceNodes": [
          { "path": "/dev/nvidia0", "type": "c", "major": 195, "minor": 0, "permissions": "rwm" }
        ]
      }
    }
  ]
}"#;
    fs::write(cdi_dir.join("nvidia.json"), cdi_spec).unwrap();

    let cfg = GpuConfig {
        enabled: true,
        cdi_dirs: vec![cdi_dir],
        time_slicing_replicas: 1,
        dev_root: dir.path().join("no-dev"),
        proc_root: dir.path().join("no-proc"),
    };
    let mgr = GpuDeviceManager::discover(&cfg);
    let req = BTreeMap::from([(NVIDIA_GPU_RESOURCE.to_string(), 1)]);
    let (injection, _guard) = mgr
        .allocate_for_pod("pods/ml/train-0", &req)
        .unwrap()
        .expect("GPU injection must be produced");

    let mut env = BTreeMap::new();
    env.insert(
        TACHYK_CDI_INJECTION_ENV.to_string(),
        serde_json::to_string(&injection).unwrap(),
    );
    let pod = Pod {
        namespace: "ml".to_string(),
        name: "train-0".to_string(),
        cpu_millis: 500,
        mem_mib: 512,
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/true".to_string()],
            args: vec![],
            env,
            restart_policy: RestartPolicy::Never,
        },
        extended_resources: req,
        ..Pod::default()
    };

    let work_dir = dir.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();
    let cfg_str = build_oci_config_json(
        "rootfs",
        &work_dir,
        &[],
        "/bin/true",
        &[],
        "gpu-node-1",
        &pod,
        0,
        0,
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&cfg_str).expect("OCI config.json must be valid JSON");

    // 1. Environment variables injected & internal control env stripped
    let proc_env: Vec<&str> = parsed["process"]["env"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(proc_env.contains(&"NVIDIA_VISIBLE_DEVICES=0"));
    assert!(proc_env.contains(&"NVIDIA_DRIVER_CAPABILITIES=compute,utility,video"));
    assert!(
        !proc_env
            .iter()
            .any(|e| e.starts_with(TACHYK_CDI_INJECTION_ENV))
    );

    // 2. Bind mount injected
    let mounts = parsed["mounts"].as_array().unwrap();
    assert!(mounts.iter().any(|m| {
        m["destination"] == "/usr/lib/libcuda.so.1" && m["source"] == "/usr/lib/libcuda.so.1"
    }));

    // 3. linux.devices + linux.resources.devices cgroup allow rules injected
    let devices = parsed["linux"]["devices"].as_array().unwrap();
    assert!(
        devices
            .iter()
            .any(|d| d["path"] == "/dev/nvidia0" && d["major"] == 195 && d["minor"] == 0)
    );
    assert!(
        devices
            .iter()
            .any(|d| d["path"] == "/dev/nvidiactl" && d["major"] == 195 && d["minor"] == 255)
    );
    let cgroup_devs = parsed["linux"]["resources"]["devices"].as_array().unwrap();
    assert!(
        cgroup_devs
            .iter()
            .any(|d| d["allow"] == true && d["major"] == 195 && d["minor"] == 0)
    );

    // 4. OCI hooks injected
    let hooks = parsed["hooks"]["createContainer"].as_array().unwrap();
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0]["path"], "/usr/bin/nvidia-cdi-hook");
    assert_eq!(hooks[0]["timeout"], 15);
}

#[tokio::test]
async fn end_to_end_agent_gpu_advertising_scheduling_and_workload_env_injection() {
    let (dir, store) = make_temp_store();
    let sock = dir.path().join("tachyk-gpu.sock");
    let endpoint = Endpoint::Unix(sock.clone());

    let (srv_tx, srv_rx) = tokio::sync::watch::channel(false);
    let server = Server::bind(&endpoint, Arc::clone(&store)).await.unwrap();
    let srv_handle = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let mut rx = srv_rx;
                let _ = rx.changed().await;
            })
            .await;
    });

    let (sched_tx, sched_rx) = tokio::sync::watch::channel(false);
    let sched_store = Arc::clone(&store);
    let sched_handle = tokio::spawn(async move {
        Scheduler::new(sched_store, SchedulerConfig::default())
            .run(async move {
                let mut rx = sched_rx;
                let _ = rx.changed().await;
            })
            .await;
    });

    // Synthetic host /dev with 1 NVIDIA GPU for node-gpu
    let dev_root = dir.path().join("fake-dev");
    fs::create_dir_all(&dev_root).unwrap();
    fs::write(dev_root.join("nvidia0"), b"").unwrap();
    fs::write(dev_root.join("nvidiactl"), b"").unwrap();

    let agent_cfg = AgentConfig {
        endpoint: endpoint.clone(),
        node_name: "node-gpu-0".to_string(),
        cpu_millis: Some(4_000),
        mem_mib: Some(8_192),
        runtime_mode: RuntimeMode::Sandbox,
        work_dir: dir.path().join("agent-work"),
        heartbeat_interval: Duration::from_millis(500),
        gpu: GpuConfig {
            enabled: true,
            cdi_dirs: vec![dir.path().join("no-cdi")],
            time_slicing_replicas: 1,
            dev_root,
            proc_root: dir.path().join("no-proc"),
        },
        ..AgentConfig::default()
    };
    let agent = NodeAgent::new(agent_cfg).unwrap();
    let (ag_tx, ag_rx) = tokio::sync::watch::channel(false);
    let ag_clone = Arc::clone(&agent);
    let ag_handle = tokio::spawn(async move {
        let _ = ag_clone
            .run(async move {
                let mut rx = ag_rx;
                let _ = rx.changed().await;
            })
            .await;
    });

    // Wait for node registration with nvidia.com/gpu=1
    let mut node_registered = None;
    for _ in 0..50 {
        if let Some(entry) = store.get(node_key("node-gpu-0").as_bytes())
            && let Ok(n) = Node::decode(&entry.value)
        {
            node_registered = Some(n);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let node = node_registered.expect("GPU node must register in store");
    assert_eq!(node.extended_allocatable.get(NVIDIA_GPU_RESOURCE), Some(&1));
    assert_eq!(
        node.labels.get(LABEL_GPU_PRESENT).map(String::as_str),
        Some("true")
    );
    assert_eq!(
        node.labels.get(LABEL_GPU_COUNT).map(String::as_str),
        Some("1")
    );
    assert_eq!(
        node.labels.get(LABEL_GPU_VENDOR).map(String::as_str),
        Some("nvidia")
    );

    // Submit a pod requesting 1 nvidia.com/gpu that prints NVIDIA_VISIBLE_DEVICES to a marker file
    let marker = dir.path().join("visible-gpu.txt");
    let pod1 = Pod {
        namespace: "default".to_string(),
        name: "gpu-job-1".to_string(),
        cpu_millis: 200,
        mem_mib: 128,
        phase: PodPhase::Pending,
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/sh".to_string()],
            args: vec![
                "-c".to_string(),
                format!(
                    "printf '%s' \"$NVIDIA_VISIBLE_DEVICES\" > {}",
                    marker.display()
                ),
            ],
            env: BTreeMap::new(),
            restart_policy: RestartPolicy::Never,
        },
        extended_resources: BTreeMap::from([(NVIDIA_GPU_RESOURCE.to_string(), 1)]),
        ..Pod::default()
    };
    store.put(pod1.key(), pod1.encode()).unwrap();

    // Wait for pod1 to succeed and verify NVIDIA_VISIBLE_DEVICES=0 was injected into workload
    let mut succeeded = false;
    for _ in 0..100 {
        if let Some(e) = store.get(pod1.key().as_bytes())
            && let Ok(p) = Pod::decode(&e.value)
            && p.phase == PodPhase::Succeeded
        {
            assert_eq!(p.node_name.as_deref(), Some("node-gpu-0"));
            succeeded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(succeeded, "GPU pod should schedule, execute, and succeed");
    assert_eq!(fs::read_to_string(&marker).unwrap(), "0");

    // Submit a pod requesting 2 GPUs on a 1-GPU node -> must remain Pending
    let pod_too_big = Pod {
        namespace: "default".to_string(),
        name: "gpu-job-too-big".to_string(),
        cpu_millis: 200,
        mem_mib: 128,
        phase: PodPhase::Pending,
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/true".to_string()],
            args: vec![],
            env: BTreeMap::new(),
            restart_policy: RestartPolicy::Never,
        },
        extended_resources: BTreeMap::from([(NVIDIA_GPU_RESOURCE.to_string(), 2)]),
        ..Pod::default()
    };
    store.put(pod_too_big.key(), pod_too_big.encode()).unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let p_big = Pod::decode(&store.get(pod_too_big.key().as_bytes()).unwrap().value).unwrap();
    assert_eq!(p_big.phase, PodPhase::Pending);
    assert!(p_big.node_name.is_none());

    let _ = ag_tx.send(true);
    let _ = sched_tx.send(true);
    let _ = srv_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), ag_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), sched_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), srv_handle).await;
}
