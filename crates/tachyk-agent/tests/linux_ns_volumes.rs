//! Regression tests: the linux-ns runtime bind-mounts pod volumes, including
//! PVC-backed local persistent volumes, into the workload mount namespace.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use tachyk_agent::runtime::{
    PodVolumeSpec, RuntimeBackendKind, WorkloadIsolationOptions, materialize_pod_volumes,
    pod_workdir_path, spawn_pod_process_with_isolation,
};
use tachyk_scheduler::{Pod, PodRuntimeSpec};

fn pod(name: &str, script: &str, env: BTreeMap<String, String>) -> Pod {
    Pod {
        namespace: "default".to_string(),
        name: name.to_string(),
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()],
            args: Vec::new(),
            env,
            ..PodRuntimeSpec::default()
        },
        ..Pod::default()
    }
}

async fn run(work: &Path, pod: &Pod) -> (Option<i32>, String) {
    let isolation = WorkloadIsolationOptions {
        enable_seccomp: false,
        enable_landlock: false,
        ..WorkloadIsolationOptions::default()
    };
    let mut spawned = spawn_pod_process_with_isolation(
        &RuntimeBackendKind::LinuxNs { uts_ipc: true },
        work,
        "node-test",
        pod,
        &isolation,
    )
    .expect("spawn linux-ns");
    let status = tokio::time::timeout(Duration::from_secs(20), spawned.child.wait())
        .await
        .expect("workload finished")
        .expect("wait");
    let out = fs::read_to_string(&spawned.stdout_log).unwrap_or_default();
    let err = fs::read_to_string(&spawned.stderr_log).unwrap_or_default();
    (status.code(), format!("{out}{err}"))
}

// Probe independently of the tachyk runtime. Containerized CI runners often
// deny user namespaces or a fresh /proc mount. If the standard launcher works,
// every assertion below must pass.
fn linux_ns_available() -> bool {
    match std::process::Command::new("unshare")
        .args(["-r", "-p", "-f", "--mount-proc", "-u", "-i", "true"])
        .output()
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            eprintln!(
                "skipping linux-ns mount test: host cannot create the required namespaces: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            false
        }
        Err(e) => {
            eprintln!("skipping linux-ns mount test: cannot run unshare capability probe: {e}");
            false
        }
    }
}

fn chmod_755(p: &Path) {
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn linux_ns_mounts_pvc_backed_local_volume_and_persists_writes() {
    if !linux_ns_available() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    chmod_755(tmp.path());
    let work = tmp.path().join("work");
    // Local-path PV backing directory, as provisioned under --local-storage-path.
    let pv = tmp
        .path()
        .join("local-path")
        .join("volumes")
        .join("pvc-1234");
    fs::create_dir_all(&pv).unwrap();
    fs::write(pv.join("existing.txt"), "tachyk-local-pv").unwrap();

    let destination = tmp.path().join("data");
    let dest = destination.to_str().unwrap();
    let volumes = vec![PodVolumeSpec {
        name: "data".to_string(),
        kind: "persistentVolumeClaim".to_string(),
        host_path: Some(pv.to_string_lossy().into_owned()),
        ..PodVolumeSpec::default()
    }];
    let pod_dir = pod_workdir_path(&work, "default", "pvc-writer");
    fs::create_dir_all(&pod_dir).unwrap();
    materialize_pod_volumes(&pod_dir.join("volumes"), &volumes).unwrap();

    let mut env = BTreeMap::new();
    env.insert(
        "TACHYK_VOLUMES_JSON".to_string(),
        serde_json::to_string(&volumes).unwrap(),
    );
    env.insert(
        "TACHYK_MOUNTS_JSON".to_string(),
        serde_json::json!([{"name": "data", "mount_path": dest}]).to_string(),
    );
    let p = pod(
        "pvc-writer",
        &format!(
            "cat '{dest}/existing.txt' && echo written-in-linux-ns > '{dest}/from-pod.txt' && echo PID=$$"
        ),
        env,
    );
    let (code, out) = run(&work, &p).await;
    assert_eq!(code, Some(0), "output: {out}");
    assert!(out.contains("tachyk-local-pv"), "output: {out}");
    assert!(out.contains("PID=1"), "workload must be PID 1: {out}");
    assert_eq!(
        fs::read_to_string(pv.join("from-pod.txt")).unwrap().trim(),
        "written-in-linux-ns"
    );
    // The bind mount must not leak into the host mount namespace.
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);

    // A second pod sees data written by the first one.
    let reader = pod(
        "pvc-writer",
        &format!("cat '{dest}/from-pod.txt'"),
        p.runtime_spec.env.clone(),
    );
    let (code, out) = run(&work, &reader).await;
    assert_eq!(code, Some(0), "output: {out}");
    assert!(out.contains("written-in-linux-ns"), "output: {out}");
}

#[tokio::test]
async fn linux_ns_honors_read_only_and_sub_path_mounts() {
    if !linux_ns_available() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    chmod_755(tmp.path());
    let work = tmp.path().join("work");
    let pv = tmp.path().join("pv-ro");
    fs::create_dir_all(pv.join("sub")).unwrap();
    fs::write(pv.join("sub").join("cfg.txt"), "sub-path-data").unwrap();

    let destination = tmp.path().join("cfg");
    let dest = destination.to_str().unwrap();
    let volumes = vec![PodVolumeSpec {
        name: "cfg".to_string(),
        kind: "persistentVolumeClaim".to_string(),
        host_path: Some(pv.to_string_lossy().into_owned()),
        ..PodVolumeSpec::default()
    }];
    let pod_dir = pod_workdir_path(&work, "default", "ro-pod");
    fs::create_dir_all(&pod_dir).unwrap();
    materialize_pod_volumes(&pod_dir.join("volumes"), &volumes).unwrap();

    let mut env = BTreeMap::new();
    env.insert(
        "TACHYK_VOLUMES_JSON".to_string(),
        serde_json::to_string(&volumes).unwrap(),
    );
    env.insert(
        "TACHYK_MOUNTS_JSON".to_string(),
        serde_json::json!([{"name": "cfg", "mount_path": dest, "sub_path": "sub", "read_only": true}])
            .to_string(),
    );
    let p = pod(
        "ro-pod",
        &format!(
            "cat '{dest}/cfg.txt'; if echo x > '{dest}/new.txt' 2>/dev/null; then echo WRITABLE; else echo READONLY; fi"
        ),
        env,
    );
    let (code, out) = run(&work, &p).await;
    assert_eq!(code, Some(0), "output: {out}");
    assert!(out.contains("sub-path-data"), "output: {out}");
    assert!(out.contains("READONLY"), "output: {out}");
    assert!(!pv.join("sub").join("new.txt").exists());
}

#[tokio::test]
async fn linux_ns_propagates_exit_code_and_child_signal() {
    if !linux_ns_available() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    chmod_755(tmp.path());
    let work = tmp.path().join("work");
    let (code, out) = run(&work, &pod("exit-code", "exit 7", BTreeMap::new())).await;
    println!("exit7 code: {code:?} {out}");
    assert_eq!(code, Some(7), "output: {out}");

    // The shell is PID 1 in the new PID namespace; a child killed by SIGKILL
    // makes it exit with 128 + signal, which must reach the agent unchanged.
    let (code, out) = run(
        &work,
        &pod(
            "signal",
            "sleep 30 & kill -KILL $!; wait $!",
            BTreeMap::new(),
        ),
    )
    .await;
    assert_eq!(code, Some(137), "output: {out}");
}
