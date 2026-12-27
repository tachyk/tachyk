use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use tachyk_agent::cgroup::cgroup_enforcement_totals;
use tachyk_agent::runtime::{
    RuntimeBackendKind, WorkloadIsolationOptions, cleanup_pod_cgroup,
    spawn_pod_process_with_isolation, terminate_process_group,
};
use tachyk_agent::{AgentConfig, NodeAgent};
use tachyk_scheduler::{Pod, PodRuntimeSpec};
use tempfile::TempDir;

fn test_pod(name: &str, cpu_millis: u64, mem_mib: u64, cmd: Vec<&str>) -> Pod {
    Pod {
        namespace: "isolation-test".to_string(),
        name: name.to_string(),
        cpu_millis,
        mem_mib,
        runtime_spec: PodRuntimeSpec {
            command: cmd.into_iter().map(String::from).collect(),
            ..PodRuntimeSpec::default()
        },
        ..Pod::default()
    }
}

#[tokio::test]
async fn workload_spawn_applies_cgroup_v2_limits_attaches_pid_and_cleans_up() {
    let work_dir = TempDir::new().unwrap();
    let cg_root = TempDir::new().unwrap();
    let (enforced_before, _) = cgroup_enforcement_totals();

    let pod = test_pod("cg-app", 500, 128, vec!["/bin/sleep", "30"]);
    let isolation = WorkloadIsolationOptions {
        enable_seccomp: false,
        cgroup_root: Some(cg_root.path().to_path_buf()),
    };

    let mut spawned = spawn_pod_process_with_isolation(
        &RuntimeBackendKind::Sandbox,
        work_dir.path(),
        "node-cg",
        &pod,
        &isolation,
    )
    .expect("spawn workload with cgroup root");

    let (enforced_after, _) = cgroup_enforcement_totals();
    assert!(
        enforced_after > enforced_before,
        "expected enforced cgroup counter to increment ({enforced_before} -> {enforced_after})"
    );

    let cg_dir = spawned
        .cgroup_dir
        .clone()
        .expect("cgroup_dir should be populated when cgroup root is writable");
    assert!(cg_dir.exists(), "cgroup dir must exist while pod runs");

    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.max"))
            .unwrap()
            .trim(),
        (128u64 * 1024 * 1024).to_string()
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.high"))
            .unwrap()
            .trim(),
        ((128u64 * 1024 * 1024 * 85) / 100).to_string()
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("cpu.max")).unwrap().trim(),
        "50000 100000"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("pids.max")).unwrap().trim(),
        "512"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("cgroup.procs"))
            .unwrap()
            .trim(),
        spawned.pid.to_string()
    );

    terminate_process_group(
        &mut spawned.child,
        spawned.pgid,
        Duration::from_secs(2),
        spawned.oci_cleanup.as_ref(),
    )
    .await;

    // On a mock filesystem directory, remove control files first to mirror kernel cgroupfs
    // where rmdir removes an empty cgroup directory once all processes exit.
    for f in [
        "memory.high",
        "memory.max",
        "cpu.max",
        "pids.max",
        "cgroup.procs",
    ] {
        let _ = fs::remove_file(cg_dir.join(f));
    }
    cleanup_pod_cgroup(Some(&cg_dir));
    assert!(
        !cg_dir.exists(),
        "cgroup directory must be removed on workload teardown"
    );
}

#[tokio::test]
async fn workload_spawn_degrades_gracefully_on_unwritable_cgroup_root() {
    let work_dir = TempDir::new().unwrap();
    let blocker = work_dir.path().join("not-a-dir");
    fs::write(&blocker, b"file").unwrap();
    let (_, fallback_before) = cgroup_enforcement_totals();

    let pod = test_pod("cg-fallback", 250, 64, vec!["/bin/true"]);
    let isolation = WorkloadIsolationOptions {
        enable_seccomp: false,
        cgroup_root: Some(blocker),
    };

    let mut spawned = spawn_pod_process_with_isolation(
        &RuntimeBackendKind::Sandbox,
        work_dir.path(),
        "node-cg",
        &pod,
        &isolation,
    )
    .expect("workload must still spawn when cgroup root is unwritable");

    let status = spawned.child.wait().await.unwrap();
    assert!(status.success());
    assert!(spawned.cgroup_dir.is_none());

    let (_, fallback_after) = cgroup_enforcement_totals();
    assert!(
        fallback_after > fallback_before,
        "expected fallback cgroup counter to increment ({fallback_before} -> {fallback_after})"
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn workload_spawn_enforces_seccomp_bpf_filter_on_child_process() {
    if !tachyk_api::probe_seccomp_available() {
        return;
    }

    let work_dir = TempDir::new().unwrap();
    let isolation_on = WorkloadIsolationOptions {
        enable_seccomp: true,
        cgroup_root: None,
    };

    // 1. Verify /proc/self/status inside the spawned workload reports NoNewPrivs: 1 and Seccomp: 2.
    let status_pod = test_pod(
        "seccomp-status",
        0,
        0,
        vec![
            "/bin/sh",
            "-c",
            "grep -E '^(Seccomp|NoNewPrivs):' /proc/self/status",
        ],
    );
    let mut spawned = spawn_pod_process_with_isolation(
        &RuntimeBackendKind::Sandbox,
        work_dir.path(),
        "node-seccomp",
        &status_pod,
        &isolation_on,
    )
    .expect("spawn workload with seccomp enabled");
    assert!(spawned.seccomp_enforced);

    let status = spawned.child.wait().await.unwrap();
    assert!(status.success());
    let out = fs::read_to_string(&spawned.stdout_log).unwrap();
    assert!(
        out.contains("NoNewPrivs:	1"),
        "expected NoNewPrivs: 1 in child /proc/self/status, got:
{out}"
    );
    assert!(
        out.contains("Seccomp:	2"),
        "expected Seccomp: 2 (SECCOMP_MODE_FILTER) in child /proc/self/status, got:
{out}"
    );

    // 2. Verify a denied syscall (SYS_unshare with flags=0, which is a no-op when unfiltered)
    //    returns EPERM inside the seccomp-filtered workload child process.
    let unshare_bin = PathBuf::from("/usr/bin/unshare");
    if unshare_bin.exists() {
        let baseline_pod = test_pod(
            "seccomp-unshare-off",
            0,
            0,
            vec!["/usr/bin/unshare", "/bin/true"],
        );
        let mut baseline = spawn_pod_process_with_isolation(
            &RuntimeBackendKind::Sandbox,
            work_dir.path(),
            "node-seccomp",
            &baseline_pod,
            &WorkloadIsolationOptions::default(),
        )
        .unwrap();
        let base_st = baseline.child.wait().await.unwrap();
        assert!(
            base_st.success(),
            "unfiltered unshare(0) should succeed as baseline"
        );

        let filtered_pod = test_pod(
            "seccomp-unshare-on",
            0,
            0,
            vec!["/usr/bin/unshare", "/bin/true"],
        );
        let mut filtered = spawn_pod_process_with_isolation(
            &RuntimeBackendKind::Sandbox,
            work_dir.path(),
            "node-seccomp",
            &filtered_pod,
            &isolation_on,
        )
        .unwrap();
        let filt_st = filtered.child.wait().await.unwrap();
        let err_out = fs::read_to_string(&filtered.stderr_log).unwrap();
        assert!(
            !filt_st.success(),
            "seccomp-filtered child must be denied SYS_unshare"
        );
        assert!(
            err_out.contains("Operation not permitted"),
            "expected EPERM ('Operation not permitted') from seccomp filter, got:
{err_out}"
        );
    }
}

#[test]
fn agent_config_seccomp_records_prometheus_metric() {
    let work_dir = TempDir::new().unwrap();
    let _agent = NodeAgent::new(AgentConfig {
        work_dir: work_dir.path().to_path_buf(),
        enable_seccomp: true,
        ..AgentConfig::default()
    })
    .unwrap();
    assert_eq!(
        tachyk_api::is_agent_seccomp_enforced(),
        tachyk_api::probe_seccomp_available()
    );
}
