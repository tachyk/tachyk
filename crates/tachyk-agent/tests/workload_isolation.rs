use std::fs;
use std::path::{Path, PathBuf};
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
        ..WorkloadIsolationOptions::default()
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
        ..WorkloadIsolationOptions::default()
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
        ..WorkloadIsolationOptions::default()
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
        let base_err = fs::read_to_string(&baseline.stderr_log).unwrap_or_default();
        // Container hosts such as Docker apply their own seccomp profile, which
        // denies SYS_unshare before the workload starts. In that environment the
        // unfiltered baseline cannot succeed, so the denial comparison below
        // cannot distinguish the workload filter from the host filter. The
        // Seccomp: 2 and NoNewPrivs: 1 checks above still verify the filter.
        if !base_st.success() && base_err.contains("Operation not permitted") {
            eprintln!(
                "skipping unshare denial check: the surrounding runtime denies unshare: {base_err}"
            );
            return;
        }
        assert!(
            base_st.success(),
            "unfiltered unshare(0) should succeed as baseline, stderr: {base_err}"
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

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_spawn_enforces_landlock_filesystem_confinement_on_child_process() {
    if tachyk_api::probe_landlock_abi_version() == 0 {
        return;
    }

    let work_dir = TempDir::new().unwrap();
    let forbidden_dir = TempDir::new().unwrap();
    let secret_file = forbidden_dir.path().join("host-secret.txt");
    fs::write(&secret_file, b"classified-host-secret").unwrap();
    let escape_file = forbidden_dir.path().join("escape.txt");

    let isolation = WorkloadIsolationOptions {
        enable_landlock: true,
        ..WorkloadIsolationOptions::default()
    };

    // 1. Allowed writes & reads inside the pod's own workdir succeed.
    let allowed_pod = test_pod(
        "landlock-allowed",
        0,
        0,
        vec![
            "/bin/sh",
            "-c",
            "printf 'hello-pod' > local.txt && cat local.txt",
        ],
    );
    let mut spawned = spawn_pod_process_with_isolation(
        &RuntimeBackendKind::Sandbox,
        work_dir.path(),
        "node-landlock",
        &allowed_pod,
        &isolation,
    )
    .expect("spawn workload with landlock enabled");
    assert!(spawned.landlock_enforced);
    let st = spawned.child.wait().await.unwrap();
    assert!(
        st.success(),
        "pod workdir R/W should succeed under Landlock"
    );
    assert_eq!(
        fs::read_to_string(&spawned.stdout_log).unwrap(),
        "hello-pod"
    );

    // 2. Reading a file outside the pod allow-list must fail with EACCES.
    let deny_read_cmd = format!("cat {}", secret_file.display());
    let deny_read_pod = test_pod(
        "landlock-deny-read",
        0,
        0,
        vec!["/bin/sh", "-c", &deny_read_cmd],
    );
    let mut deny_read = spawn_pod_process_with_isolation(
        &RuntimeBackendKind::Sandbox,
        work_dir.path(),
        "node-landlock",
        &deny_read_pod,
        &isolation,
    )
    .unwrap();
    assert!(deny_read.landlock_enforced);
    let st = deny_read.child.wait().await.unwrap();
    assert!(
        !st.success(),
        "reading outside Landlock allow-list must be denied"
    );
    let err_out = fs::read_to_string(&deny_read.stderr_log).unwrap();
    assert!(
        err_out.contains("Permission denied") || err_out.contains("cannot open"),
        "expected Permission denied on forbidden read, got: {err_out}"
    );

    // 3. Writing outside the pod allow-list must fail with EACCES.
    let deny_write_cmd = format!("printf 'pwn' > {}", escape_file.display());
    let deny_write_pod = test_pod(
        "landlock-deny-write",
        0,
        0,
        vec!["/bin/sh", "-c", &deny_write_cmd],
    );
    let mut deny_write = spawn_pod_process_with_isolation(
        &RuntimeBackendKind::Sandbox,
        work_dir.path(),
        "node-landlock",
        &deny_write_pod,
        &isolation,
    )
    .unwrap();
    assert!(deny_write.landlock_enforced);
    let st = deny_write.child.wait().await.unwrap();
    assert!(
        !st.success(),
        "writing outside Landlock allow-list must be denied"
    );
    assert!(
        !escape_file.exists(),
        "escape file must not be created under Landlock"
    );

    // 4. Verify enforcement counter is reflected in Prometheus metrics.
    let (enforced_total, _) = tachyk_api::landlock_workload_enforcement_totals();
    assert!(enforced_total >= 3);
    let reg = tachyk_agent::metrics::MetricsRegistry::new();
    let prom = tachyk_agent::metrics::render_agent_prometheus(&reg, None);
    assert!(prom.contains("tachyk_landlock_enforcements_total{result=\"enforced\"}"));
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[tokio::test]
async fn workload_spawn_defense_in_depth_landlock_seccomp_and_process_hardening() {
    if tachyk_api::probe_landlock_abi_version() == 0 || !tachyk_api::probe_seccomp_available() {
        return;
    }

    let work_dir = TempDir::new().unwrap();
    let forbidden_dir = TempDir::new().unwrap();
    let secret_file = forbidden_dir.path().join("secret.key");
    fs::write(&secret_file, b"key-material").unwrap();

    let isolation = WorkloadIsolationOptions {
        enable_seccomp: true,
        enable_landlock: true,
        disable_dumpable: true,
        drop_bounding_caps: true,
        cgroup_root: None,
        ..WorkloadIsolationOptions::default()
    };

    // Verify Landlock + Seccomp + PR_SET_DUMPABLE(0) compose cleanly in pre_exec:
    // - /proc/self/status reports NoNewPrivs: 1 and Seccomp: 2
    // - Forbidden file outside workdir is denied by Landlock
    // - Local workdir write succeeds
    let script = format!(
        "printf 'ok' > work.txt && grep -E '^(Seccomp|NoNewPrivs):' /proc/self/status && ! cat {} 2>/dev/null",
        secret_file.display()
    );
    let pod = test_pod("defense-in-depth", 0, 0, vec!["/bin/sh", "-c", &script]);
    let mut spawned = spawn_pod_process_with_isolation(
        &RuntimeBackendKind::Sandbox,
        work_dir.path(),
        "node-hardened",
        &pod,
        &isolation,
    )
    .expect("spawn fully hardened workload");
    assert!(spawned.landlock_enforced);
    assert!(spawned.seccomp_enforced);

    let st = spawned.child.wait().await.unwrap();
    assert!(st.success(), "hardened workload script should succeed");
    let out = fs::read_to_string(&spawned.stdout_log).unwrap();
    assert!(out.contains("NoNewPrivs:\t1"), "got: {out}");
    assert!(out.contains("Seccomp:\t2"), "got: {out}");
}

#[tokio::test]
async fn agent_config_landlock_updates_prometheus_metric() {
    let work_dir = TempDir::new().unwrap();
    let _agent = NodeAgent::new(AgentConfig {
        endpoint: tachyk_api::Endpoint::Tcp("127.0.0.1:1".parse().unwrap()),
        node_name: "node-landlock-metric".to_string(),
        work_dir: work_dir.path().to_path_buf(),
        enable_landlock: true,
        harden_workloads: true,
        ..AgentConfig::default()
    })
    .unwrap();

    let reg = tachyk_agent::metrics::MetricsRegistry::new();
    let prom = tachyk_agent::metrics::render_agent_prometheus(&reg, None);
    let expected = if tachyk_api::probe_landlock_abi_version() > 0 {
        "tachyk_landlock_enforced{component=\"agent\"} 1"
    } else {
        "tachyk_landlock_enforced{component=\"agent\"} 0"
    };
    assert!(
        prom.contains(expected),
        "expected {expected} in agent prometheus output, got:\n{prom}"
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[ignore = "release-mode workload spawn overhead benchmark; run with --release -- --ignored --nocapture"]
#[tokio::test]
async fn bench_workload_spawn_landlock_seccomp_overhead() {
    use std::time::Instant;
    if tachyk_api::probe_landlock_abi_version() == 0 || !tachyk_api::probe_seccomp_available() {
        return;
    }

    const ITERS: usize = 40;
    let work_dir = TempDir::new().unwrap();

    async fn measure(
        work_dir: &Path,
        label: &str,
        isolation: &WorkloadIsolationOptions,
    ) -> (f64, f64) {
        let mut samples_us = Vec::with_capacity(ITERS);
        for i in 0..ITERS {
            let name = format!("bench-{label}-{i}");
            let pod = test_pod(&name, 0, 0, vec!["/bin/true"]);
            let t0 = Instant::now();
            let mut spawned = spawn_pod_process_with_isolation(
                &RuntimeBackendKind::Sandbox,
                work_dir,
                "node-bench",
                &pod,
                isolation,
            )
            .expect("spawn bench pod");
            let st = spawned.child.wait().await.unwrap();
            assert!(st.success());
            samples_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
        }
        samples_us.sort_by(f64::total_cmp);
        let median = samples_us[samples_us.len() / 2];
        let mean = samples_us.iter().sum::<f64>() / samples_us.len() as f64;
        (median, mean)
    }

    let (base_med, base_mean) = measure(
        work_dir.path(),
        "base",
        &WorkloadIsolationOptions::default(),
    )
    .await;
    let (ll_med, ll_mean) = measure(
        work_dir.path(),
        "ll",
        &WorkloadIsolationOptions {
            enable_landlock: true,
            ..WorkloadIsolationOptions::default()
        },
    )
    .await;
    let (full_med, full_mean) = measure(
        work_dir.path(),
        "full",
        &WorkloadIsolationOptions {
            enable_landlock: true,
            enable_seccomp: true,
            disable_dumpable: true,
            drop_bounding_caps: true,
            cgroup_root: None,
            ..WorkloadIsolationOptions::default()
        },
    )
    .await;

    println!(
        "KERNEL_PHASE4_BENCH iters={ITERS} abi={} baseline_med_us={base_med:.1} baseline_mean_us={base_mean:.1} landlock_med_us={ll_med:.1} landlock_mean_us={ll_mean:.1} full_med_us={full_med:.1} full_mean_us={full_mean:.1} landlock_delta_us={:.1} full_delta_us={:.1}",
        tachyk_api::probe_landlock_abi_version(),
        ll_med - base_med,
        full_med - base_med,
    );
}

/// Fails closed in the defensive security CI suite when the runner kernel does
/// not expose Seccomp-BPF or Landlock, because the enforcement tests above
/// return early (and would silently pass) on such kernels.
#[cfg(target_os = "linux")]
#[test]
fn security_ci_requires_seccomp_and_landlock_support() {
    if std::env::var_os("TACHYK_REQUIRE_SANDBOX").is_none() {
        return;
    }
    assert!(
        tachyk_api::probe_seccomp_available(),
        "Seccomp-BPF is not available on this kernel"
    );
    assert!(
        tachyk_api::probe_landlock_abi_version() > 0,
        "Landlock is not available on this kernel"
    );
}
