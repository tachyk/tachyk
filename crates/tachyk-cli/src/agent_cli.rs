use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tachyk_agent::runtime::RuntimeMode;
use tachyk_agent::{AgentConfig, NodeAgent};
use tachyk_api::{Client, Endpoint};
use tachyk_scheduler::{
    PODS_PREFIX, Pod, PodPhase, PodRuntimeSpec, RestartPolicy, now_ns, pod_key,
};
use tachyk_store::WatchEventKind;

/// Overlay settings set from CLI flags; fall back to environment variables.
static OVERLAY_CLI: std::sync::OnceLock<tachyk_agent::overlay_sync::OverlaySettings> =
    std::sync::OnceLock::new();

/// Records overlay flags parsed by the CLI before the agent starts.
pub fn set_overlay_cli(settings: tachyk_agent::overlay_sync::OverlaySettings) {
    let _ = OVERLAY_CLI.set(settings);
}

/// CNI settings set from CLI flags; fall back to environment variables.
static CNI_CLI: std::sync::OnceLock<tachyk_net::cni::CniSettings> = std::sync::OnceLock::new();

/// Records CNI flags parsed by the CLI before the agent starts.
pub fn set_cni_cli(settings: tachyk_net::cni::CniSettings) {
    let _ = CNI_CLI.set(settings);
}

/// Image store mode set from CLI flags; falls back to TACHYK_IMAGE_STORE or Auto.
static IMAGE_STORE_CLI: std::sync::OnceLock<tachyk_agent::composefs::ImageStoreMode> =
    std::sync::OnceLock::new();

/// Records the `--image-store` flag parsed by the CLI before the agent starts.
pub fn set_image_store_cli(mode: tachyk_agent::composefs::ImageStoreMode) {
    let _ = IMAGE_STORE_CLI.set(mode);
}

fn image_store_mode() -> tachyk_agent::composefs::ImageStoreMode {
    if let Some(&mode) = IMAGE_STORE_CLI.get() {
        return mode;
    }
    std::env::var("TACHYK_IMAGE_STORE")
        .ok()
        .and_then(|v| tachyk_agent::composefs::ImageStoreMode::parse(&v).ok())
        .unwrap_or(tachyk_agent::composefs::ImageStoreMode::Auto)
}

/// Optional OCI registry mirror URL set from CLI flags; falls back to TACHYK_REGISTRY_MIRROR.
static REGISTRY_MIRROR_CLI: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// Records the `--registry-mirror` flag parsed by the CLI before the agent starts.
pub fn set_registry_mirror_cli(url: Option<String>) {
    let cleaned = url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let _ = REGISTRY_MIRROR_CLI.set(cleaned);
}

/// Node Problem Detector config set from CLI flags.
static NODE_PROBLEM_DETECTOR_CLI: std::sync::OnceLock<
    tachyk_agent::node_problem_detector::NodeProblemDetectorConfig,
> = std::sync::OnceLock::new();

/// Records Node Problem Detector CLI settings before the agent starts.
pub fn set_node_problem_detector_cli(
    cfg: tachyk_agent::node_problem_detector::NodeProblemDetectorConfig,
) {
    let _ = NODE_PROBLEM_DETECTOR_CLI.set(cfg);
}

fn node_problem_detector_config() -> tachyk_agent::node_problem_detector::NodeProblemDetectorConfig
{
    NODE_PROBLEM_DETECTOR_CLI.get().cloned().unwrap_or_default()
}

/// Opt-in cloud provider mode set from CLI flags (defaults to None).
static CLOUD_PROVIDER_CLI: std::sync::OnceLock<tachyk_agent::cloud_metadata::CloudProviderMode> =
    std::sync::OnceLock::new();

/// Records `--cloud-provider` parsed by the CLI before the agent starts.
pub fn set_cloud_provider_cli(mode: tachyk_agent::cloud_metadata::CloudProviderMode) {
    let _ = CLOUD_PROVIDER_CLI.set(mode);
}

fn cloud_provider_mode() -> tachyk_agent::cloud_metadata::CloudProviderMode {
    if let Some(&mode) = CLOUD_PROVIDER_CLI.get() {
        return mode;
    }
    std::env::var("TACHYK_CLOUD_PROVIDER")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(tachyk_agent::cloud_metadata::CloudProviderMode::None)
}

fn registry_mirror_url() -> Option<String> {
    if let Some(v) = REGISTRY_MIRROR_CLI.get() {
        return v.clone();
    }
    std::env::var("TACHYK_REGISTRY_MIRROR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// GPU / CDI settings set from CLI flags; fall back to environment variables.
static GPU_CLI: std::sync::OnceLock<tachyk_agent::gpu::GpuConfig> = std::sync::OnceLock::new();

/// Records GPU/CDI flags parsed by the CLI before the agent starts.
pub fn set_gpu_cli(cfg: tachyk_agent::gpu::GpuConfig) {
    let _ = GPU_CLI.set(cfg);
}

fn gpu_settings() -> tachyk_agent::gpu::GpuConfig {
    match GPU_CLI.get() {
        Some(cfg) => cfg.clone(),
        None => tachyk_agent::gpu::GpuConfig::from_env(),
    }
}

fn cni_settings() -> tachyk_net::cni::CniSettings {
    match CNI_CLI.get() {
        Some(s) => s.clone(),
        None => tachyk_net::cni::CniSettings::from_env().unwrap_or_else(|err| {
            eprintln!("cni: {err}; falling back to builtin");
            Default::default()
        }),
    }
}

fn overlay_settings() -> tachyk_agent::overlay_sync::OverlaySettings {
    match OVERLAY_CLI.get() {
        Some(s) => s.clone(),
        None => tachyk_agent::overlay_sync::OverlaySettings::from_env().unwrap_or_else(|err| {
            eprintln!("overlay: {err}; overlay disabled");
            Default::default()
        }),
    }
}

fn should_run_builtin_service_proxy() -> bool {
    #[cfg(target_os = "linux")]
    {
        (unsafe { libc::geteuid() }) == 0
            && std::env::var("TACHYK_AGENT_SERVICE_PROXY").as_deref() != Ok("0")
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Runs the agent until Ctrl-C, with overlay peer sync and built-in ClusterIP/NodePort
/// Service proxy reconciliation alongside it when enabled.
async fn run_with_overlay(
    agent: std::sync::Arc<NodeAgent>,
) -> Result<(), Box<dyn std::error::Error>> {
    let overlay = agent.start_overlay()?;
    if overlay.is_some() {
        println!(
            "overlay sync started: mode={} node={}",
            overlay_settings().mode.as_str(),
            agent.node_name()
        );
    }

    let (svc_stop_tx, svc_tasks) = if should_run_builtin_service_proxy() {
        let registry = tachyk_net::EndpointRegistry::new();
        let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
        let mut rx_sync = stop_tx.subscribe();
        let mut rx_proxy = stop_tx.subscribe();
        let ep = agent.endpoint().clone();
        let reg_sync = std::sync::Arc::clone(&registry);
        let sync_task = tokio::spawn(async move {
            tachyk_net::run_registry_sync(ep, reg_sync, async move {
                let _ = rx_sync.recv().await;
            })
            .await;
        });
        let svc_proxy = tachyk_net::ServiceProxyReconciler::new(
            registry,
            tachyk_net::ServiceProxyConfig {
                cluster_dns_ip: None,
                dns_target: None,
                masquerade_mark: 0x4000,
                enable_ebpf_lb: false,
                ..Default::default()
            },
        );
        let proxy_task = tokio::spawn(async move {
            svc_proxy
                .run(async move {
                    let _ = rx_proxy.recv().await;
                })
                .await;
        });
        println!(
            "service proxy started: node={} mode=builtin (ClusterIP/NodePort NAT)",
            agent.node_name()
        );
        (Some(stop_tx), Some((sync_task, proxy_task)))
    } else {
        (None, None)
    };

    let result = std::sync::Arc::clone(&agent)
        .run(async {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                match signal(SignalKind::terminate()) {
                    Ok(mut sigterm) => {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            _ = sigterm.recv() => {}
                        }
                    }
                    Err(_) => {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
        })
        .await;
    if let Some(tx) = svc_stop_tx {
        let _ = tx.send(());
    }
    if let Some((sync_task, proxy_task)) = svc_tasks {
        let _ = tokio::join!(sync_task, proxy_task);
    }
    if let Some(handle) = overlay {
        handle.shutdown().await;
    }
    result?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_agent_command_with_ip(
    addr: String,
    node: String,
    node_ip: Option<String>,
    cpu_m: Option<u64>,
    mem_mib: Option<u64>,
    runtime: String,
    work_dir: Option<PathBuf>,
    heartbeat_ms: u64,
    durable: bool,
    seccomp: bool,
    landlock: bool,
    extra_labels: BTreeMap<String, String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = Endpoint::parse(&addr)?;
    let runtime_mode: RuntimeMode = runtime.parse()?;
    let effective_ip = node_ip
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(tachyk_agent::detect_node_ip);
    let mut labels = extra_labels;
    labels.insert("tachyk.io/node-ip".to_string(), effective_ip.clone());
    let cfg = AgentConfig {
        endpoint,
        node_name: node,
        cpu_millis: cpu_m,
        mem_mib,
        labels,
        runtime_mode,
        work_dir: work_dir.unwrap_or_else(|| std::env::temp_dir().join("tachyk-agent-pods")),
        heartbeat_interval: Duration::from_millis(heartbeat_ms.max(250)),
        grace_period: Duration::from_secs(2),
        durable_status_updates: durable,
        overlay: overlay_settings(),
        cni: cni_settings(),
        enable_seccomp: seccomp,
        enable_landlock: landlock,
        harden_workloads: false,
        cgroup_root: None,
        image_store: image_store_mode(),
        registry_mirror: registry_mirror_url(),
        gpu: gpu_settings(),
        node_problem_detector: node_problem_detector_config(),
        cloud_provider: cloud_provider_mode(),
    };

    let agent = NodeAgent::new(cfg)?;
    let caps = agent.capabilities();
    let res = agent.host_resources();
    println!(
        "tachyk worker joined: node={} ip={effective_ip} endpoint={addr} cpu={}m mem={}MiB runtime={} (oci={} userns={} cgroups_v2={}/rw={})",
        agent.node_name(),
        res.cpu_millis,
        res.mem_mib,
        agent.active_backend().as_str(),
        caps.oci_binary.as_ref().map_or("none", |(n, _)| n.as_str()),
        caps.linux_user_pid_ns,
        caps.cgroups_v2_mounted,
        caps.cgroups_v2_writable,
    );
    run_with_overlay(agent).await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_agent_command(
    addr: String,
    node: String,
    cpu_m: Option<u64>,
    mem_mib: Option<u64>,
    runtime: String,
    work_dir: Option<PathBuf>,
    heartbeat_ms: u64,
    durable: bool,
    seccomp: bool,
    landlock: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = Endpoint::parse(&addr)?;
    let runtime_mode: RuntimeMode = runtime.parse()?;
    let cfg = AgentConfig {
        endpoint,
        node_name: node,
        cpu_millis: cpu_m,
        mem_mib,
        labels: BTreeMap::new(),
        runtime_mode,
        work_dir: work_dir.unwrap_or_else(|| std::env::temp_dir().join("tachyk-agent-pods")),
        heartbeat_interval: Duration::from_millis(heartbeat_ms.max(250)),
        grace_period: Duration::from_secs(2),
        durable_status_updates: durable,
        overlay: overlay_settings(),
        cni: cni_settings(),
        enable_seccomp: seccomp,
        enable_landlock: landlock,
        harden_workloads: landlock || seccomp,
        cgroup_root: None,
        image_store: image_store_mode(),
        registry_mirror: registry_mirror_url(),
        gpu: gpu_settings(),
        node_problem_detector: node_problem_detector_config(),
        cloud_provider: cloud_provider_mode(),
    };

    {
        let agent = NodeAgent::new(cfg)?;
        let caps = agent.capabilities();
        let res = agent.host_resources();
        println!(
            "tachyk agent started: node={} endpoint={addr} cpu={}m mem={}MiB runtime={} (oci={} userns={} cgroups_v2={}/rw={})",
            agent.node_name(),
            res.cpu_millis,
            res.mem_mib,
            agent.active_backend().as_str(),
            caps.oci_binary.as_ref().map_or("none", |(n, _)| n.as_str()),
            caps.linux_user_pid_ns,
            caps.cgroups_v2_mounted,
            caps.cgroups_v2_writable,
        );
        run_with_overlay(agent).await
    }
}

fn percentile_ms(sorted_us: &[f64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() as f64 - 1.0) * p).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)] / 1000.0
}

pub async fn run_bench_agent(
    addr: String,
    pods: usize,
    sequential: bool,
    cmd: String,
    args: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = Endpoint::parse(&addr)?;
    {
        let ns = format!("bench-{}", now_ns() % 1_000_000);
        let mut writer = Client::connect(&endpoint).await?;
        let watch_cli = Client::connect(&endpoint).await?;
        let mut stream = watch_cli.watch(PODS_PREFIX).await?;

        let mut latencies_us = Vec::with_capacity(pods);
        let t_all = Instant::now();

        if sequential {
            for i in 0..pods {
                let name = format!("seq-{i:04}");
                let key = pod_key(&ns, &name);
                let pod = Pod {
                    namespace: ns.clone(),
                    name,
                    cpu_millis: 10,
                    mem_mib: 16,
                    phase: PodPhase::Pending,
                    created_at_ns: now_ns(),
                    runtime_spec: PodRuntimeSpec {
                        command: vec![cmd.clone()],
                        args: args.clone(),
                        env: BTreeMap::new(),
                        restart_policy: RestartPolicy::Never,
                    },
                    ..Pod::default()
                };
                let t0 = Instant::now();
                writer.put(key.as_bytes(), &pod.encode(), false).await?;
                loop {
                    let ev = stream.recv().await?;
                    if ev.kind == WatchEventKind::Put
                        && ev.key.as_ref() == key.as_bytes()
                        && let Some(val) = &ev.value
                        && let Ok(p) = Pod::decode(val)
                    {
                        if p.phase == PodPhase::Succeeded {
                            latencies_us.push(t0.elapsed().as_secs_f64() * 1e6);
                            break;
                        } else if p.phase == PodPhase::Failed {
                            return Err(format!(
                                "pod {key} failed with exit_code={:?}",
                                p.runtime_status.exit_code
                            )
                            .into());
                        }
                    }
                }
            }
        } else {
            let mut starts = std::collections::HashMap::with_capacity(pods);
            for i in 0..pods {
                let name = format!("burst-{i:04}");
                let key = pod_key(&ns, &name);
                let pod = Pod {
                    namespace: ns.clone(),
                    name,
                    cpu_millis: 10,
                    mem_mib: 16,
                    phase: PodPhase::Pending,
                    created_at_ns: now_ns(),
                    runtime_spec: PodRuntimeSpec {
                        command: vec![cmd.clone()],
                        args: args.clone(),
                        env: BTreeMap::new(),
                        restart_policy: RestartPolicy::Never,
                    },
                    ..Pod::default()
                };
                starts.insert(key.clone(), Instant::now());
                writer.put(key.as_bytes(), &pod.encode(), false).await?;
            }

            let mut done = 0usize;
            while done < pods {
                let ev = stream.recv().await?;
                if ev.kind == WatchEventKind::Put {
                    let k = String::from_utf8_lossy(&ev.key).into_owned();
                    if let Some(t0) = starts.get(&k)
                        && let Some(val) = &ev.value
                        && let Ok(p) = Pod::decode(val)
                    {
                        if p.phase == PodPhase::Succeeded {
                            latencies_us.push(t0.elapsed().as_secs_f64() * 1e6);
                            starts.remove(&k);
                            done += 1;
                        } else if p.phase == PodPhase::Failed {
                            return Err(format!(
                                "pod {k} failed with exit_code={:?}",
                                p.runtime_status.exit_code
                            )
                            .into());
                        }
                    }
                }
            }
        }

        let elapsed = t_all.elapsed().as_secs_f64();
        latencies_us.sort_by(|a, b| a.total_cmp(b));
        let mode_label = if sequential { "sequential" } else { "burst" };
        println!(
            "tachyk_agent_{mode_label} | endpoint={addr} pods={pods} | throughput={:.1} pods/s | p50={:.2} ms | p95={:.2} ms | p99={:.2} ms | total={:.3}s",
            pods as f64 / elapsed.max(1e-9),
            percentile_ms(&latencies_us, 0.50),
            percentile_ms(&latencies_us, 0.95),
            percentile_ms(&latencies_us, 0.99),
            elapsed
        );
        Ok(())
    }
}
