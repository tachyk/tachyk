pub mod cgroup;
pub mod cloud_metadata;
pub mod composefs;
pub mod csi;
pub mod env;
pub mod gpu;
pub mod idmap;
pub mod image_signature;
pub mod metrics;
pub mod node_problem_detector;
pub mod oci_image;
pub mod overlay_sync;
#[cfg(target_os = "linux")]
pub mod pod_netlink;
pub mod pod_netns;
pub mod probes;
pub mod psi_eviction;
pub mod registry_mirror;
pub mod runtime;
pub mod streams;
pub mod volumes;

use crate::streams::PodLogRegistry;

use crate::probes::{
    InitContainerSpec, PodLifecycleConfig, PodProbeConfig, PodReadinessRegistry, ProbeRunner,
    execute_lifecycle_hook, execute_post_start_hook, run_init_containers,
};
use crate::runtime::{
    ContainerVolumeMount, HostResources, RuntimeBackendKind, RuntimeCapabilities, RuntimeMode,
    WorkloadIsolationOptions, cleanup_pod_cgroup, detect_host_resources,
    materialize_volumes_from_env, pod_workdir_path, sanitize_path_component,
    spawn_pod_process_in_workdir_with_isolation, spawn_pod_process_with_isolation,
    terminate_process_group, unmount_overlay_rootfs, wait_for_oci_state_ready,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::{ApiError, Client, Endpoint};
use tachyk_scheduler::{Node, PODS_PREFIX, Pod, PodPhase, RestartPolicy, node_key, now_ms};
use tachyk_store::WatchEventKind;
use thiserror::Error;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("API error: {0}")]
    Api(#[from] ApiError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Detects the preferred non-loopback IPv4 address for this node.
/// Checks `TACHYK_NODE_IP` first, then probes the host default route via a non-sending UDP socket,
/// falling back to `127.0.0.1` in isolated/offline environments.
pub fn detect_node_ip() -> String {
    if let Ok(ip) = std::env::var("TACHYK_NODE_IP") {
        let trimmed = ip.trim();
        if !trimmed.is_empty() && trimmed.parse::<std::net::IpAddr>().is_ok() {
            return trimmed.to_string();
        }
    }
    for target in ["8.8.8.8:80", "1.1.1.1:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
            && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
            && !local.ip().is_loopback()
            && !local.ip().is_unspecified()
        {
            return local.ip().to_string();
        }
    }
    "127.0.0.1".to_string()
}

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub endpoint: Endpoint,
    pub node_name: String,
    pub cpu_millis: Option<u64>,
    pub mem_mib: Option<u64>,
    pub labels: BTreeMap<String, String>,
    pub runtime_mode: RuntimeMode,
    pub work_dir: PathBuf,
    pub heartbeat_interval: Duration,
    pub grace_period: Duration,
    pub durable_status_updates: bool,
    /// Multi-node overlay settings (disabled by default).
    pub overlay: overlay_sync::OverlaySettings,
    /// Pod CNI provider settings (`builtin` tachyk-net or `external` Bring-Your-Own-CNI).
    pub cni: tachyk_net::cni::CniSettings,
    /// Enable Linux Seccomp-BPF syscall filtering for spawned workloads (`--seccomp`).
    pub enable_seccomp: bool,
    /// Enable Linux Landlock LSM filesystem confinement for spawned workloads (`--landlock`).
    pub enable_landlock: bool,
    /// Enable process hardening (`PR_SET_DUMPABLE(0)` + bounding capability drops) for workloads.
    pub harden_workloads: bool,
    /// Optional cgroup v2 root directory override (defaults to `/sys/fs/cgroup/tachyk`).
    pub cgroup_root: Option<PathBuf>,
    /// Container image rootfs storage driver (`auto`, `composefs`, or `overlayfs`).
    pub image_store: composefs::ImageStoreMode,
    /// Optional OCI registry mirror URL tried before upstream registries (`--registry-mirror`).
    pub registry_mirror: Option<String>,
    /// Zero-config NVIDIA CDI / GPU auto-detection and time-slicing settings.
    pub gpu: gpu::GpuConfig,
    /// Built-in Node Problem Detector configuration.
    pub node_problem_detector: node_problem_detector::NodeProblemDetectorConfig,
    /// Opt-in cloud provider metadata discovery mode (`none` by default).
    pub cloud_provider: cloud_metadata::CloudProviderMode,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            endpoint: Endpoint::Unix(PathBuf::from("/tmp/tachyk.sock")),
            node_name: "node-local".to_string(),
            cpu_millis: None,
            mem_mib: None,
            labels: BTreeMap::new(),
            runtime_mode: RuntimeMode::Auto,
            work_dir: std::env::temp_dir().join("tachyk-agent-pods"),
            heartbeat_interval: Duration::from_secs(5),
            grace_period: Duration::from_secs(2),
            durable_status_updates: false,
            overlay: overlay_sync::OverlaySettings::default(),
            cni: tachyk_net::cni::CniSettings::default(),
            enable_seccomp: false,
            enable_landlock: false,
            harden_workloads: false,
            cgroup_root: None,
            image_store: composefs::ImageStoreMode::Auto,
            registry_mirror: None,
            gpu: gpu::GpuConfig::default(),
            node_problem_detector: node_problem_detector::NodeProblemDetectorConfig::default(),
            cloud_provider: cloud_metadata::CloudProviderMode::None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerSpecInput {
    pub name: String,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub volume_mounts: Vec<ContainerVolumeMount>,
    #[serde(default)]
    pub restart_policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerLastTerminated {
    pub exit_code: i32,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default)]
    pub finished_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerRuntimeStatus {
    pub name: String,
    pub image: String,
    pub state: String,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub started: bool,
    #[serde(default)]
    pub restart_count: u32,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub started_at_ms: u64,
    #[serde(default)]
    pub finished_at_ms: u64,
    #[serde(default)]
    pub log_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_terminated: Option<ContainerLastTerminated>,
}

struct RunningPodEntry {
    cancel_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

pub struct NodeAgent {
    cfg: AgentConfig,
    caps: RuntimeCapabilities,
    backend: RuntimeBackendKind,
    resources: HostResources,
    running: Mutex<HashMap<String, RunningPodEntry>>,
    /// Pods whose stop has started but whose preStop hook and network namespace
    /// teardown have not finished. A graceful Kubernetes delete removes the
    /// native pod record immediately, so these keys are absent from the store
    /// while the hook still needs the pod network namespace.
    stopping: Mutex<std::collections::HashSet<String>>,
    status_client: Mutex<Option<Client>>,
    readiness: Arc<PodReadinessRegistry>,
    logs: Arc<PodLogRegistry>,
    container_stdins: Arc<crate::streams::ContainerStdinRegistry>,
    overlay_mode: overlay_sync::OverlayMode,
    pod_ipam: Arc<overlay_sync::NodePodIpam>,
    external_cni: Option<Arc<tachyk_net::cni::ExternalCniRunner>>,
    external_cni_results:
        Mutex<HashMap<String, (tachyk_net::cni::CniInvocation, tachyk_net::cni::CniResult)>>,
    gpu_manager: Arc<gpu::GpuDeviceManager>,
    cloud_metadata: Mutex<Option<cloud_metadata::CloudNodeMetadata>>,
}

impl NodeAgent {
    pub fn new(cfg: AgentConfig) -> Result<Arc<Self>, AgentError> {
        crate::runtime::prepare_container_workdir_dirs(&cfg.work_dir, &cfg.work_dir)?;
        let caps = RuntimeCapabilities::probe();
        let backend = caps.select_backend(cfg.runtime_mode);
        let detected = detect_host_resources();
        let resources = HostResources {
            cpu_millis: cfg.cpu_millis.unwrap_or(detected.cpu_millis),
            mem_mib: cfg.mem_mib.unwrap_or(detected.mem_mib),
        };
        if cfg.enable_seccomp {
            let enforced = tachyk_api::probe_seccomp_available();
            tachyk_api::record_seccomp_enforced("agent", enforced);
        }
        if cfg.enable_landlock {
            let enforced = tachyk_api::probe_landlock_abi_version() > 0;
            tachyk_api::record_landlock_enforced("agent", enforced);
        }
        let external_cni = if cfg.cni.mode.is_external() {
            Some(Arc::new(tachyk_net::cni::ExternalCniRunner::from_settings(
                &cfg.cni,
            )))
        } else {
            None
        };
        // In external CNI mode, disable built-in overlay/IPAM so external CNI plugins
        // (Cilium, Calico, Flannel, Multus) own pod IPAM and routing without conflict.
        let overlay_mode = if cfg.cni.mode.is_external() {
            overlay_sync::OverlayMode::None
        } else if cfg.overlay.wg_auto_mesh && cfg.overlay.mode == overlay_sync::OverlayMode::None {
            overlay_sync::OverlayMode::Wireguard
        } else {
            cfg.overlay.mode
        };
        let gpu_manager = gpu::GpuDeviceManager::discover(&cfg.gpu);
        Ok(Arc::new(Self {
            cfg,
            caps,
            backend,
            resources,
            running: Mutex::new(HashMap::new()),
            stopping: Mutex::new(std::collections::HashSet::new()),
            status_client: Mutex::new(None),
            readiness: PodReadinessRegistry::new(),
            logs: PodLogRegistry::new(),
            container_stdins: Arc::new(crate::streams::ContainerStdinRegistry::new()),
            overlay_mode,
            pod_ipam: Arc::new(overlay_sync::NodePodIpam::new()),
            external_cni,
            external_cni_results: Mutex::new(HashMap::new()),
            gpu_manager,
            cloud_metadata: Mutex::new(None),
        }))
    }

    pub fn capabilities(&self) -> &RuntimeCapabilities {
        &self.caps
    }

    pub fn active_backend(&self) -> &RuntimeBackendKind {
        &self.backend
    }

    pub fn host_resources(&self) -> HostResources {
        self.resources
    }

    pub fn node_name(&self) -> &str {
        &self.cfg.node_name
    }

    fn isolation_options(&self) -> WorkloadIsolationOptions {
        WorkloadIsolationOptions {
            enable_seccomp: self.cfg.enable_seccomp,
            enable_landlock: self.cfg.enable_landlock,
            disable_dumpable: self.cfg.harden_workloads,
            drop_bounding_caps: self.cfg.harden_workloads,
            cgroup_root: self.cfg.cgroup_root.clone(),
            image_store: self.cfg.image_store,
        }
    }

    /// Pod IPAM bound to this node's assigned \`spec.podCIDR\` (local default until known).
    pub fn pod_ipam(&self) -> Arc<overlay_sync::NodePodIpam> {
        Arc::clone(&self.pod_ipam)
    }

    /// Returns the control-plane endpoint configured for this node agent.
    pub fn endpoint(&self) -> &Endpoint {
        &self.cfg.endpoint
    }

    /// Returns true when the agent should allocate from built-in IPAM and configure
    /// per-pod Linux network namespaces attached to `tachyk-br0`.
    fn use_builtin_pod_netns(&self) -> bool {
        if self.overlay_mode.is_enabled() {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            if self.external_cni.is_none()
                && unsafe { libc::geteuid() } == 0
                && std::env::var("TACHYK_AGENT_BUILTIN_NETNS").as_deref() != Ok("0")
            {
                return true;
            }
        }
        false
    }

    /// Starts overlay peer synchronization when overlay networking is enabled.
    /// Returns \`Ok(None)\` and spawns nothing when the overlay mode is \`none\`.
    /// Active CNI settings (`builtin` tachyk-net or `external` Bring-Your-Own-CNI).
    pub fn cni_settings(&self) -> &tachyk_net::cni::CniSettings {
        &self.cfg.cni
    }

    /// Returns true when built-in `tachyk-net` IPAM and overlay are active (false in `--cni=external`).
    pub fn is_builtin_cni_enabled(&self) -> bool {
        !self.cfg.cni.mode.is_external()
    }

    pub fn start_overlay(&self) -> Result<Option<overlay_sync::OverlayHandle>, String> {
        if self.cfg.cni.mode.is_external() {
            return Ok(None);
        }
        let mut overlay = self.cfg.overlay.clone();
        if overlay.wg_auto_mesh && overlay.wg_private_key_file.is_none() {
            overlay.wg_private_key_file = Some(self.cfg.work_dir.join("wg-mesh.key"));
        }
        overlay_sync::start_overlay(
            self.cfg.endpoint.clone(),
            self.cfg.node_name.clone(),
            overlay,
            Arc::clone(&self.pod_ipam),
        )
    }

    pub fn readiness_registry(&self) -> Arc<PodReadinessRegistry> {
        Arc::clone(&self.readiness)
    }

    pub fn log_registry(&self) -> Arc<PodLogRegistry> {
        Arc::clone(&self.logs)
    }

    pub fn gpu_manager(&self) -> Arc<gpu::GpuDeviceManager> {
        Arc::clone(&self.gpu_manager)
    }

    fn build_node_object(&self) -> Node {
        let mut labels = self.cfg.labels.clone();
        labels.insert("tachyk.io/runtime".to_string(), self.backend.as_str());
        labels.insert(
            "tachyk.io/cni".to_string(),
            self.cfg.cni.mode.as_str().to_string(),
        );
        labels.insert(
            "tachyk.io/userns".to_string(),
            self.caps.linux_user_pid_ns.to_string(),
        );
        labels.insert(
            "tachyk.io/cgroups-v2".to_string(),
            self.caps.cgroups_v2_mounted.to_string(),
        );
        labels.insert("tachyk.io/os".to_string(), std::env::consts::OS.to_string());
        labels
            .entry("tachyk.io/node-ip".to_string())
            .or_insert_with(detect_node_ip);
        labels.insert(
            "tachyk.io/arch".to_string(),
            std::env::consts::ARCH.to_string(),
        );
        labels.insert("tachyk.io/heartbeat-ms".to_string(), now_ms().to_string());
        for (k, v) in self.gpu_manager.node_labels() {
            labels.entry(k).or_insert(v);
        }
        if let Some(meta) = self.cloud_metadata.try_lock().ok().and_then(|g| g.clone()) {
            cloud_metadata::apply_cloud_metadata_to_labels(&meta, &mut labels);
        }

        Node {
            name: self.cfg.node_name.clone(),
            cpu_capacity_millis: self.resources.cpu_millis,
            mem_capacity_mib: self.resources.mem_mib,
            cpu_allocatable_millis: self.resources.cpu_millis,
            mem_allocatable_mib: self.resources.mem_mib,
            labels,
            taints: Vec::new(),
            ready: true,
            extended_allocatable: self.gpu_manager.allocatable_resources(),
        }
    }

    /// Discovers cloud provider metadata once when an opt-in cloud provider is configured.
    async fn ensure_cloud_metadata(&self) {
        if self.cfg.cloud_provider == cloud_metadata::CloudProviderMode::None {
            return;
        }
        if self.cloud_metadata.lock().await.is_some() {
            return;
        }
        match self.cfg.cloud_provider {
            cloud_metadata::CloudProviderMode::None => {}
            cloud_metadata::CloudProviderMode::OpenStack => {
                let opts = cloud_metadata::OpenStackMetadataOptions::default();
                match cloud_metadata::discover_openstack_metadata(&opts).await {
                    Ok(meta) => {
                        *self.cloud_metadata.lock().await = Some(meta);
                    }
                    Err(err) => {
                        eprintln!("openstack metadata discovery warning: {err}");
                    }
                }
            }
        }
    }

    /// Registers or refreshes this Node in `tachyk serve`.
    pub async fn register_node(&self) -> Result<(), AgentError> {
        self.ensure_cloud_metadata().await;
        let mut cli = Client::connect(&self.cfg.endpoint).await?;
        let mut node = self.build_node_object();
        let key = node_key(&node.name);
        if let Ok(Some(existing_entry)) = cli.get(key.as_bytes()).await
            && let Ok(existing) = Node::decode(&existing_entry.value)
        {
            node.taints = existing.taints;
            for (k, v) in existing.labels {
                node.labels.entry(k).or_insert(v);
            }
        }
        cli.put(
            key.as_bytes(),
            &node.encode(),
            self.cfg.durable_status_updates,
        )
        .await?;
        Ok(())
    }

    /// Runs the event-driven Node-Agent until `shutdown` resolves, cleanly stopping and reaping
    /// all running pod subprocesses before returning.
    pub async fn run<F>(self: Arc<Self>, shutdown: F) -> Result<(), AgentError>
    where
        F: Future<Output = ()>,
    {
        self.register_node().await?;

        let (hb_stop_tx, mut hb_stop_rx) = watch::channel(false);
        let hb_agent = Arc::clone(&self);
        let hb_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(hb_agent.cfg.heartbeat_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // skip immediate tick (already registered)
            loop {
                tokio::select! {
                    biased;
                    _ = hb_stop_rx.changed() => break,
                    _ = ticker.tick() => {
                        let _ = hb_agent.register_node().await;
                    }
                }
            }
        });

        let exec_stop_rx = hb_stop_tx.subscribe();
        let exec_endpoint = self.cfg.endpoint.clone();
        let exec_node_name = self.cfg.node_name.clone();
        let exec_relay_handle = tokio::spawn(async move {
            run_remote_exec_relay_loop(exec_endpoint, exec_node_name, exec_stop_rx).await;
        });

        let attach_stop_rx = hb_stop_tx.subscribe();
        let attach_endpoint = self.cfg.endpoint.clone();
        let attach_node_name = self.cfg.node_name.clone();
        let attach_stdins = Arc::clone(&self.container_stdins);
        let attach_logs = Arc::clone(&self.logs);
        let attach_relay_handle = tokio::spawn(async move {
            run_remote_attach_relay_loop(
                attach_endpoint,
                attach_node_name,
                attach_stdins,
                attach_logs,
                attach_stop_rx,
            )
            .await;
        });

        let pf_stop_rx = hb_stop_tx.subscribe();
        let pf_endpoint = self.cfg.endpoint.clone();
        let pf_node_name = self.cfg.node_name.clone();
        let pf_relay_handle = tokio::spawn(async move {
            run_remote_portforward_relay_loop(pf_endpoint, pf_node_name, pf_stop_rx).await;
        });

        let npd_stop_rx = hb_stop_tx.subscribe();
        let npd_cfg = self.cfg.node_problem_detector.clone();
        let npd_endpoint = self.cfg.endpoint.clone();
        let npd_node_name = self.cfg.node_name.clone();
        let npd_durable = self.cfg.durable_status_updates;
        let npd_handle = tokio::spawn(async move {
            if !npd_cfg.enabled {
                return;
            }
            let interval = npd_cfg.check_interval.max(Duration::from_secs(1));
            let mut detector =
                node_problem_detector::NodeProblemDetector::new(npd_node_name.clone(), npd_cfg);
            let source = node_problem_detector::HostProblemProbeSource;
            let mut stop_rx = npd_stop_rx;
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    _ = ticker.tick() => {
                        let report = detector.evaluate(&source);
                        if let Ok(payload) = serde_json::to_vec(&report)
                            && let Ok(mut cli) = Client::connect(&npd_endpoint).await
                        {
                            let key = node_problem_detector::node_health_key(&npd_node_name);
                            let _ = cli.put(key.as_bytes(), &payload, npd_durable).await;
                        }
                    }
                }
            }
        });

        tokio::pin!(shutdown);

        'reconnect: loop {
            // Subscribe to Watch BEFORE initial ListPrefix so zero pod events are missed.
            let watch_client = match Client::connect(&self.cfg.endpoint).await {
                Ok(c) => c,
                Err(_) => {
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break 'reconnect,
                        () = tokio::time::sleep(Duration::from_millis(100)) => continue 'reconnect,
                    }
                }
            };

            let mut stream = match watch_client.watch(PODS_PREFIX).await {
                Ok(s) => s,
                Err(_) => {
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break 'reconnect,
                        () = tokio::time::sleep(Duration::from_millis(100)) => continue 'reconnect,
                    }
                }
            };

            // Full state reconciliation on startup and after any watch-lag/reconnect.
            let _ = self.reconcile_all_pods().await;

            let mut vol_sync_tick = tokio::time::interval(Duration::from_secs(1));
            vol_sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            vol_sync_tick.tick().await;

            let mut reconcile_tick = tokio::time::interval(Duration::from_secs(2));
            reconcile_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            reconcile_tick.tick().await;

            loop {
                tokio::select! {
                    biased;
                    () = &mut shutdown => break 'reconnect,
                    _ = reconcile_tick.tick() => {
                        let _ = self.reconcile_all_pods().await;
                    }
                    _ = vol_sync_tick.tick() => {
                        self.refresh_running_pod_volumes().await;
                    }
                    ev = stream.recv() => {
                        match ev {
                            Ok(event) => {
                                let key = String::from_utf8_lossy(&event.key).into_owned();
                                match event.kind {
                                    WatchEventKind::Put => {
                                        if let Some(val) = &event.value && let Ok(pod) = Pod::decode(val) {
                                            self.handle_pod_put(key, pod).await;
                                        }
                                    }
                                    WatchEventKind::Delete => {
                                        self.stop_pod(&key).await;
                                    }
                                }
                            }
                            Err(_) => {
                                // Watch lagged or server restarted: immediately reconnect & resync.
                                tokio::select! {
                                    biased;
                                    () = &mut shutdown => break 'reconnect,
                                    () = tokio::time::sleep(Duration::from_millis(25)) => continue 'reconnect,
                                }
                            }
                        }
                    }
                }
            }
        }

        let _ = hb_stop_tx.send(true);
        let _ = hb_handle.await;
        let _ = exec_relay_handle.await;
        let _ = attach_relay_handle.await;
        let _ = pf_relay_handle.await;
        let _ = npd_handle.await;
        self.stop_all_pods().await;
        Ok(())
    }

    async fn refresh_running_pod_volumes(self: &Arc<Self>) {
        let active_keys: Vec<String> = {
            let guard = self.running.lock().await;
            guard
                .iter()
                .filter(|(_, entry)| !entry.handle.is_finished())
                .map(|(k, _)| k.clone())
                .collect()
        };
        if active_keys.is_empty() {
            return;
        }
        let Ok(mut cli) = Client::connect(&self.cfg.endpoint).await else {
            return;
        };
        let mut deleted_keys = Vec::new();
        for key in active_keys {
            match cli.get(key.as_bytes()).await {
                Ok(Some(raw)) => {
                    if let Ok(pod) = Pod::decode(&raw.value) {
                        let volumes_dir = crate::runtime::pod_workdir_path(
                            &self.cfg.work_dir,
                            &pod.namespace,
                            &pod.name,
                        )
                        .join("volumes");
                        let _ = crate::runtime::materialize_volumes_from_env(
                            &volumes_dir,
                            &pod.runtime_spec.env,
                        );
                    }
                }
                Ok(None) => {
                    deleted_keys.push(key);
                }
                Err(_) => {}
            }
        }
        for key in deleted_keys {
            self.stop_pod(&key).await;
        }
    }

    async fn reconcile_all_pods(self: &Arc<Self>) -> Result<(), AgentError> {
        let mut cli = Client::connect(&self.cfg.endpoint).await?;
        let entries = cli.list_prefix(PODS_PREFIX).await?;

        let mut live_keys = std::collections::HashSet::new();
        let mut desired_keys = std::collections::HashSet::new();
        let mut live_workdirs = std::collections::HashSet::new();
        let mut node_pods = Vec::new();
        for entry in entries {
            let key = String::from_utf8_lossy(&entry.key).into_owned();
            if let Ok(pod) = Pod::decode(&entry.value)
                && pod.node_name.as_deref() == Some(self.cfg.node_name.as_str())
            {
                live_keys.insert(key.clone());
                live_workdirs.insert(crate::runtime::pod_workdir_folder_name(
                    &pod.namespace,
                    &pod.name,
                ));
                node_pods.push((key, pod));
            }
        }
        // Drop leftover namespaces before IPAM assigns addresses to pods started below.
        // Keep namespaces of pods that are still shutting down: graceful deletion
        // removes the native pod from the store before preStop finishes, and the
        // hook must be able to reach other pods until the grace period ends.
        let stopping_keys = self.stopping.lock().await.clone();
        for key in &stopping_keys {
            live_keys.insert(key.clone());
            if let Some(folder) = pod_key_workdir_folder(key) {
                live_workdirs.insert(folder);
            }
        }
        if self.use_builtin_pod_netns() {
            let live = live_keys.clone();
            let _ = tokio::task::spawn_blocking(move || {
                crate::pod_netns::sweep_orphaned_pod_netns(&live);
            })
            .await;
        }
        for (key, pod) in node_pods {
            if matches!(
                pod.phase,
                PodPhase::Scheduled | PodPhase::Starting | PodPhase::Running
            ) {
                desired_keys.insert(key.clone());
                self.ensure_pod_running(key, pod).await;
            }
        }

        // Stop any locally tracked pod that was deleted, evicted, or transitioned to terminal.
        let (to_delete, to_halt_only): (Vec<String>, Vec<String>) = {
            let guard = self.running.lock().await;
            let mut del = Vec::new();
            let mut halt = Vec::new();
            for k in guard.keys() {
                if !desired_keys.contains(k) {
                    if live_keys.contains(k) {
                        halt.push(k.clone());
                    } else {
                        del.push(k.clone());
                    }
                }
            }
            (del, halt)
        };
        if !to_delete.is_empty() {
            self.stop_pods(to_delete).await;
        }
        for k in to_halt_only {
            self.stop_pod_containers_only(&k).await;
        }

        // Sweep any orphaned pod workdirs (and their OCI containers) left behind on disk.
        self.sweep_orphaned_pod_workdirs(&live_workdirs).await;
        Ok(())
    }

    async fn sweep_orphaned_pod_workdirs(&self, live_workdirs: &std::collections::HashSet<String>) {
        let work_dir = self.cfg.work_dir.clone();
        let backend = self.backend.clone();
        let live = live_workdirs.clone();
        let _ = tokio::task::spawn_blocking(move || {
            cleanup_orphaned_pod_workdirs_sync(&backend, &work_dir, &live);
        })
        .await;
    }

    async fn handle_pod_put(self: &Arc<Self>, key: String, pod: Pod) {
        let assigned_here = pod.node_name.as_deref() == Some(self.cfg.node_name.as_str());
        if !assigned_here {
            // Only stop if this node actually tracked the pod locally; never delete
            // shared pod_containers records for pods owned by peer nodes.
            let tracked_locally = self.running.lock().await.contains_key(&key);
            if tracked_locally {
                // A watch event can be delivered after a reconcile has already
                // observed a newer revision. The original Pending object has no
                // node_name, so treating that stale event as an unassignment
                // deletes the workdir and the pod logs of a pod that is still
                // bound to this node. Re-read the store and stop only when the
                // pod is gone or is no longer assigned here.
                if self.pod_still_assigned_here(&key).await {
                    return;
                }
                self.stop_pod(&key).await;
            }
            return;
        }

        match pod.phase {
            PodPhase::Scheduled | PodPhase::Starting | PodPhase::Running => {
                self.ensure_pod_running(key, pod).await;
            }
            PodPhase::Pending => {}
            PodPhase::Succeeded | PodPhase::Failed => {
                self.stop_pod_containers_only(&key).await;
            }
        }
    }

    async fn ensure_pod_running(self: &Arc<Self>, key: String, mut pod: Pod) {
        let mut guard = self.running.lock().await;
        if let Some(existing) = guard.get(&key) {
            if !existing.handle.is_finished() {
                // Propagate live downwardAPI / projected volume updates into the running pod's
                // bind-mounted volumes directory without restarting the pod.
                let volumes_dir =
                    crate::runtime::pod_workdir_path(&self.cfg.work_dir, &pod.namespace, &pod.name)
                        .join("volumes");
                let _ = crate::runtime::materialize_volumes_from_env(
                    &volumes_dir,
                    &pod.runtime_spec.env,
                );
                let resize_agent = Arc::clone(self);
                let resize_pod = pod.clone();
                tokio::spawn(async move {
                    resize_agent.apply_live_container_resizes(&resize_pod).await;
                });
                return;
            }
            guard.remove(&key);
        }

        let is_host_network = pod
            .runtime_spec
            .env
            .get("TACHYK_HOST_NETWORK")
            .is_some_and(|v| v == "true");

        if is_host_network {
            if pod.pod_ip.is_none() {
                pod.pod_ip = Some(
                    self.cfg
                        .overlay
                        .node_ip
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(detect_node_ip),
                );
            }
        } else if let Some(ref runner) = self.external_cni {
            // External CNI mode (--cni=external): delegate pod networking to external CNI 1.0.0
            // plugins and never allocate from built-in IPAM.
            if pod.pod_ip.is_none() {
                let pod_uid = pod
                    .runtime_spec
                    .env
                    .get("KUBERNETES_POD_UID")
                    .or_else(|| pod.runtime_spec.env.get("POD_UID"))
                    .cloned()
                    .unwrap_or_default();
                let netns_path = format!(
                    "/var/run/netns/tachyk-{}",
                    sanitize_path_component(&format!("{}-{}", pod.namespace, pod.name))
                );
                let inv = tachyk_net::cni::CniInvocation::for_k8s_pod(
                    key.clone(),
                    netns_path.clone(),
                    "eth0",
                    pod.name.clone(),
                    pod.namespace.clone(),
                    pod_uid,
                );
                let runner_clone = Arc::clone(runner);
                let inv_clone = inv.clone();
                match tokio::task::spawn_blocking(move || runner_clone.add(&inv_clone)).await {
                    Ok(Ok(cni_res)) => {
                        if let Some(ip) = cni_res.primary_ip() {
                            pod.pod_ip = Some(ip.to_string());
                        }
                        if std::path::Path::new(&netns_path).exists() {
                            pod.runtime_spec
                                .env
                                .insert(crate::pod_netns::POD_NETNS_ENV.to_string(), netns_path);
                        }
                        self.external_cni_results
                            .lock()
                            .await
                            .insert(key.clone(), (inv, cni_res));
                    }
                    Ok(Err(err)) => {
                        eprintln!(
                            "tachyk-agent [WARN] pod={key} stage=cni-external-add error={err}"
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "tachyk-agent [WARN] pod={key} stage=cni-external-add join_error={err}"
                        );
                    }
                }
            }
        } else if self.use_builtin_pod_netns() {
            // Built-in tachyk-net mode: allocate from this node's pod CIDR
            // and create an isolated Linux network namespace + veth attached to tachyk-br0.
            let stored_ip = pod
                .pod_ip
                .as_deref()
                .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                .filter(|ip| {
                    let key_check = key.clone();
                    let ip = *ip;
                    !crate::pod_netns::pod_ip_held_by_other_netns(&key_check, ip)
                });
            if stored_ip.is_none() && pod.pod_ip.is_some() {
                eprintln!(
                    "tachyk-agent [WARN] pod={key} stage=ipam message=stored pod IP is held by another pod namespace; allocating a new address"
                );
                pod.pod_ip = None;
            }
            let allocated_ip = if let Some(ip) = stored_ip {
                Some(ip)
            } else {
                match self.pod_ipam.allocator().allocate(&key) {
                    Ok(ip) => {
                        tachyk_net::cni::record_cni_operation(
                            tachyk_net::cni::CniMode::Builtin,
                            tachyk_net::cni::CniCommand::Add,
                            true,
                        );
                        pod.pod_ip = Some(ip.to_string());
                        Some(ip)
                    }
                    Err(err) => {
                        tachyk_net::cni::record_cni_operation(
                            tachyk_net::cni::CniMode::Builtin,
                            tachyk_net::cni::CniCommand::Add,
                            false,
                        );
                        eprintln!("tachyk-agent [WARN] pod={key} stage=ipam error={err}");
                        None
                    }
                }
            };
            if let Some(ip) = allocated_ip {
                let cidr = if self.pod_ipam.is_node_assigned() {
                    self.pod_ipam.pod_cidr()
                } else {
                    let o = ip.octets();
                    format!("{}.{}.{}.0/24", o[0], o[1], o[2])
                };
                let key_net = key.clone();
                match tokio::task::spawn_blocking(move || {
                    crate::pod_netns::setup_builtin_pod_netns(&key_net, ip, &cidr)
                })
                .await
                {
                    Ok(Ok(Some(netns_path))) => {
                        pod.runtime_spec
                            .env
                            .insert(crate::pod_netns::POD_NETNS_ENV.to_string(), netns_path);
                        if let Some(raw_hp) =
                            pod.runtime_spec.env.get(crate::pod_netns::HOST_PORTS_ENV)
                            && let Ok(mappings) = serde_json::from_str::<
                                Vec<crate::pod_netns::HostPortMapping>,
                            >(raw_hp)
                            && !mappings.is_empty()
                        {
                            let key_hp = key.clone();
                            if let Ok(Err(err)) = tokio::task::spawn_blocking(move || {
                                crate::pod_netns::setup_host_ports(&key_hp, ip, &mappings)
                            })
                            .await
                            {
                                eprintln!(
                                    "tachyk-agent [WARN] pod={key} stage=host-ports error={err}"
                                );
                            }
                        }
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(err)) => {
                        eprintln!("tachyk-agent [WARN] pod={key} stage=pod-netns error={err}");
                    }
                    Err(err) => {
                        eprintln!("tachyk-agent [WARN] pod={key} stage=pod-netns join_error={err}");
                    }
                }
            }
        }

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let agent = Arc::clone(self);
        let key_clone = key.clone();
        let handle = tokio::spawn(async move {
            agent.run_pod_lifecycle(key_clone, pod, cancel_rx).await;
        });
        guard.insert(key, RunningPodEntry { cancel_tx, handle });
    }

    async fn apply_live_container_resizes(&self, pod: &Pod) {
        let mut desired: HashMap<String, crate::runtime::ContainerCgroupResources> = HashMap::new();
        if let Some(raw_list) = pod.runtime_spec.env.get("TACHYK_CONTAINERS_JSON")
            && let Ok(specs) = serde_json::from_str::<Vec<ContainerSpecInput>>(raw_list)
        {
            for spec in specs {
                let res = spec
                    .env
                    .get("TACHYK_CONTAINER_RESOURCES_JSON")
                    .and_then(|s| {
                        serde_json::from_str::<crate::runtime::ContainerCgroupResources>(s).ok()
                    })
                    .unwrap_or_default();
                desired.insert(spec.name, res);
            }
        } else if let Some(raw_res) = pod.runtime_spec.env.get("TACHYK_CONTAINER_RESOURCES_JSON")
            && let Ok(res) =
                serde_json::from_str::<crate::runtime::ContainerCgroupResources>(raw_res)
        {
            let cname = pod
                .runtime_spec
                .env
                .get("TACHYK_CONTAINER_NAME")
                .cloned()
                .unwrap_or_else(|| "main".to_string());
            desired.insert(cname, res);
        }
        if desired.is_empty() {
            return;
        }
        let Ok(mut cli) = Client::connect(&self.cfg.endpoint).await else {
            return;
        };
        let status_key = format!("pod_containers/{}/{}", pod.namespace, pod.name);
        let Ok(Some(entry)) = cli.get(status_key.as_bytes()).await else {
            return;
        };
        let Ok(statuses) = serde_json::from_slice::<Vec<ContainerRuntimeStatus>>(&entry.value)
        else {
            return;
        };
        for st in statuses {
            if st.state != "running" {
                continue;
            }
            let (Some(bin), Some(cid)) = (
                st.oci_binary.as_deref().filter(|s| !s.is_empty()),
                st.oci_container_id.as_deref().filter(|s| !s.is_empty()),
            ) else {
                continue;
            };
            if let Some(res) = desired.get(&st.name) {
                let _ =
                    crate::runtime::apply_oci_cgroup_update(bin, st.oci_root.as_deref(), cid, res)
                        .await;
            }
        }
    }

    async fn stop_pod(&self, key: &str) {
        self.stop_pods(vec![key.to_string()]).await;
    }

    /// Cancels all specified pod tasks concurrently with a bounded shutdown timeout,
    /// then cleans up their OCI containers, workdirs, and container status records.
    async fn stop_pods(&self, keys: Vec<String>) {
        let mut entries: Vec<(String, Option<RunningPodEntry>, bool)> =
            Vec::with_capacity(keys.len());
        {
            let mut guard = self.running.lock().await;
            let mut stopping = self.stopping.lock().await;
            for k in keys {
                // Record the shutdown before dropping the running entry so a
                // concurrent reconcile cannot treat the pod network namespace
                // as orphaned while preStop is still running.
                let already_stopping = stopping.contains(&k);
                if guard.contains_key(&k) {
                    stopping.insert(k.clone());
                }
                let entry = guard.remove(&k);
                if let Some(ref e) = entry {
                    let _ = e.cancel_tx.send(true);
                }
                entries.push((k, entry, already_stopping));
            }
        }

        let hook_budget = self.cfg.grace_period.max(Duration::from_secs(5));
        let wait_limit = hook_budget + self.cfg.grace_period + Duration::from_secs(3);
        let mut join_set = tokio::task::JoinSet::new();
        for (k, entry, already_stopping) in entries {
            if let Some(mut e) = entry {
                join_set.spawn(async move {
                    if tokio::time::timeout(wait_limit, &mut e.handle)
                        .await
                        .is_err()
                    {
                        e.handle.abort();
                    }
                    (k, true)
                });
            } else if already_stopping {
                // Another stop is still running preStop and owns cleanup.
                // Cleaning up here would delete the pod network namespace
                // while the hook is trying to use it.
                continue;
            } else {
                join_set.spawn(async move { (k, true) });
            }
        }
        let mut stopped_keys = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok((k, true)) = res {
                stopped_keys.push(k);
            }
        }
        for k in stopped_keys {
            self.cleanup_pod_artifacts(&k).await;
            self.stopping.lock().await.remove(&k);
        }
    }

    /// Cancels an active pod task and force-stops its OCI containers when the pod transitions
    /// to a terminal phase (e.g. DeadlineExceeded), preserving its workdir logs until deletion.
    async fn stop_pod_containers_only(&self, key: &str) {
        let entry = {
            let mut guard = self.running.lock().await;
            guard.remove(key)
        };
        if let Some(mut e) = entry {
            let _ = e.cancel_tx.send(true);
            let hook_budget = self.cfg.grace_period.max(Duration::from_secs(5));
            let wait_limit = hook_budget + self.cfg.grace_period + Duration::from_secs(3);
            if tokio::time::timeout(wait_limit, &mut e.handle)
                .await
                .is_err()
            {
                e.handle.abort();
            }
            if let Some(rest) = key.strip_prefix("pods/")
                && let Some((ns, name)) = rest.split_once('/')
                && !ns.is_empty()
                && !name.is_empty()
            {
                let backend = self.backend.clone();
                let work_dir = self.cfg.work_dir.clone();
                let ns = ns.to_string();
                let name = name.to_string();
                let _ = tokio::task::spawn_blocking(move || {
                    crate::runtime::cleanup_pod_oci_containers(&backend, &work_dir, &ns, &name);
                })
                .await;
            }
        }
    }

    async fn delete_raw_kv(&self, key: &str) {
        let mut guard = self.status_client.lock().await;
        if let Some(cli) = guard.as_mut() {
            if cli
                .delete(key.as_bytes(), self.cfg.durable_status_updates)
                .await
                .is_ok()
            {
                return;
            }
            *guard = None;
        }
        if let Ok(mut cli) = Client::connect(&self.cfg.endpoint).await {
            let _ = cli
                .delete(key.as_bytes(), self.cfg.durable_status_updates)
                .await;
            *guard = Some(cli);
        }
    }

    async fn cleanup_pod_artifacts(&self, key: &str) {
        if let Some(ref runner) = self.external_cni {
            if let Some((inv, prev_res)) = self.external_cni_results.lock().await.remove(key) {
                let runner_clone = Arc::clone(runner);
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(err) = runner_clone.del(&inv, Some(&prev_res)) {
                        eprintln!("tachyk-agent [WARN] stage=cni-external-del error={err}");
                    }
                })
                .await;
            }
        } else if self.use_builtin_pod_netns() {
            let pod_ip = self.pod_ipam.allocator().lookup(key);
            let key_net = key.to_string();
            let _ = tokio::task::spawn_blocking(move || {
                crate::pod_netns::teardown_builtin_pod_netns_with_ip(&key_net, pod_ip);
            })
            .await;
            if self.pod_ipam.allocator().release(key).is_some() {
                tachyk_net::cni::record_cni_operation(
                    tachyk_net::cni::CniMode::Builtin,
                    tachyk_net::cni::CniCommand::Del,
                    true,
                );
            }
        }
        if let Some(rest) = key.strip_prefix("pods/")
            && let Some((ns, name)) = rest.split_once('/')
            && !ns.is_empty()
            && !name.is_empty()
        {
            if !self.pod_exists_in_store(key).await {
                let containers_key = format!("pod_containers/{ns}/{name}");
                self.delete_raw_kv(&containers_key).await;
            }
            let backend = self.backend.clone();
            let work_dir = self.cfg.work_dir.clone();
            let ns = ns.to_string();
            let name = name.to_string();
            let _ = tokio::task::spawn_blocking(move || {
                crate::runtime::cleanup_pod_oci_containers(&backend, &work_dir, &ns, &name);
                crate::runtime::cleanup_pod_workdir(&work_dir, &ns, &name);
            })
            .await;
        }
    }

    async fn stop_all_pods(&self) {
        let entries: Vec<RunningPodEntry> = {
            let mut guard = self.running.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for e in &entries {
            let _ = e.cancel_tx.send(true);
        }
        for e in entries {
            let _ = e.handle.await;
        }
    }

    /// Returns true when the stored pod is still assigned to this node.
    async fn pod_still_assigned_here(&self, key: &str) -> bool {
        // Some(None) means the pod is gone. A transport error is not treated as
        // unassignment: deleting logs because the store could not be read would
        // drop completed-pod logs, and reconcile still removes pods that left.
        let mut current = None;
        {
            let mut guard = self.status_client.lock().await;
            if let Some(cli) = guard.as_mut() {
                match cli.get(key.as_bytes()).await {
                    Ok(v) => current = Some(v.map(|e| e.value.to_vec())),
                    Err(_) => *guard = None,
                }
            }
            if current.is_none()
                && let Ok(mut cli) = Client::connect(&self.cfg.endpoint).await
                && let Ok(v) = cli.get(key.as_bytes()).await
            {
                *guard = Some(cli);
                current = Some(v.map(|e| e.value.to_vec()));
            }
        }
        match current {
            None => true,
            Some(None) => false,
            Some(Some(raw)) => Pod::decode(&raw)
                .ok()
                .is_some_and(|pod| pod.node_name.as_deref() == Some(self.cfg.node_name.as_str())),
        }
    }

    /// Returns `false` when the server definitively reports that `key` no longer exists,
    /// preventing in-flight agent tasks from resurrecting deleted pods in the store.
    async fn pod_exists_in_store(&self, key: &str) -> bool {
        let mut guard = self.status_client.lock().await;
        if let Some(cli) = guard.as_mut() {
            match cli.get(key.as_bytes()).await {
                Ok(Some(_)) => return true,
                Ok(None) => return false,
                Err(_) => *guard = None,
            }
        }
        if let Ok(mut cli) = Client::connect(&self.cfg.endpoint).await {
            let exists = match cli.get(key.as_bytes()).await {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(_) => return true,
            };
            *guard = Some(cli);
            return exists;
        }
        true
    }

    async fn report_pod_status(&self, key: &str, pod: &Pod) {
        // The in-memory snapshot is captured when the container starts. The control
        // plane may later rewrite projected files, including a signer-issued
        // PodCertificate that replaces the bootstrap certificate. Writing the stale
        // snapshot back would restore the bootstrap credential and break mTLS.
        let Some(current_raw) = self.get_raw_kv(key).await else {
            return;
        };
        let mut merged = pod.clone();
        if let Ok(current) = Pod::decode(&current_raw) {
            merged = current;
            merged.phase = pod.phase;
            merged.runtime_status = pod.runtime_status.clone();
            if pod.pod_ip.is_some() {
                merged.pod_ip = pod.pod_ip.clone();
            }
        }
        let encoded = merged.encode();
        let mut guard = self.status_client.lock().await;
        if let Some(cli) = guard.as_mut() {
            if cli
                .put(key.as_bytes(), &encoded, self.cfg.durable_status_updates)
                .await
                .is_ok()
            {
                return;
            }
            *guard = None;
        }
        if let Ok(mut cli) = Client::connect(&self.cfg.endpoint).await
            && cli
                .put(key.as_bytes(), &encoded, self.cfg.durable_status_updates)
                .await
                .is_ok()
        {
            *guard = Some(cli);
        }
    }

    async fn get_raw_kv(&self, key: &str) -> Option<Vec<u8>> {
        let mut guard = self.status_client.lock().await;
        if let Some(cli) = guard.as_mut() {
            match cli.get(key.as_bytes()).await {
                Ok(v) => return v.map(|e| e.value.to_vec()),
                Err(_) => *guard = None,
            }
        }
        if let Ok(mut cli) = Client::connect(&self.cfg.endpoint).await {
            let val = cli
                .get(key.as_bytes())
                .await
                .ok()
                .flatten()
                .map(|e| e.value.to_vec());
            *guard = Some(cli);
            return val;
        }
        None
    }

    async fn report_raw_kv(&self, key: &str, value: &[u8]) {
        let mut guard = self.status_client.lock().await;
        if let Some(cli) = guard.as_mut() {
            if cli
                .put(key.as_bytes(), value, self.cfg.durable_status_updates)
                .await
                .is_ok()
            {
                return;
            }
            *guard = None;
        }
        if let Ok(mut cli) = Client::connect(&self.cfg.endpoint).await {
            let _ = cli
                .put(key.as_bytes(), value, self.cfg.durable_status_updates)
                .await;
            *guard = Some(cli);
        }
    }

    async fn sync_container_log_to_store(
        &self,
        namespace: &str,
        pod_name: &str,
        container_name: &str,
        log_path: &std::path::Path,
    ) {
        const MAX_SYNCED_LOG_BYTES: usize = 256 * 1024;
        let Ok(bytes) = std::fs::read(log_path) else {
            return;
        };
        if bytes.is_empty() {
            return;
        }
        let slice = if bytes.len() > MAX_SYNCED_LOG_BYTES {
            &bytes[bytes.len() - MAX_SYNCED_LOG_BYTES..]
        } else {
            &bytes[..]
        };
        let log_key = format!("pod_logs/{namespace}/{pod_name}/{container_name}");
        self.report_raw_kv(&log_key, slice).await;
    }

    async fn publish_container_statuses(
        &self,
        pod_key: &str,
        pod_state: &Mutex<Pod>,
        statuses: &Mutex<Vec<ContainerRuntimeStatus>>,
    ) {
        let snapshot: Vec<ContainerRuntimeStatus> = statuses.lock().await.clone();
        let (ns, name, agg_phase, first_exit, first_reason, first_msg) = {
            let p = pod_state.lock().await;
            let any_running = snapshot.iter().any(|c| c.state == "running");
            let any_initial_creating = snapshot
                .iter()
                .any(|c| c.state == "waiting" && c.restart_count == 0 && !c.started);
            let any_waiting = snapshot.iter().any(|c| c.state == "waiting");
            let all_terminated =
                !snapshot.is_empty() && snapshot.iter().all(|c| c.state == "terminated");
            let all_succeeded = snapshot.iter().all(|c| c.exit_code == Some(0));
            let will_restart_any = match p.runtime_spec.restart_policy {
                RestartPolicy::Always => true,
                RestartPolicy::OnFailure => !all_succeeded,
                RestartPolicy::Never => false,
            };
            let phase = if any_initial_creating {
                PodPhase::Starting
            } else if any_running {
                PodPhase::Running
            } else if all_terminated {
                if will_restart_any {
                    PodPhase::Running
                } else if all_succeeded {
                    PodPhase::Succeeded
                } else {
                    PodPhase::Failed
                }
            } else if any_waiting {
                if p.runtime_spec.restart_policy == RestartPolicy::Always
                    && snapshot.iter().any(|c| c.restart_count > 0)
                {
                    PodPhase::Running
                } else {
                    PodPhase::Starting
                }
            } else {
                p.phase
            };
            let failed_c = snapshot
                .iter()
                .find(|c| c.state == "terminated" && c.exit_code.unwrap_or(0) != 0);
            let exit_code =
                failed_c
                    .and_then(|c| c.exit_code)
                    .or(if all_terminated { Some(0) } else { None });
            let reason = failed_c.and_then(|c| c.reason.clone()).or_else(|| {
                if phase == PodPhase::Succeeded {
                    Some("Completed".to_string())
                } else {
                    None
                }
            });
            let message = failed_c.and_then(|c| c.message.clone()).or_else(|| {
                if phase == PodPhase::Succeeded {
                    snapshot.iter().find_map(|c| c.message.clone())
                } else {
                    None
                }
            });
            (
                p.namespace.clone(),
                p.name.clone(),
                phase,
                exit_code,
                reason,
                message,
            )
        };

        if !self.pod_exists_in_store(pod_key).await {
            return;
        }
        let containers_key = format!("pod_containers/{ns}/{name}");
        if let Ok(encoded) = serde_json::to_vec(&snapshot) {
            self.report_raw_kv(&containers_key, &encoded).await;
        }

        let max_restarts = snapshot.iter().map(|c| c.restart_count).max().unwrap_or(0);
        let pod_snapshot = {
            let mut p = pod_state.lock().await;
            p.phase = agg_phase;
            p.runtime_status.restarts = p.runtime_status.restarts.max(max_restarts);
            p.runtime_status.runtime_backend = Some(self.backend.as_str());
            if let Some(ec) = first_exit {
                p.runtime_status.exit_code = Some(ec);
            }
            p.runtime_status.reason = first_reason;
            p.runtime_status.message = first_msg;
            if matches!(agg_phase, PodPhase::Succeeded | PodPhase::Failed) {
                p.runtime_status.finished_at_ms = now_ms();
                p.runtime_status.pid = None;
            } else if agg_phase == PodPhase::Running && p.runtime_status.started_at_ms == 0 {
                p.runtime_status.started_at_ms = now_ms();
            }
            p.clone()
        };
        self.report_pod_status(pod_key, &pod_snapshot).await;
    }

    /// Runs pod `initContainers` sequentially inside the configured runtime backend
    /// (with OCI image pulling and shared pod volumes) before any app containers start.
    /// Publishes live `pod_init_statuses/{ns}/{name}` on every transition and retries
    /// failing init containers under `RestartPolicy::Always` / `OnFailure`.
    async fn run_oci_init_containers(
        self: &Arc<Self>,
        key: &str,
        pod: &mut Pod,
        pod_workdir: &std::path::Path,
        volumes_dir: &std::path::Path,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<(watch::Sender<bool>, Vec<JoinHandle<()>>), String> {
        let (sidecar_cancel_tx, sidecar_cancel_rx) = watch::channel(false);
        let mut sidecar_handles: Vec<JoinHandle<()>> = Vec::new();
        match self
            .run_oci_init_containers_inner(
                key,
                pod,
                pod_workdir,
                volumes_dir,
                cancel_rx,
                &sidecar_cancel_rx,
                &mut sidecar_handles,
            )
            .await
        {
            Ok(()) => Ok((sidecar_cancel_tx, sidecar_handles)),
            Err(err) => {
                let _ = sidecar_cancel_tx.send(true);
                for h in sidecar_handles.into_iter().rev() {
                    let _ = h.await;
                }
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_oci_init_containers_inner(
        self: &Arc<Self>,
        key: &str,
        pod: &mut Pod,
        pod_workdir: &std::path::Path,
        volumes_dir: &std::path::Path,
        cancel_rx: &mut watch::Receiver<bool>,
        sidecar_cancel_rx: &watch::Receiver<bool>,
        sidecar_handles: &mut Vec<JoinHandle<()>>,
    ) -> Result<(), String> {
        let Some(raw_json) = pod.runtime_spec.env.get("TACHYK_INIT_LAUNCH_JSON").cloned() else {
            return Ok(());
        };
        let init_specs: Vec<ContainerSpecInput> =
            match serde_json::from_str::<Vec<ContainerSpecInput>>(&raw_json) {
                Ok(v) if !v.is_empty() => v,
                _ => return Ok(()),
            };

        let init_status_key = format!("pod_init_statuses/{}/{}", pod.namespace, pod.name);
        let mut init_statuses: Vec<ContainerRuntimeStatus> = init_specs
            .iter()
            .map(|c| {
                let c_dir = pod_workdir
                    .join("init")
                    .join(sanitize_path_component(&c.name));
                let log_path = c_dir.join("output.log").to_string_lossy().into_owned();
                ContainerRuntimeStatus {
                    name: c.name.clone(),
                    image: c.image.clone(),
                    state: "waiting".to_string(),
                    ready: false,
                    started: false,
                    restart_count: 0,
                    exit_code: None,
                    reason: Some("PodInitializing".to_string()),
                    message: None,
                    started_at_ms: 0,
                    finished_at_ms: 0,
                    log_path: Some(log_path),
                    oci_binary: None,
                    oci_container_id: None,
                    oci_root: None,
                    last_terminated: None,
                }
            })
            .collect();

        if let Ok(raw) = serde_json::to_vec(&init_statuses) {
            self.report_raw_kv(&init_status_key, &raw).await;
        }
        pod.phase = PodPhase::Starting;
        self.report_pod_status(key, pod).await;

        let cache_dir = self.cfg.work_dir.join("oci-cache");
        let restart_policy = pod.runtime_spec.restart_policy;

        for (idx, ic) in init_specs.iter().enumerate() {
            let mut restarts: u32 = 0;
            loop {
                if *cancel_rx.borrow() {
                    return Err("cancelled".to_string());
                }

                // Pull OCI image for this init container if specified.
                let rootfs = if !ic.image.is_empty() {
                    let pull_res = tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => return Err("cancelled".to_string()),
                        res = crate::oci_image::pull_image_with_mirror(&ic.image, &cache_dir, self.cfg.registry_mirror.as_deref()) => res,
                    };
                    match pull_res {
                        Ok(path) => Some(path),
                        Err(err) => {
                            let msg = format!("failed to pull init image {}: {err}", ic.image);
                            init_statuses[idx].state = "waiting".to_string();
                            init_statuses[idx].reason = Some("ErrImagePull".to_string());
                            init_statuses[idx].message = Some(msg.clone());
                            if let Ok(raw) = serde_json::to_vec(&init_statuses) {
                                self.report_raw_kv(&init_status_key, &raw).await;
                            }
                            if restart_policy == RestartPolicy::Never {
                                return Err(msg);
                            }
                            restarts = restarts.saturating_add(1);
                            let delay = image_pull_backoff_delay(restarts);
                            tokio::select! {
                                biased;
                                _ = cancel_rx.changed() => return Err("cancelled".to_string()),
                                () = tokio::time::sleep(delay) => continue,
                            }
                        }
                    }
                } else {
                    None
                };

                let c_dir = pod_workdir
                    .join("init")
                    .join(sanitize_path_component(&ic.name));
                let _ = std::fs::create_dir_all(&c_dir);

                let mut c_env = ic.env.clone();
                if let Some(ref rf) = rootfs {
                    c_env.insert("TACHYK_ROOTFS".to_string(), rf.display().to_string());
                }
                if !ic.image.is_empty() {
                    c_env.insert("TACHYK_IMAGE".to_string(), ic.image.clone());
                }
                if let Some(ref wd) = ic.working_dir {
                    c_env.insert("TACHYK_WORKDIR".to_string(), wd.clone());
                }
                c_env.insert(
                    "TACHYK_POD_VOLUMES_DIR".to_string(),
                    volumes_dir.display().to_string(),
                );
                if let Ok(mj) = serde_json::to_string(&ic.volume_mounts) {
                    c_env.insert("TACHYK_MOUNTS_JSON".to_string(), mj);
                }
                for passthrough in [
                    "TACHYK_VOLUMES_JSON",
                    "TACHYK_HOST_ALIASES_JSON",
                    "TACHYK_HOST_NETWORK",
                    "TACHYK_POD_NETNS_PATH",
                    "TACHYK_DNS_CONFIG_JSON",
                    "TACHYK_POD_HOSTNAME",
                    "TACHYK_POD_SUBDOMAIN",
                    "TACHYK_SET_HOSTNAME_AS_FQDN",
                    "TACHYK_POD_NAMESPACE",
                ] {
                    if let Some(v) = pod.runtime_spec.env.get(passthrough) {
                        c_env.insert(passthrough.to_string(), v.clone());
                    }
                }
                c_env.insert("TACHYK_COMBINED_LOG".to_string(), "1".to_string());

                let mut c_pod = pod.clone();
                c_pod.runtime_spec.command = ic.command.clone();
                c_pod.runtime_spec.args = ic.args.clone();
                c_pod.runtime_spec.env = c_env;

                let isolation = self.isolation_options();
                let spawned = match spawn_pod_process_in_workdir_with_isolation(
                    &self.backend,
                    &self.cfg.work_dir,
                    &c_dir,
                    volumes_dir,
                    &self.cfg.node_name,
                    &c_pod,
                    &isolation,
                ) {
                    Ok(s) => s,
                    Err(err) => {
                        let msg = format!("failed to spawn init container {}: {err}", ic.name);
                        init_statuses[idx].state = "terminated".to_string();
                        init_statuses[idx].exit_code = Some(-1);
                        init_statuses[idx].reason = Some("StartError".to_string());
                        init_statuses[idx].message = Some(msg.clone());
                        init_statuses[idx].finished_at_ms = now_ms();
                        if let Ok(raw) = serde_json::to_vec(&init_statuses) {
                            self.report_raw_kv(&init_status_key, &raw).await;
                        }
                        return Err(msg);
                    }
                };

                let mut child = spawned.child;
                let pgid = spawned.pgid;
                let oci_cleanup = spawned.oci_cleanup;
                let overlay_merged = spawned.overlay_merged;
                let cgroup_dir = spawned.cgroup_dir;
                let log_file = spawned.stderr_log;
                let _ = wait_for_oci_state_ready(
                    &mut child,
                    oci_cleanup.as_ref(),
                    Duration::from_millis(2000),
                )
                .await;
                let started_at_ms = now_ms();

                init_statuses[idx].state = "running".to_string();
                init_statuses[idx].ready = false;
                init_statuses[idx].started = true;
                init_statuses[idx].started_at_ms = started_at_ms;
                init_statuses[idx].restart_count = restarts;
                init_statuses[idx].reason = None;
                init_statuses[idx].message = None;
                init_statuses[idx].log_path = Some(log_file.to_string_lossy().into_owned());
                if let Some((ref bin, ref cid, ref oci_root)) = oci_cleanup {
                    init_statuses[idx].oci_binary = Some(bin.to_string_lossy().into_owned());
                    init_statuses[idx].oci_container_id = Some(cid.clone());
                    init_statuses[idx].oci_root = Some(oci_root.to_string_lossy().into_owned());
                }
                if let Ok(raw) = serde_json::to_vec(&init_statuses) {
                    self.report_raw_kv(&init_status_key, &raw).await;
                }
                self.report_pod_status(key, pod).await;

                if ic.restart_policy.as_deref() == Some("Always") {
                    // Native sidecar initContainer: run optional postStart & startupProbe,
                    // mark started+ready once startup succeeds, then supervise in background
                    // so app containers can start immediately.
                    let mut lifecycle_cfg: PodLifecycleConfig = c_pod
                        .runtime_spec
                        .env
                        .get("TACHYK_LIFECYCLE_JSON")
                        .and_then(|raw| serde_json::from_str(raw).ok())
                        .unwrap_or_default();
                    if let Some((bin, cid, oci_root)) = &oci_cleanup {
                        lifecycle_cfg.rewrite_exec_for_oci(bin, Some(oci_root.as_path()), cid);
                    }
                    if c_pod
                        .runtime_spec
                        .env
                        .contains_key(crate::pod_netns::POD_NETNS_ENV)
                        && let Some(ref ip) = c_pod.pod_ip
                    {
                        lifecycle_cfg.rewrite_loopback_host(ip);
                    }
                    if let Some(post_start) = lifecycle_cfg.post_start.clone() {
                        tokio::spawn(async move {
                            let _ =
                                execute_post_start_hook(&post_start, Duration::from_secs(10)).await;
                        });
                    }
                    let mut probe_cfg: PodProbeConfig = c_pod
                        .runtime_spec
                        .env
                        .get("TACHYK_PROBES_JSON")
                        .and_then(|raw| serde_json::from_str(raw).ok())
                        .unwrap_or_default();
                    if let Some((bin, cid, oci_root)) = &oci_cleanup {
                        probe_cfg.rewrite_exec_for_oci(bin, Some(oci_root.as_path()), cid);
                    }
                    if c_pod
                        .runtime_spec
                        .env
                        .contains_key(crate::pod_netns::POD_NETNS_ENV)
                        && let Some(ref ip) = c_pod.pod_ip
                    {
                        probe_cfg.rewrite_loopback_host(ip);
                    }
                    let startup_spec = probe_cfg.startup.clone();
                    let mut sidecar_started = startup_spec.is_none();
                    let mut early_exit: Option<i32> = None;
                    if let Some(startup) = startup_spec {
                        let probe_state = crate::probes::PodReadinessState::new(true, false);
                        let mut probe_sub = probe_state.subscribe();
                        let (probe_cancel_tx, probe_cancel_rx) = watch::channel(false);
                        let probe_handle = ProbeRunner::spawn(
                            PodProbeConfig {
                                startup: Some(startup),
                                liveness: None,
                                readiness: None,
                            },
                            Arc::clone(&probe_state),
                            probe_cancel_rx,
                        );
                        loop {
                            let snap = probe_sub.borrow_and_update().clone();
                            if snap.started {
                                sidecar_started = true;
                                break;
                            }
                            if !snap.alive {
                                break;
                            }
                            tokio::select! {
                                            biased;
                                            _ = cancel_rx.changed() => {
                                                let _ = probe_cancel_tx.send(true);
                                                let _ = probe_handle.await;
                                                terminate_process_group(
                                                    &mut child,
                                                    pgid,
                                                    self.cfg.grace_period,
                                                    oci_cleanup.as_ref(),
                                                ).await;
                                                if let Some(ref merged) = overlay_merged {
                                                    unmount_overlay_rootfs(merged);
                                                }
                            cleanup_pod_cgroup(cgroup_dir.as_deref());
                                                return Err("cancelled".to_string());
                                            }
                                            res = child.wait() => {
                                                let code = match res {
                                                    Ok(st) => st.code().unwrap_or(-1),
                                                    Err(_) => -1,
                                                };
                                                early_exit = Some(code);
                                                break;
                                            }
                                            ch = probe_sub.changed() => {
                                                if ch.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                        }
                        let _ = probe_cancel_tx.send(true);
                        let _ = probe_handle.await;
                    }
                    if sidecar_started && early_exit.is_none() {
                        init_statuses[idx].ready = true;
                        init_statuses[idx].started = true;
                        if let Ok(raw) = serde_json::to_vec(&init_statuses) {
                            self.report_raw_kv(&init_status_key, &raw).await;
                        }
                        let grace = self.cfg.grace_period;
                        let mut sc_cancel = sidecar_cancel_rx.clone();
                        let pre_stop = lifecycle_cfg.pre_stop.clone();
                        let h = tokio::spawn(async move {
                            tokio::select! {
                                biased;
                                _ = sc_cancel.changed() => {
                                    if let Some(ref hook) = pre_stop {
                                        let timeout = grace.max(Duration::from_secs(5));
                                        let _ = execute_lifecycle_hook(hook, timeout).await;
                                    }
                                    terminate_process_group(
                                        &mut child,
                                        pgid,
                                        grace,
                                        oci_cleanup.as_ref(),
                                    ).await;
                                }
                                _ = child.wait() => {
                                    if let Some((bin, cid, oci_root)) = &oci_cleanup {
                                        let _ = std::process::Command::new(bin)
                                            .arg("--root")
                                            .arg(oci_root)
                                            .args(["delete", "-f", cid])
                                            .stdout(std::process::Stdio::null())
                                            .stderr(std::process::Stdio::null())
                                            .status();
                                    }
                                }
                            }
                            if let Some(ref merged) = overlay_merged {
                                unmount_overlay_rootfs(merged);
                            }
                            cleanup_pod_cgroup(cgroup_dir.as_deref());
                        });
                        sidecar_handles.push(h);
                        break;
                    }
                    // Sidecar failed startupProbe or exited early: clean up and retry with backoff.
                    if early_exit.is_none() {
                        terminate_process_group(
                            &mut child,
                            pgid,
                            self.cfg.grace_period,
                            oci_cleanup.as_ref(),
                        )
                        .await;
                    } else if let Some((bin, cid, oci_root)) = &oci_cleanup {
                        let _ = std::process::Command::new(bin)
                            .arg("--root")
                            .arg(oci_root)
                            .args(["delete", "-f", cid])
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                    }
                    if let Some(ref merged) = overlay_merged {
                        unmount_overlay_rootfs(merged);
                    }
                    cleanup_pod_cgroup(cgroup_dir.as_deref());
                    let exit_code = early_exit.unwrap_or(-1);
                    let finished_at_ms = now_ms();
                    restarts = restarts.saturating_add(1);
                    let fail_msg = format!(
                        "sidecar init container {} failed startup (exit {exit_code})",
                        ic.name
                    );
                    init_statuses[idx].last_terminated = Some(ContainerLastTerminated {
                        exit_code,
                        reason: Some("Error".to_string()),
                        message: Some(fail_msg),
                        started_at_ms,
                        finished_at_ms,
                    });
                    init_statuses[idx].state = "waiting".to_string();
                    init_statuses[idx].ready = false;
                    init_statuses[idx].started = false;
                    init_statuses[idx].restart_count = restarts;
                    init_statuses[idx].exit_code = Some(exit_code);
                    init_statuses[idx].reason = Some("CrashLoopBackOff".to_string());
                    init_statuses[idx].finished_at_ms = finished_at_ms;
                    init_statuses[idx].oci_binary = None;
                    init_statuses[idx].oci_container_id = None;
                    init_statuses[idx].oci_root = None;
                    if let Ok(raw) = serde_json::to_vec(&init_statuses) {
                        self.report_raw_kv(&init_status_key, &raw).await;
                    }
                    let exp = restarts.min(4);
                    let backoff = Duration::from_millis((150u64 << exp).min(1500));
                    tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => return Err("cancelled".to_string()),
                        () = tokio::time::sleep(backoff) => continue,
                    }
                }

                let wait_res = tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        terminate_process_group(
                            &mut child,
                            pgid,
                            self.cfg.grace_period,
                            oci_cleanup.as_ref(),
                        ).await;
                        if let Some(ref merged) = overlay_merged {
                            unmount_overlay_rootfs(merged);
                        }
                cleanup_pod_cgroup(cgroup_dir.as_deref());
                        return Err("cancelled".to_string());
                    }
                    res = child.wait() => res,
                };

                if let Some((bin, cid, oci_root)) = &oci_cleanup {
                    let _ = std::process::Command::new(bin)
                        .arg("--root")
                        .arg(oci_root)
                        .args(["delete", "-f", cid])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                }
                if let Some(ref merged) = overlay_merged {
                    unmount_overlay_rootfs(merged);
                }
                cleanup_pod_cgroup(cgroup_dir.as_deref());

                self.sync_container_log_to_store(&pod.namespace, &pod.name, &ic.name, &log_file)
                    .await;

                let finished_at_ms = now_ms();
                let exit_code = match wait_res {
                    Ok(st) => st.code().unwrap_or(-1),
                    Err(_) => -1,
                };

                if exit_code == 0 {
                    init_statuses[idx].state = "terminated".to_string();
                    init_statuses[idx].ready = true;
                    init_statuses[idx].started = false;
                    init_statuses[idx].exit_code = Some(0);
                    init_statuses[idx].reason = Some("Completed".to_string());
                    init_statuses[idx].finished_at_ms = finished_at_ms;
                    init_statuses[idx].oci_binary = None;
                    init_statuses[idx].oci_container_id = None;
                    init_statuses[idx].oci_root = None;
                    if let Ok(raw) = serde_json::to_vec(&init_statuses) {
                        self.report_raw_kv(&init_status_key, &raw).await;
                    }
                    self.report_pod_status(key, pod).await;
                    break;
                }

                let fail_msg = format!("init container {} exited with code {exit_code}", ic.name);
                if restart_policy == RestartPolicy::Never {
                    init_statuses[idx].state = "terminated".to_string();
                    init_statuses[idx].ready = false;
                    init_statuses[idx].started = false;
                    init_statuses[idx].exit_code = Some(exit_code);
                    init_statuses[idx].reason = Some("Error".to_string());
                    init_statuses[idx].message = Some(fail_msg.clone());
                    init_statuses[idx].finished_at_ms = finished_at_ms;
                    init_statuses[idx].oci_binary = None;
                    init_statuses[idx].oci_container_id = None;
                    init_statuses[idx].oci_root = None;
                    if let Ok(raw) = serde_json::to_vec(&init_statuses) {
                        self.report_raw_kv(&init_status_key, &raw).await;
                    }
                    return Err(fail_msg);
                }

                // RestartAlways / OnFailure: record lastState, increment restartCount, keep Pod Pending.
                restarts = restarts.saturating_add(1);
                init_statuses[idx].last_terminated = Some(ContainerLastTerminated {
                    exit_code,
                    reason: Some("Error".to_string()),
                    message: Some(fail_msg),
                    started_at_ms,
                    finished_at_ms,
                });
                init_statuses[idx].state = "waiting".to_string();
                init_statuses[idx].ready = false;
                init_statuses[idx].started = false;
                init_statuses[idx].restart_count = restarts;
                init_statuses[idx].exit_code = Some(exit_code);
                init_statuses[idx].reason = Some(if restarts > 1 {
                    "CrashLoopBackOff".to_string()
                } else {
                    "Error".to_string()
                });
                init_statuses[idx].finished_at_ms = finished_at_ms;
                init_statuses[idx].oci_binary = None;
                init_statuses[idx].oci_container_id = None;
                init_statuses[idx].oci_root = None;
                if let Ok(raw) = serde_json::to_vec(&init_statuses) {
                    self.report_raw_kv(&init_status_key, &raw).await;
                }
                pod.phase = PodPhase::Starting;
                self.report_pod_status(key, pod).await;

                let exp = restarts.min(4);
                let backoff = Duration::from_millis((150u64 << exp).min(1500));
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => return Err("cancelled".to_string()),
                    () = tokio::time::sleep(backoff) => {}
                }
            }
        }

        Ok(())
    }

    async fn prepare_image_volumes(
        &self,
        volumes_dir: &std::path::Path,
        env: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        let Some(raw) = env.get("TACHYK_VOLUMES_JSON").filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let volumes: Vec<crate::runtime::PodVolumeSpec> =
            serde_json::from_str(raw).unwrap_or_default();
        let image_vols: Vec<&crate::runtime::PodVolumeSpec> =
            volumes.iter().filter(|v| v.kind == "image").collect();
        if image_vols.is_empty() {
            return Ok(());
        }
        std::fs::create_dir_all(volumes_dir)
            .map_err(|e| format!("create volumes dir {}: {e}", volumes_dir.display()))?;
        // Share the node image cache, which orphan sweeps preserve.
        let cache_dir = self.cfg.work_dir.join("oci-cache");
        for vol in image_vols {
            let img_ref = vol
                .image_reference
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("image volume '{}' missing image_reference", vol.name))?;
            let rootfs = crate::oci_image::pull_image_with_mirror(
                img_ref,
                &cache_dir,
                self.cfg.registry_mirror.as_deref(),
            )
            .await
            .map_err(|e| format!("pull image volume '{}' ({img_ref}): {e}", vol.name))?;
            let vol_dir = volumes_dir.join(sanitize_path_component(&vol.name));
            #[cfg(unix)]
            {
                let already_linked = std::fs::symlink_metadata(&vol_dir)
                    .ok()
                    .filter(|m| m.file_type().is_symlink())
                    .and_then(|_| std::fs::read_link(&vol_dir).ok())
                    .is_some_and(|t| t == rootfs);
                if !already_linked {
                    if let Ok(meta) = std::fs::symlink_metadata(&vol_dir) {
                        if meta.file_type().is_symlink() || meta.is_file() {
                            let _ = std::fs::remove_file(&vol_dir);
                        } else if meta.is_dir() {
                            let _ = std::fs::remove_dir_all(&vol_dir);
                        }
                    }
                    std::os::unix::fs::symlink(&rootfs, &vol_dir).map_err(|e| {
                        format!(
                            "symlink image volume '{}' ({} -> {}): {e}",
                            vol.name,
                            vol_dir.display(),
                            rootfs.display()
                        )
                    })?;
                }
            }
        }
        Ok(())
    }

    async fn run_multi_container_pod_lifecycle(
        self: Arc<Self>,
        key: String,
        mut pod: Pod,
        containers: Vec<ContainerSpecInput>,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        if *cancel_rx.borrow() {
            return;
        }

        let pod_workdir = pod_workdir_path(&self.cfg.work_dir, &pod.namespace, &pod.name);
        let volumes_dir = pod_workdir.join("volumes");
        if let Err(err) =
            crate::runtime::prepare_container_workdir_dirs(&self.cfg.work_dir, &pod_workdir)
        {
            eprintln!("tachyk-agent [ERROR] pod={key} stage=workdir error={err}");
            pod.phase = PodPhase::Failed;
            pod.runtime_status.exit_code = Some(-1);
            pod.runtime_status.reason = Some("CreateContainerConfigError".to_string());
            pod.runtime_status.message = Some(format!("cannot prepare pod work directory: {err}"));
            self.report_pod_status(&key, &pod).await;
            return;
        }
        if let Err(err) = self
            .prepare_image_volumes(&volumes_dir, &pod.runtime_spec.env)
            .await
        {
            let msg = format!("failed to prepare image volumes: {err}");
            eprintln!("tachyk-agent [ERROR] pod={key} stage=image_volumes error={err}");
            pod.phase = PodPhase::Failed;
            pod.runtime_status.exit_code = Some(-1);
            pod.runtime_status.reason = Some("ErrImagePull".to_string());
            pod.runtime_status.message = Some(msg);
            pod.runtime_status.finished_at_ms = now_ms();
            self.report_pod_status(&key, &pod).await;
            return;
        }
        if let Err(err) = materialize_volumes_from_env(&volumes_dir, &pod.runtime_spec.env) {
            let msg = format!("failed to materialize pod volumes: {err}");
            eprintln!("tachyk-agent [ERROR] pod={key} stage=volumes error={err}");
            pod.phase = PodPhase::Failed;
            pod.runtime_status.exit_code = Some(-1);
            pod.runtime_status.reason = Some("CreateContainerConfigError".to_string());
            pod.runtime_status.message = Some(msg);
            pod.runtime_status.finished_at_ms = now_ms();
            self.report_pod_status(&key, &pod).await;
            return;
        }

        // Execute OCI initContainers sequentially if specified in pod env.
        let (sidecar_cancel_tx, sidecar_handles) = match self
            .run_oci_init_containers(&key, &mut pod, &pod_workdir, &volumes_dir, &mut cancel_rx)
            .await
        {
            Ok(sc) => sc,
            Err(err) => {
                if *cancel_rx.borrow() {
                    return;
                }
                let msg = format!("init container failed: {err}");
                eprintln!("tachyk-agent [ERROR] pod={key} stage=init_container error={err}");
                pod.phase = PodPhase::Failed;
                pod.runtime_status.exit_code = Some(-1);
                pod.runtime_status.reason = Some("InitContainerError".to_string());
                pod.runtime_status.message = Some(msg);
                pod.runtime_status.finished_at_ms = now_ms();
                self.report_pod_status(&key, &pod).await;
                return;
            }
        };

        // Execute initContainers sequentially if specified in pod env.
        if let Some(init_json) = pod.runtime_spec.env.get("TACHYK_INIT_CONTAINERS_JSON")
            && let Ok(init_specs) = serde_json::from_str::<Vec<InitContainerSpec>>(init_json)
            && !init_specs.is_empty()
            && let Err(err) = run_init_containers(
                &init_specs,
                pod.runtime_spec.restart_policy,
                3,
                &mut cancel_rx,
            )
            .await
        {
            let msg = format!("init container failed: {err}");
            eprintln!("tachyk-agent [ERROR] pod={key} stage=init_container error={err}");
            pod.phase = PodPhase::Failed;
            pod.runtime_status.exit_code = Some(-1);
            pod.runtime_status.reason = Some("InitContainerError".to_string());
            pod.runtime_status.message = Some(msg);
            pod.runtime_status.finished_at_ms = now_ms();
            self.report_pod_status(&key, &pod).await;
            return;
        }

        let restart_policy = pod.runtime_spec.restart_policy;
        let initial_statuses: Vec<ContainerRuntimeStatus> = containers
            .iter()
            .map(|c| {
                let c_dir = pod_workdir
                    .join("containers")
                    .join(sanitize_path_component(&c.name));
                let log_path = c_dir.join("output.log").to_string_lossy().into_owned();
                ContainerRuntimeStatus {
                    name: c.name.clone(),
                    image: c.image.clone(),
                    state: "waiting".to_string(),
                    ready: false,
                    started: false,
                    restart_count: 0,
                    exit_code: None,
                    reason: Some("ContainerCreating".to_string()),
                    message: None,
                    started_at_ms: 0,
                    finished_at_ms: 0,
                    log_path: Some(log_path),
                    oci_binary: None,
                    oci_container_id: None,
                    oci_root: None,
                    last_terminated: None,
                }
            })
            .collect();

        let pod_cdi_injection = pod
            .runtime_spec
            .env
            .get(gpu::TACHYK_CDI_INJECTION_ENV)
            .cloned();
        let pod_state = Arc::new(Mutex::new(pod));
        let statuses = Arc::new(Mutex::new(initial_statuses));
        self.publish_container_statuses(&key, &pod_state, &statuses)
            .await;

        let mut handles = Vec::with_capacity(containers.len());
        for (idx, c_spec) in containers.into_iter().enumerate() {
            let agent = Arc::clone(&self);
            let key_c = key.clone();
            let pod_state_c = Arc::clone(&pod_state);
            let statuses_c = Arc::clone(&statuses);
            let mut cancel_c = cancel_rx.clone();
            let c_workdir = pod_workdir
                .join("containers")
                .join(sanitize_path_component(&c_spec.name));
            let vol_dir_c = volumes_dir.clone();

            let cdi_injection_c = pod_cdi_injection.clone();
            let h = tokio::spawn(async move {
                let mut restarts: u32 = 0;
                loop {
                    if *cancel_c.borrow() {
                        return;
                    }
                    let mut c_env = c_spec.env.clone();
                    c_env.insert("TACHYK_COMBINED_LOG".to_string(), "1".to_string());
                    c_env.insert(
                        "TACHYK_POD_VOLUMES_DIR".to_string(),
                        vol_dir_c.to_string_lossy().into_owned(),
                    );
                    if let Some(ref wd) = c_spec.working_dir {
                        c_env.insert("TACHYK_WORKDIR".to_string(), wd.clone());
                    }
                    if !c_spec.volume_mounts.is_empty()
                        && let Ok(mj) = serde_json::to_string(&c_spec.volume_mounts)
                    {
                        c_env.insert("TACHYK_MOUNTS_JSON".to_string(), mj);
                    }

                    // Pull OCI image if specified and TACHYK_ROOTFS not pre-set, with bounded
                    // exponential backoff and immediate cancellation when the pod is deleted.
                    if !c_env.contains_key("TACHYK_ROOTFS") && !c_spec.image.is_empty() {
                        let cache_dir = agent.cfg.work_dir.join("oci-cache");
                        let mut pull_attempt: u32 = 0;
                        let rootfs = loop {
                            if *cancel_c.borrow() {
                                return;
                            }
                            let pull_res = tokio::select! {
                                biased;
                                _ = cancel_c.changed() => return,
                                res = crate::oci_image::pull_image_with_mirror(&c_spec.image, &cache_dir, agent.cfg.registry_mirror.as_deref()) => res,
                            };
                            match pull_res {
                                Ok(rootfs) => break rootfs,
                                Err(err) => {
                                    pull_attempt = pull_attempt.saturating_add(1);
                                    let delay = image_pull_backoff_delay(pull_attempt);
                                    let reason = if pull_attempt == 1 {
                                        "ErrImagePull"
                                    } else {
                                        "ImagePullBackOff"
                                    };
                                    let msg = format!(
                                        "failed to pull/unpack image {}: {err}",
                                        c_spec.image
                                    );
                                    eprintln!(
                                        "tachyk-agent [ERROR] pod={key_c} container={} stage=image_pull image={} attempt={pull_attempt} backoff={}s error={err}",
                                        c_spec.name,
                                        c_spec.image,
                                        delay.as_secs()
                                    );
                                    {
                                        let mut guard = statuses_c.lock().await;
                                        if let Some(st) = guard.get_mut(idx) {
                                            st.state = "waiting".to_string();
                                            st.ready = false;
                                            st.started = false;
                                            st.exit_code = None;
                                            st.reason = Some(reason.to_string());
                                            st.message = Some(msg);
                                        }
                                    }
                                    agent
                                        .publish_container_statuses(
                                            &key_c,
                                            &pod_state_c,
                                            &statuses_c,
                                        )
                                        .await;
                                    tokio::select! {
                                        biased;
                                        _ = cancel_c.changed() => return,
                                        () = tokio::time::sleep(delay) => {}
                                    }
                                }
                            }
                        };
                        c_env.insert("TACHYK_ROOTFS".to_string(), rootfs.display().to_string());
                    }

                    let mut c_pod = pod_state_c.lock().await.clone();
                    for pod_key_env in [
                        "TACHYK_VOLUMES_JSON",
                        "TACHYK_HOST_ALIASES_JSON",
                        "TACHYK_HOST_NETWORK",
                        "TACHYK_POD_NETNS_PATH",
                        "TACHYK_DNS_CONFIG_JSON",
                        "TACHYK_POD_HOSTNAME",
                        "TACHYK_POD_SUBDOMAIN",
                        "TACHYK_SET_HOSTNAME_AS_FQDN",
                        "TACHYK_POD_NAMESPACE",
                    ] {
                        if let Some(val) = c_pod.runtime_spec.env.get(pod_key_env) {
                            c_env
                                .entry(pod_key_env.to_string())
                                .or_insert_with(|| val.clone());
                        }
                    }
                    c_pod.runtime_spec.command = c_spec.command.clone();
                    c_pod.runtime_spec.args = c_spec.args.clone();
                    if let Some(ref cdi_json) = cdi_injection_c {
                        c_env.insert(gpu::TACHYK_CDI_INJECTION_ENV.to_string(), cdi_json.clone());
                    }
                    c_pod.runtime_spec.env = c_env;

                    let isolation = agent.isolation_options();
                    let spawned = match spawn_pod_process_in_workdir_with_isolation(
                        &agent.backend,
                        &agent.cfg.work_dir,
                        &c_workdir,
                        &vol_dir_c,
                        &agent.cfg.node_name,
                        &c_pod,
                        &isolation,
                    ) {
                        Ok(s) => s,
                        Err(err) => {
                            let msg = format!(
                                "failed to spawn container {} on backend {}: {err}",
                                c_spec.name,
                                agent.backend.as_str()
                            );
                            eprintln!(
                                "tachyk-agent [ERROR] pod={key_c} container={} stage=spawn error={err}",
                                c_spec.name
                            );
                            {
                                let mut guard = statuses_c.lock().await;
                                if let Some(st) = guard.get_mut(idx) {
                                    st.state = "terminated".to_string();
                                    st.ready = false;
                                    st.started = false;
                                    st.exit_code = Some(-1);
                                    st.reason = Some("CreateContainerError".to_string());
                                    st.message = Some(msg);
                                    st.finished_at_ms = now_ms();
                                }
                            }
                            agent
                                .publish_container_statuses(&key_c, &pod_state_c, &statuses_c)
                                .await;
                            return;
                        }
                    };

                    let mut child = spawned.child;
                    let c_stdin_key = crate::streams::ContainerStdinRegistry::key(
                        &c_pod.namespace,
                        &c_pod.name,
                        Some(&c_spec.name),
                    );
                    if let Some(child_stdin) = child.stdin.take() {
                        agent
                            .container_stdins
                            .register(c_stdin_key.clone(), child_stdin)
                            .await;
                    }
                    let pgid = spawned.pgid;
                    let c_spawn_workdir = spawned.workdir;
                    let oci_cleanup = spawned.oci_cleanup;
                    let overlay_merged = spawned.overlay_merged;
                    let cgroup_dir = spawned.cgroup_dir;
                    let log_file = spawned.stderr_log;
                    let _ = wait_for_oci_state_ready(
                        &mut child,
                        oci_cleanup.as_ref(),
                        Duration::from_millis(2000),
                    )
                    .await;

                    let mut lifecycle_cfg: PodLifecycleConfig = c_pod
                        .runtime_spec
                        .env
                        .get("TACHYK_LIFECYCLE_JSON")
                        .and_then(|raw| serde_json::from_str(raw).ok())
                        .unwrap_or_default();
                    if let Some((bin, cid, oci_root)) = &oci_cleanup {
                        lifecycle_cfg.rewrite_exec_for_oci(bin, Some(oci_root.as_path()), cid);
                    }
                    if c_pod
                        .runtime_spec
                        .env
                        .contains_key(crate::pod_netns::POD_NETNS_ENV)
                        && let Some(ref ip) = c_pod.pod_ip
                    {
                        lifecycle_cfg.rewrite_loopback_host(ip);
                    }
                    if let Some(post_start) = lifecycle_cfg.post_start.clone() {
                        tokio::spawn(async move {
                            let _ =
                                execute_post_start_hook(&post_start, Duration::from_secs(10)).await;
                        });
                    }

                    let mut probe_cfg: PodProbeConfig = c_pod
                        .runtime_spec
                        .env
                        .get("TACHYK_PROBES_JSON")
                        .and_then(|raw| serde_json::from_str(raw).ok())
                        .unwrap_or_default();
                    if let Some((bin, cid, oci_root)) = &oci_cleanup {
                        probe_cfg.rewrite_exec_for_oci(bin, Some(oci_root.as_path()), cid);
                    }
                    if c_pod
                        .runtime_spec
                        .env
                        .contains_key(crate::pod_netns::POD_NETNS_ENV)
                        && let Some(ref ip) = c_pod.pod_ip
                    {
                        probe_cfg.rewrite_loopback_host(ip);
                    }
                    let has_probes = probe_cfg.startup.is_some()
                        || probe_cfg.liveness.is_some()
                        || probe_cfg.readiness.is_some();
                    let probe_key = format!("{key_c}/{}", c_spec.name);
                    let readiness_state = agent.readiness.register(&probe_key, &probe_cfg).await;
                    let mut probe_sub = readiness_state.subscribe();
                    let (probe_cancel_tx, probe_cancel_rx) = watch::channel(false);
                    let started_at_ms = now_ms();
                    let probe_handle = if has_probes {
                        Some(ProbeRunner::spawn(
                            probe_cfg,
                            Arc::clone(&readiness_state),
                            probe_cancel_rx,
                        ))
                    } else {
                        None
                    };

                    let initial_snap = probe_sub.borrow().clone();
                    let mut last_ready = !has_probes || initial_snap.ready;
                    let mut last_started = !has_probes || initial_snap.started;

                    {
                        let mut guard = statuses_c.lock().await;
                        if let Some(st) = guard.get_mut(idx) {
                            st.state = "running".to_string();
                            st.ready = last_ready;
                            st.started = last_started;
                            st.restart_count = restarts;
                            st.exit_code = None;
                            st.reason = None;
                            st.message = None;
                            st.started_at_ms = started_at_ms;
                            st.log_path = Some(log_file.to_string_lossy().into_owned());
                            if let Some((ref bin, ref cid, ref oci_root)) = oci_cleanup {
                                st.oci_binary = Some(bin.to_string_lossy().into_owned());
                                st.oci_container_id = Some(cid.clone());
                                st.oci_root = Some(oci_root.to_string_lossy().into_owned());
                            } else {
                                st.oci_binary = None;
                                st.oci_container_id = None;
                                st.oci_root = None;
                            }
                        }
                    }
                    agent
                        .publish_container_statuses(&key_c, &pod_state_c, &statuses_c)
                        .await;

                    let (p_ns_live, p_name_live) = {
                        let p = pod_state_c.lock().await;
                        (p.namespace.clone(), p.name.clone())
                    };
                    let mut log_tick = tokio::time::interval(Duration::from_millis(500));
                    log_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    log_tick.tick().await;
                    let mut last_synced_log_len = 0u64;
                    let mut liveness_killed = false;
                    let exit_status = loop {
                        tokio::select! {
                                    biased;
                                    _ = cancel_c.changed() => {
                                        let _ = probe_cancel_tx.send(true);
                                        if let Some(h) = probe_handle {
                                            let _ = h.await;
                                        }
                                        if let Some(ref pre_stop) = lifecycle_cfg.pre_stop {
                                            let hook_timeout = agent.cfg.grace_period.max(Duration::from_secs(5));
                                            let _ = execute_lifecycle_hook(pre_stop, hook_timeout).await;
                                        }
                                        agent.readiness.remove(&probe_key).await;
                                        terminate_process_group(
                                            &mut child,
                                            pgid,
                                            agent.cfg.grace_period,
                                            oci_cleanup.as_ref(),
                                        ).await;
                                        if let Some(ref merged) = overlay_merged {
                                            unmount_overlay_rootfs(merged);
                                        }
                        cleanup_pod_cgroup(cgroup_dir.as_deref());
                                        let (p_ns, p_name) = {
                                            let p = pod_state_c.lock().await;
                                            (p.namespace.clone(), p.name.clone())
                                        };
                                        agent
                                            .report_raw_kv(&format!("pod_terminated/{p_ns}/{p_name}"), b"1")
                                            .await;
                                        return;
                                    }
                                    changed = probe_sub.changed(), if has_probes => {
                                        if changed.is_err() {
                                            continue;
                                        }
                                        let st_now = probe_sub.borrow().clone();
                                        if !st_now.alive {
                                            liveness_killed = true;
                                            if let Some(ref pre_stop) = lifecycle_cfg.pre_stop {
                                                let hook_timeout = agent.cfg.grace_period.max(Duration::from_secs(5));
                                                let _ = execute_lifecycle_hook(pre_stop, hook_timeout).await;
                                            }
                                            terminate_process_group(
                                                &mut child,
                                                pgid,
                                                agent.cfg.grace_period,
                                                oci_cleanup.as_ref(),
                                            ).await;
                                            break Err(std::io::Error::other("liveness probe failed"));
                                        }
                                        if st_now.ready != last_ready || st_now.started != last_started {
                                            last_ready = st_now.ready;
                                            last_started = st_now.started;
                                            {
                                                let mut guard = statuses_c.lock().await;
                                                if let Some(st) = guard.get_mut(idx) {
                                                    st.ready = last_ready;
                                                    st.started = last_started;
                                                }
                                            }
                                            agent
                                                .publish_container_statuses(&key_c, &pod_state_c, &statuses_c)
                                                .await;
                                        }
                                    }
                                    res = child.wait() => {
                                        agent.container_stdins.remove(&c_stdin_key).await;
                                        break res;
                                    }
                                    _ = log_tick.tick() => {
                                        if let Ok(md) = std::fs::metadata(&log_file)
                                            && md.len() != last_synced_log_len
                                            && md.len() > 0
                                        {
                                            last_synced_log_len = md.len();
                                            agent
                                                .sync_container_log_to_store(
                                                    &p_ns_live,
                                                    &p_name_live,
                                                    &c_spec.name,
                                                    &log_file,
                                                )
                                                .await;
                                        }
                                    }
                                }
                    };

                    let _ = probe_cancel_tx.send(true);
                    if let Some(h) = probe_handle {
                        let _ = h.await;
                    }
                    agent.readiness.remove(&probe_key).await;

                    let (exit_code, wait_err) = match exit_status {
                        Ok(st) => (st.code().unwrap_or(-1), None),
                        Err(err) => (-1, Some(err.to_string())),
                    };

                    let term_msg_path = c_pod
                        .runtime_spec
                        .env
                        .get("TACHYK_TERM_MSG_PATH")
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("/dev/termination-log");
                    let term_msg_policy = c_pod
                        .runtime_spec
                        .env
                        .get("TACHYK_TERM_MSG_POLICY")
                        .map(String::as_str)
                        .unwrap_or("File");
                    let term_message = read_termination_message(
                        &c_spawn_workdir,
                        overlay_merged.as_deref(),
                        term_msg_path,
                        term_msg_policy,
                        exit_code,
                        &log_file,
                    );

                    {
                        let mut guard = statuses_c.lock().await;
                        if let Some(st) = guard.get_mut(idx) {
                            st.oci_binary = None;
                            st.oci_container_id = None;
                            st.oci_root = None;
                        }
                    }
                    agent
                        .publish_container_statuses(&key_c, &pod_state_c, &statuses_c)
                        .await;
                    if let Some((bin, cid, oci_root)) = &oci_cleanup {
                        let _ = std::process::Command::new(bin)
                            .arg("--root")
                            .arg(oci_root)
                            .args(["delete", "-f", cid])
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                    }
                    if let Some(ref merged) = overlay_merged {
                        unmount_overlay_rootfs(merged);
                    }
                    cleanup_pod_cgroup(cgroup_dir.as_deref());

                    let (reason, message) = if exit_code == 0 {
                        ("Completed".to_string(), term_message)
                    } else {
                        let log_tail = std::fs::read_to_string(&log_file)
                            .ok()
                            .map(|s| {
                                let trimmed = s.trim();
                                if trimmed.len() > 512 {
                                    trimmed[trimmed.len() - 512..].to_string()
                                } else {
                                    trimmed.to_string()
                                }
                            })
                            .filter(|s| !s.is_empty());
                        let diag = match (wait_err.as_deref(), log_tail.as_deref()) {
                            (Some(we), Some(le)) => format!("{we}; output: {le}"),
                            (Some(we), None) => we.to_string(),
                            (None, Some(le)) => le.to_string(),
                            (None, None) => format!("container exited with code {exit_code}"),
                        };
                        eprintln!(
                            "tachyk-agent [ERROR] pod={key_c} container={} stage=exit exit_code={exit_code} message={diag}",
                            c_spec.name
                        );
                        let status_msg = if term_msg_policy == "FallbackToLogsOnError" {
                            term_message.or(Some(diag))
                        } else {
                            term_message.or(wait_err)
                        };
                        ("Error".to_string(), status_msg)
                    };

                    let finished_at_ms = now_ms();
                    let last_term = ContainerLastTerminated {
                        exit_code,
                        reason: Some(reason.clone()),
                        message: message.clone(),
                        started_at_ms,
                        finished_at_ms,
                    };

                    {
                        let mut guard = statuses_c.lock().await;
                        if let Some(st) = guard.get_mut(idx) {
                            st.state = "terminated".to_string();
                            st.ready = false;
                            st.started = false;
                            st.restart_count = restarts;
                            st.exit_code = Some(exit_code);
                            st.reason = Some(reason);
                            st.message = message;
                            st.finished_at_ms = finished_at_ms;
                            st.oci_binary = None;
                            st.oci_container_id = None;
                            st.oci_root = None;
                        }
                    }
                    {
                        let (p_ns, p_name) = {
                            let p = pod_state_c.lock().await;
                            (p.namespace.clone(), p.name.clone())
                        };
                        agent
                            .sync_container_log_to_store(&p_ns, &p_name, &c_spec.name, &log_file)
                            .await;
                    }
                    agent
                        .publish_container_statuses(&key_c, &pod_state_c, &statuses_c)
                        .await;

                    let should_restart = match restart_policy {
                        RestartPolicy::Never => false,
                        RestartPolicy::OnFailure => exit_code != 0 || liveness_killed,
                        RestartPolicy::Always => true,
                    };
                    if !should_restart {
                        return;
                    }
                    restarts = restarts.saturating_add(1);
                    {
                        let mut guard = statuses_c.lock().await;
                        if let Some(st) = guard.get_mut(idx) {
                            st.state = "waiting".to_string();
                            st.ready = false;
                            st.started = false;
                            st.restart_count = restarts;
                            st.reason = Some(if restarts > 1 {
                                "CrashLoopBackOff".to_string()
                            } else {
                                "ContainerCreating".to_string()
                            });
                            st.last_terminated = Some(last_term);
                        }
                    }
                    agent
                        .publish_container_statuses(&key_c, &pod_state_c, &statuses_c)
                        .await;

                    let exp = restarts.min(5);
                    let backoff_ms = (50u64.saturating_mul(1u64 << exp)).min(1000);
                    tokio::select! {
                        biased;
                        _ = cancel_c.changed() => return,
                        () = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    }
                }
            });
            handles.push(h);
        }

        // Watch pod_ephemeral_specs/<ns>/<name> and execute ephemeral containers added at runtime.
        let (eph_stop_tx, mut eph_stop_rx) = watch::channel(false);
        let eph_handle = {
            let agent = Arc::clone(&self);
            let pod_state_e = Arc::clone(&pod_state);
            let mut cancel_e = cancel_rx.clone();
            let pod_workdir_e = pod_workdir.clone();
            let vol_dir_e = volumes_dir.clone();
            tokio::spawn(async move {
                let (p_ns, p_name) = {
                    let p = pod_state_e.lock().await;
                    (p.namespace.clone(), p.name.clone())
                };
                let specs_key = format!("pod_ephemeral_specs/{p_ns}/{p_name}");
                let statuses_key = format!("pod_ephemeral_statuses/{p_ns}/{p_name}");
                let eph_statuses: Arc<Mutex<Vec<ContainerRuntimeStatus>>> =
                    Arc::new(Mutex::new(Vec::new()));
                let mut launched: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                let mut eph_tasks = Vec::new();
                let mut poll = tokio::time::interval(Duration::from_millis(500));
                poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                            biased;
                            _ = cancel_e.changed() => break,
                            _ = eph_stop_rx.changed() => break,
                            _ = poll.tick() => {
                                let Some(raw) = agent.get_raw_kv(&specs_key).await else {
                                    continue;
                                };
                                let Ok(specs) = serde_json::from_slice::<Vec<ContainerSpecInput>>(&raw) else {
                                    continue;
                                };
                                for ec in specs {
                                    if !launched.insert(ec.name.clone()) {
                                        continue;
                                    }
                                    let e_dir = pod_workdir_e
                                        .join("ephemeral")
                                        .join(sanitize_path_component(&ec.name));
                                    let log_path =
                                        e_dir.join("output.log").to_string_lossy().into_owned();
                                    let e_idx = {
                                        let mut guard = eph_statuses.lock().await;
                                        let idx = guard.len();
                                        guard.push(ContainerRuntimeStatus {
                                            name: ec.name.clone(),
                                            image: ec.image.clone(),
                                            state: "waiting".to_string(),
                                            ready: false,
                                            started: false,
                                            restart_count: 0,
                                            exit_code: None,
                                            reason: Some("ContainerCreating".to_string()),
                                            message: None,
                                            started_at_ms: 0,
                                            finished_at_ms: 0,
                                            log_path: Some(log_path),
                                            oci_binary: None,
                                            oci_container_id: None,
                                            oci_root: None,
                                            last_terminated: None,
                                        });
                                        idx
                                    };
                                    let agent_t = Arc::clone(&agent);
                                    let pod_state_t = Arc::clone(&pod_state_e);
                                    let eph_statuses_t = Arc::clone(&eph_statuses);
                                    let statuses_key_t = statuses_key.clone();
                                    let mut cancel_t = cancel_e.clone();
                                    let vol_dir_t = vol_dir_e.clone();
                                    let p_ns_t = p_ns.clone();
                                    let p_name_t = p_name.clone();
                                    eph_tasks.push(tokio::spawn(async move {
                                        let mut e_env = ec.env.clone();
                                        e_env.insert("TACHYK_COMBINED_LOG".to_string(), "1".to_string());
                                        e_env.insert(
                                            "TACHYK_POD_VOLUMES_DIR".to_string(),
                                            vol_dir_t.to_string_lossy().into_owned(),
                                        );
                                        if let Some(ref wd) = ec.working_dir {
                                            e_env.insert("TACHYK_WORKDIR".to_string(), wd.clone());
                                        }
                                        if !ec.volume_mounts.is_empty()
                                            && let Ok(mj) = serde_json::to_string(&ec.volume_mounts)
                                        {
                                            e_env.insert("TACHYK_MOUNTS_JSON".to_string(), mj);
                                        }
                                        if !e_env.contains_key("TACHYK_ROOTFS") && !ec.image.is_empty()
                                        {
                                            let cache_dir = agent_t.cfg.work_dir.join("oci-cache");
                                            if let Ok(rootfs) =
                                                crate::oci_image::pull_image_with_mirror(&ec.image, &cache_dir, agent_t.cfg.registry_mirror.as_deref()).await
                                            {
                                                e_env.insert(
                                                    "TACHYK_ROOTFS".to_string(),
                                                    rootfs.display().to_string(),
                                                );
                                            }
                                        }
                                        let mut e_pod = pod_state_t.lock().await.clone();
                                        for pod_key_env in [
                                            "TACHYK_VOLUMES_JSON",
                                            "TACHYK_HOST_ALIASES_JSON",
                                            "TACHYK_HOST_NETWORK",
                                            "TACHYK_POD_NETNS_PATH",
                                            "TACHYK_DNS_CONFIG_JSON",
                                            "TACHYK_POD_HOSTNAME",
                                            "TACHYK_POD_SUBDOMAIN",
                                            "TACHYK_SET_HOSTNAME_AS_FQDN",
                                            "TACHYK_POD_NAMESPACE",
                                        ] {
                                            if let Some(val) = e_pod.runtime_spec.env.get(pod_key_env) {
                                                e_env
                                                    .entry(pod_key_env.to_string())
                                                    .or_insert_with(|| val.clone());
                                            }
                                        }
                                        e_pod.runtime_spec.command = ec.command.clone();
                                        e_pod.runtime_spec.args = ec.args.clone();
                                        e_pod.runtime_spec.env = e_env;
                                        let isolation = agent_t.isolation_options();
                                        let spawned = match spawn_pod_process_in_workdir_with_isolation(
                                            &agent_t.backend,
                                            &agent_t.cfg.work_dir,
                                            &e_dir,
                                            &vol_dir_t,
                                            &agent_t.cfg.node_name,
                                            &e_pod,
                                            &isolation,
                                        ) {
                                            Ok(s) => s,
                                            Err(err) => {
                                                {
                                                    let mut g = eph_statuses_t.lock().await;
                                                    if let Some(st) = g.get_mut(e_idx) {
                                                        st.state = "terminated".to_string();
                                                        st.exit_code = Some(-1);
                                                        st.reason =
                                                            Some("CreateContainerError".to_string());
                                                        st.message = Some(err.to_string());
                                                        st.finished_at_ms = now_ms();
                                                    }
                                                    if let Ok(raw) = serde_json::to_vec(&*g) {
                                                        agent_t
                                                            .report_raw_kv(&statuses_key_t, &raw)
                                                            .await;
                                                    }
                                                }
                                                return;
                                            }
                                        };
                                        let mut child = spawned.child;
                                        let e_stdin_key = crate::streams::ContainerStdinRegistry::key(
                                            &e_pod.namespace,
                                            &e_pod.name,
                                            Some(&ec.name),
                                        );
                                        if let Some(child_stdin) = child.stdin.take() {
                                            agent_t.container_stdins.register(e_stdin_key.clone(), child_stdin).await;
                                        }
                                        let pgid = spawned.pgid;
                                        let oci_cleanup = spawned.oci_cleanup;
                                        let overlay_merged = spawned.overlay_merged;
                                        let cgroup_dir = spawned.cgroup_dir;
                                        let log_file = spawned.stderr_log;
                                        let _ = wait_for_oci_state_ready(
                                            &mut child,
                                            oci_cleanup.as_ref(),
                                            Duration::from_millis(2000),
                                        )
                                        .await;
                                        {
                                            let mut g = eph_statuses_t.lock().await;
                                            if let Some(st) = g.get_mut(e_idx) {
                                                st.state = "running".to_string();
                                                st.ready = true;
                                                st.started = true;
                                                st.started_at_ms = now_ms();
                                                st.log_path =
                                                    Some(log_file.to_string_lossy().into_owned());
                                                if let Some((ref bin, ref cid, ref oci_root)) = oci_cleanup {
                                                    st.oci_binary =
                                                        Some(bin.to_string_lossy().into_owned());
                                                    st.oci_container_id = Some(cid.clone());
                                                    st.oci_root =
                                                        Some(oci_root.to_string_lossy().into_owned());
                                                }
                                            }
                                            if let Ok(raw) = serde_json::to_vec(&*g) {
                                                agent_t.report_raw_kv(&statuses_key_t, &raw).await;
                                            }
                                        }
                                        let mut log_tick =
                                            tokio::time::interval(Duration::from_millis(250));
                                        log_tick.set_missed_tick_behavior(
                                            tokio::time::MissedTickBehavior::Delay,
                                        );
                                        log_tick.tick().await;
                                        let mut last_len = 0u64;
                                        let exit_status = loop {
                                            tokio::select! {
                                                biased;
                                                _ = cancel_t.changed() => {
                                                    terminate_process_group(
                                                        &mut child,
                                                        pgid,
                                                        agent_t.cfg.grace_period,
                                                        oci_cleanup.as_ref(),
                                                    ).await;
                                                    if let Some(ref merged) = overlay_merged {
                                                        unmount_overlay_rootfs(merged);
                                                    }
                    cleanup_pod_cgroup(cgroup_dir.as_deref());
                                                    return;
                                                }
                                                res = child.wait() => {
                                                    agent_t.container_stdins.remove(&e_stdin_key).await;
                                                    break res;
                                                }
                                                _ = log_tick.tick() => {
                                                    if let Ok(md) = std::fs::metadata(&log_file)
                                                        && md.len() != last_len
                                                        && md.len() > 0
                                                    {
                                                        last_len = md.len();
                                                        agent_t
                                                            .sync_container_log_to_store(
                                                                &p_ns_t,
                                                                &p_name_t,
                                                                &ec.name,
                                                                &log_file,
                                                            )
                                                            .await;
                                                    }
                                                }
                                            }
                                        };
                                        let exit_code = match exit_status {
                                            Ok(st) => st.code().unwrap_or(-1),
                                            Err(_) => -1,
                                        };
                                        if let Some((bin, cid, oci_root)) = &oci_cleanup {
                                            let _ = std::process::Command::new(bin)
                                                .arg("--root")
                                                .arg(oci_root)
                                                .args(["delete", "-f", cid])
                                                .stdout(std::process::Stdio::null())
                                                .stderr(std::process::Stdio::null())
                                                .status();
                                        }
                                        if let Some(ref merged) = overlay_merged {
                                            unmount_overlay_rootfs(merged);
                                        }
                    cleanup_pod_cgroup(cgroup_dir.as_deref());
                                        agent_t
                                            .sync_container_log_to_store(
                                                &p_ns_t,
                                                &p_name_t,
                                                &ec.name,
                                                &log_file,
                                            )
                                            .await;
                                        {
                                            let mut g = eph_statuses_t.lock().await;
                                            if let Some(st) = g.get_mut(e_idx) {
                                                st.state = "terminated".to_string();
                                                st.ready = false;
                                                st.started = false;
                                                st.exit_code = Some(exit_code);
                                                st.reason = Some(if exit_code == 0 {
                                                    "Completed".to_string()
                                                } else {
                                                    "Error".to_string()
                                                });
                                                st.finished_at_ms = now_ms();
                                                st.oci_binary = None;
                                                st.oci_container_id = None;
                                            }
                                            if let Ok(raw) = serde_json::to_vec(&*g) {
                                                agent_t.report_raw_kv(&statuses_key_t, &raw).await;
                                            }
                                        }
                                    }));
                                }
                            }
                        }
                }
                for t in eph_tasks {
                    let _ = t.await;
                }
            })
        };

        for h in handles {
            let _ = h.await;
        }
        let _ = sidecar_cancel_tx.send(true);
        for h in sidecar_handles.into_iter().rev() {
            let _ = h.await;
        }

        let _ = eph_stop_tx.send(true);
        let _ = eph_handle.await;
    }

    async fn run_pod_lifecycle(
        self: Arc<Self>,
        key: String,
        mut pod: Pod,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        let _gpu_guard = match self
            .gpu_manager
            .allocate_for_pod(&key, &pod.extended_resources)
        {
            Ok(Some((injection, guard))) => {
                if let Ok(raw) = serde_json::to_string(&injection) {
                    pod.runtime_spec
                        .env
                        .insert(gpu::TACHYK_CDI_INJECTION_ENV.to_string(), raw);
                }
                Some(guard)
            }
            Ok(None) => None,
            Err(err) => {
                eprintln!("tachyk-agent [ERROR] pod={key} stage=gpu_allocate error={err}");
                pod.phase = PodPhase::Failed;
                pod.runtime_status.exit_code = Some(-1);
                pod.runtime_status.reason = Some("CreateContainerError".to_string());
                pod.runtime_status.message = Some(err);
                pod.runtime_status.finished_at_ms = now_ms();
                self.report_pod_status(&key, &pod).await;
                return;
            }
        };
        if let Some(raw_containers) = pod.runtime_spec.env.get("TACHYK_CONTAINERS_JSON")
            && let Ok(containers) = serde_json::from_str::<Vec<ContainerSpecInput>>(raw_containers)
            && !containers.is_empty()
        {
            self.run_multi_container_pod_lifecycle(key, pod, containers, cancel_rx)
                .await;
            return;
        }
        loop {
            if *cancel_rx.borrow() {
                return;
            }

            // Transition -> Starting
            pod.phase = PodPhase::Starting;
            pod.runtime_status.runtime_backend = Some(self.backend.as_str());
            pod.runtime_status.reason = None;
            pod.runtime_status.message = None;
            self.report_pod_status(&key, &pod).await;

            // Auto-pull OCI image into content-addressed rootfs cache when TACHYK_IMAGE is specified,
            // with bounded exponential backoff and immediate cancellation when the pod is deleted.
            if !pod.runtime_spec.env.contains_key("TACHYK_ROOTFS")
                && let Some(image_ref) = pod.runtime_spec.env.get("TACHYK_IMAGE").cloned()
            {
                let cache_dir = self.cfg.work_dir.join("oci-cache");
                let mut pull_attempt: u32 = 0;
                let rootfs = loop {
                    if *cancel_rx.borrow() {
                        return;
                    }
                    let pull_res = tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => return,
                        res = crate::oci_image::pull_image_with_mirror(&image_ref, &cache_dir, self.cfg.registry_mirror.as_deref()) => res,
                    };
                    match pull_res {
                        Ok(rootfs) => break rootfs,
                        Err(err) => {
                            pull_attempt = pull_attempt.saturating_add(1);
                            let delay = image_pull_backoff_delay(pull_attempt);
                            let reason = if pull_attempt == 1 {
                                "ErrImagePull"
                            } else {
                                "ImagePullBackOff"
                            };
                            let msg = format!("failed to pull/unpack image {image_ref}: {err}");
                            eprintln!(
                                "tachyk-agent [ERROR] pod={key} stage=image_pull image={image_ref} attempt={pull_attempt} backoff={}s error={err}",
                                delay.as_secs()
                            );
                            pod.phase = PodPhase::Starting;
                            pod.runtime_status.reason = Some(reason.to_string());
                            pod.runtime_status.message = Some(msg);
                            self.report_pod_status(&key, &pod).await;
                            tokio::select! {
                                biased;
                                _ = cancel_rx.changed() => return,
                                () = tokio::time::sleep(delay) => {}
                            }
                        }
                    }
                };
                if self.cfg.image_store != composefs::ImageStoreMode::Overlayfs {
                    let _ = composefs::ensure_composefs_image_for_rootfs(&rootfs);
                }
                pod.runtime_spec
                    .env
                    .insert("TACHYK_ROOTFS".to_string(), rootfs.display().to_string());
            }

            // Execute OCI initContainers sequentially if specified in pod env.
            let (sidecar_cancel_tx, sidecar_handles) = {
                let pod_workdir = pod_workdir_path(&self.cfg.work_dir, &pod.namespace, &pod.name);
                let volumes_dir = pod_workdir.join("volumes");
                if let Err(err) =
                    crate::runtime::prepare_container_workdir_dirs(&self.cfg.work_dir, &pod_workdir)
                {
                    eprintln!("tachyk-agent [ERROR] pod={key} stage=workdir error={err}");
                    pod.phase = PodPhase::Failed;
                    pod.runtime_status.exit_code = Some(-1);
                    pod.runtime_status.reason = Some("CreateContainerConfigError".to_string());
                    pod.runtime_status.message =
                        Some(format!("cannot prepare pod work directory: {err}"));
                    self.report_pod_status(&key, &pod).await;
                    self.readiness.remove(&key).await;
                    return;
                }
                if let Err(err) = self
                    .prepare_image_volumes(&volumes_dir, &pod.runtime_spec.env)
                    .await
                {
                    let msg = format!("failed to prepare image volumes: {err}");
                    eprintln!("tachyk-agent [ERROR] pod={key} stage=image_volumes error={err}");
                    pod.phase = PodPhase::Failed;
                    pod.runtime_status.exit_code = Some(-1);
                    pod.runtime_status.reason = Some("ErrImagePull".to_string());
                    pod.runtime_status.message = Some(msg);
                    pod.runtime_status.finished_at_ms = now_ms();
                    self.report_pod_status(&key, &pod).await;
                    self.readiness.remove(&key).await;
                    return;
                }
                let _ = materialize_volumes_from_env(&volumes_dir, &pod.runtime_spec.env);
                match self
                    .run_oci_init_containers(
                        &key,
                        &mut pod,
                        &pod_workdir,
                        &volumes_dir,
                        &mut cancel_rx,
                    )
                    .await
                {
                    Ok(sc) => sc,
                    Err(err) => {
                        if *cancel_rx.borrow() {
                            self.readiness.remove(&key).await;
                            return;
                        }
                        let msg = format!("init container failed: {err}");
                        eprintln!(
                            "tachyk-agent [ERROR] pod={key} stage=init_container error={err}"
                        );
                        pod.phase = PodPhase::Failed;
                        pod.runtime_status.exit_code = Some(-1);
                        pod.runtime_status.reason = Some("InitContainerError".to_string());
                        pod.runtime_status.message = Some(msg);
                        pod.runtime_status.finished_at_ms = now_ms();
                        self.report_pod_status(&key, &pod).await;
                        self.readiness.remove(&key).await;
                        return;
                    }
                }
            };

            // Execute initContainers sequentially if specified in pod env.
            if let Some(init_json) = pod.runtime_spec.env.get("TACHYK_INIT_CONTAINERS_JSON")
                && let Ok(init_specs) = serde_json::from_str::<Vec<InitContainerSpec>>(init_json)
                && !init_specs.is_empty()
                && let Err(err) = run_init_containers(
                    &init_specs,
                    pod.runtime_spec.restart_policy,
                    3,
                    &mut cancel_rx,
                )
                .await
            {
                let msg = format!("init container failed: {err}");
                eprintln!("tachyk-agent [ERROR] pod={key} stage=init_container error={err}");
                pod.phase = PodPhase::Failed;
                pod.runtime_status.exit_code = Some(-1);
                pod.runtime_status.reason = Some("InitContainerError".to_string());
                pod.runtime_status.message = Some(msg);
                pod.runtime_status.finished_at_ms = now_ms();
                self.report_pod_status(&key, &pod).await;
                self.readiness.remove(&key).await;
                return;
            }

            // Spawn isolated process
            let isolation = self.isolation_options();
            let spawned = match spawn_pod_process_with_isolation(
                &self.backend,
                &self.cfg.work_dir,
                &self.cfg.node_name,
                &pod,
                &isolation,
            ) {
                Ok(s) => s,
                Err(err) => {
                    let msg = format!(
                        "failed to spawn container on backend {}: {err}",
                        self.backend.as_str()
                    );
                    eprintln!(
                        "tachyk-agent [ERROR] pod={key} stage=spawn backend={} error={err}",
                        self.backend.as_str()
                    );
                    pod.phase = PodPhase::Failed;
                    pod.runtime_status.exit_code = Some(-1);
                    pod.runtime_status.reason = Some("CreateContainerError".to_string());
                    pod.runtime_status.message = Some(msg);
                    pod.runtime_status.finished_at_ms = now_ms();
                    self.report_pod_status(&key, &pod).await;
                    return;
                }
            };

            let mut child = spawned.child;
            let single_container_name = pod
                .runtime_spec
                .env
                .get("TACHYK_CONTAINER_NAME")
                .cloned()
                .unwrap_or_else(|| "main".to_string());
            let single_stdin_key = crate::streams::ContainerStdinRegistry::key(
                &pod.namespace,
                &pod.name,
                Some(&single_container_name),
            );
            if let Some(child_stdin) = child.stdin.take() {
                self.container_stdins
                    .register(single_stdin_key.clone(), child_stdin)
                    .await;
            }
            let pgid = spawned.pgid;
            let pod_workdir = spawned.workdir;
            let oci_cleanup = spawned.oci_cleanup;
            let overlay_merged = spawned.overlay_merged;
            let cgroup_dir = spawned.cgroup_dir;
            let stderr_log = spawned.stderr_log;
            let _ = wait_for_oci_state_ready(
                &mut child,
                oci_cleanup.as_ref(),
                Duration::from_millis(2000),
            )
            .await;

            let mut lifecycle_cfg: PodLifecycleConfig = pod
                .runtime_spec
                .env
                .get("TACHYK_LIFECYCLE_JSON")
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or_default();
            if let Some((bin, cid, oci_root)) = &oci_cleanup {
                lifecycle_cfg.rewrite_exec_for_oci(bin, Some(oci_root.as_path()), cid);
            }
            if pod
                .runtime_spec
                .env
                .contains_key(crate::pod_netns::POD_NETNS_ENV)
                && let Some(ref ip) = pod.pod_ip
            {
                lifecycle_cfg.rewrite_loopback_host(ip);
            }
            if let Some(post_start) = lifecycle_cfg.post_start.clone() {
                tokio::spawn(async move {
                    let _ = execute_post_start_hook(&post_start, Duration::from_secs(10)).await;
                });
            }

            // Start configured pod probes and register live readiness state.
            let mut probe_cfg: PodProbeConfig = pod
                .runtime_spec
                .env
                .get("TACHYK_PROBES_JSON")
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or_default();
            if let Some((bin, cid, oci_root)) = &oci_cleanup {
                probe_cfg.rewrite_exec_for_oci(bin, Some(oci_root.as_path()), cid);
            }
            if pod
                .runtime_spec
                .env
                .contains_key(crate::pod_netns::POD_NETNS_ENV)
                && let Some(ref ip) = pod.pod_ip
            {
                probe_cfg.rewrite_loopback_host(ip);
            }
            let has_probes = probe_cfg.startup.is_some()
                || probe_cfg.liveness.is_some()
                || probe_cfg.readiness.is_some();
            let readiness_state = self.readiness.register(&key, &probe_cfg).await;
            let mut probe_sub = readiness_state.subscribe();
            let (probe_cancel_tx, probe_cancel_rx) = watch::channel(false);
            let probe_handle = if has_probes {
                Some(ProbeRunner::spawn(
                    probe_cfg,
                    Arc::clone(&readiness_state),
                    probe_cancel_rx,
                ))
            } else {
                None
            };

            // Transition -> Running
            pod.phase = PodPhase::Running;
            pod.runtime_status.pid = Some(spawned.pid);
            pod.runtime_status.started_at_ms = now_ms();
            pod.runtime_status.runtime_backend = Some(spawned.backend_name);
            let initial_ready = !has_probes || probe_sub.borrow().ready;
            let container_name = pod
                .runtime_spec
                .env
                .get("TACHYK_CONTAINER_NAME")
                .cloned()
                .unwrap_or_else(|| "main".to_string());
            let container_image = pod
                .runtime_spec
                .env
                .get("TACHYK_IMAGE")
                .cloned()
                .unwrap_or_default();
            {
                let status_vec = vec![ContainerRuntimeStatus {
                    name: container_name.clone(),
                    image: container_image.clone(),
                    state: "running".to_string(),
                    ready: initial_ready,
                    started: true,
                    restart_count: pod.runtime_status.restarts,
                    exit_code: None,
                    reason: None,
                    message: None,
                    started_at_ms: pod.runtime_status.started_at_ms,
                    finished_at_ms: 0,
                    log_path: Some(stderr_log.to_string_lossy().into_owned()),
                    oci_binary: oci_cleanup
                        .as_ref()
                        .map(|(b, _, _)| b.to_string_lossy().into_owned()),
                    oci_container_id: oci_cleanup.as_ref().map(|(_, id, _)| id.clone()),
                    oci_root: oci_cleanup
                        .as_ref()
                        .map(|(_, _, r)| r.to_string_lossy().into_owned()),
                    last_terminated: None,
                }];
                if let Ok(raw) = serde_json::to_vec(&status_vec) {
                    self.report_raw_kv(
                        &format!("pod_containers/{}/{}", pod.namespace, pod.name),
                        &raw,
                    )
                    .await;
                }
            }
            self.report_pod_status(&key, &pod).await;

            // Wait for process exit, liveness failure, or cancellation, while syncing readiness flips.
            let mut liveness_killed = false;
            let mut last_ready = initial_ready;
            let exit_status = loop {
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        let _ = probe_cancel_tx.send(true);
                        if let Some(h) = probe_handle {
                            let _ = h.await;
                        }
                        if let Some(ref pre_stop) = lifecycle_cfg.pre_stop {
                            let hook_timeout = self.cfg.grace_period.max(Duration::from_secs(5));
                            let _ = execute_lifecycle_hook(pre_stop, hook_timeout).await;
                        }
                        self.readiness.remove(&key).await;
                        terminate_process_group(
                            &mut child,
                            pgid,
                            self.cfg.grace_period,
                            oci_cleanup.as_ref(),
                        ).await;
                        if let Some(ref merged) = overlay_merged {
                            unmount_overlay_rootfs(merged);
                        }
                        cleanup_pod_cgroup(cgroup_dir.as_deref());
                        let _ = sidecar_cancel_tx.send(true);
                        for h in sidecar_handles.into_iter().rev() {
                            let _ = h.await;
                        }
                        self.report_raw_kv(
                            &format!("pod_terminated/{}/{}", pod.namespace, pod.name),
                            b"1",
                        )
                        .await;
                        return;
                    }
                    changed = probe_sub.changed(), if has_probes => {
                        if changed.is_err() {
                            continue;
                        }
                        let st_now = probe_sub.borrow().clone();
                        if !st_now.alive {
                            liveness_killed = true;
                            if let Some(ref pre_stop) = lifecycle_cfg.pre_stop {
                                let hook_timeout = self.cfg.grace_period.max(Duration::from_secs(5));
                                let _ = execute_lifecycle_hook(pre_stop, hook_timeout).await;
                            }
                            terminate_process_group(
                                &mut child,
                                pgid,
                                self.cfg.grace_period,
                                oci_cleanup.as_ref(),
                            ).await;
                            break Err(std::io::Error::other("liveness probe failed"));
                        }
                        if st_now.ready != last_ready {
                            last_ready = st_now.ready;
                            let status_vec = vec![ContainerRuntimeStatus {
                                name: container_name.clone(),
                                image: container_image.clone(),
                                state: "running".to_string(),
                                ready: last_ready,
                                started: true,
                                restart_count: pod.runtime_status.restarts,
                                exit_code: None,
                                reason: None,
                                message: None,
                                started_at_ms: pod.runtime_status.started_at_ms,
                                finished_at_ms: 0,
                                log_path: Some(stderr_log.to_string_lossy().into_owned()),
                                oci_binary: oci_cleanup.as_ref().map(|(b, _, _)| b.to_string_lossy().into_owned()),
                                oci_container_id: oci_cleanup.as_ref().map(|(_, id, _)| id.clone()),
                                oci_root: oci_cleanup.as_ref().map(|(_, _, r)| r.to_string_lossy().into_owned()),
                                last_terminated: None,
                            }];
                            if let Ok(raw) = serde_json::to_vec(&status_vec) {
                                self.report_raw_kv(
                                    &format!("pod_containers/{}/{}", pod.namespace, pod.name),
                                    &raw,
                                )
                                .await;
                            }
                            self.report_pod_status(&key, &pod).await;
                        }
                    }
                    res = child.wait() => {
                        self.container_stdins.remove(&single_stdin_key).await;
                        break res;
                    }
                }
            };

            let _ = probe_cancel_tx.send(true);
            if let Some(h) = probe_handle {
                let _ = h.await;
            }
            self.readiness.remove(&key).await;
            let _ = liveness_killed;

            let (exit_code, wait_err) = match exit_status {
                Ok(st) => (st.code().unwrap_or(-1), None),
                Err(err) => (-1, Some(err.to_string())),
            };
            pod.runtime_status.exit_code = Some(exit_code);
            pod.runtime_status.finished_at_ms = now_ms();
            pod.runtime_status.pid = None;
            let term_msg_path = pod
                .runtime_spec
                .env
                .get("TACHYK_TERM_MSG_PATH")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("/dev/termination-log");
            let term_msg_policy = pod
                .runtime_spec
                .env
                .get("TACHYK_TERM_MSG_POLICY")
                .map(String::as_str)
                .unwrap_or("File");
            let term_message = read_termination_message(
                &pod_workdir,
                overlay_merged.as_deref(),
                term_msg_path,
                term_msg_policy,
                exit_code,
                &stderr_log,
            );
            if exit_code == 0 {
                pod.runtime_status.reason = Some("Completed".to_string());
                pod.runtime_status.message = term_message;
            } else {
                let stderr_tail = std::fs::read_to_string(&stderr_log)
                    .ok()
                    .map(|s| {
                        let trimmed = s.trim();
                        if trimmed.len() > 512 {
                            trimmed[trimmed.len() - 512..].to_string()
                        } else {
                            trimmed.to_string()
                        }
                    })
                    .filter(|s| !s.is_empty());
                let diag = match (wait_err.as_deref(), stderr_tail.as_deref()) {
                    (Some(we), Some(se)) => format!("{we}; stderr: {se}"),
                    (Some(we), None) => we.to_string(),
                    (None, Some(se)) => se.to_string(),
                    (None, None) => format!("container exited with code {exit_code}"),
                };
                eprintln!(
                    "tachyk-agent [ERROR] pod={key} stage=exit exit_code={exit_code} message={diag}"
                );
                pod.runtime_status.reason = Some("Error".to_string());
                pod.runtime_status.message = if term_msg_policy == "FallbackToLogsOnError" {
                    term_message.or(Some(diag))
                } else {
                    term_message.or(wait_err)
                };
            }

            let should_restart = match pod.runtime_spec.restart_policy {
                RestartPolicy::Never => false,
                RestartPolicy::OnFailure => exit_code != 0,
                RestartPolicy::Always => true,
            };

            if should_restart {
                let next_restarts = pod.runtime_status.restarts.saturating_add(1);
                let last_term = ContainerLastTerminated {
                    exit_code,
                    reason: pod.runtime_status.reason.clone(),
                    message: pod.runtime_status.message.clone(),
                    started_at_ms: pod.runtime_status.started_at_ms,
                    finished_at_ms: pod.runtime_status.finished_at_ms,
                };
                let status_vec = vec![ContainerRuntimeStatus {
                    name: container_name.clone(),
                    image: container_image.clone(),
                    state: "waiting".to_string(),
                    ready: false,
                    started: false,
                    restart_count: next_restarts,
                    exit_code: Some(exit_code),
                    reason: Some("CrashLoopBackOff".to_string()),
                    message: pod.runtime_status.message.clone(),
                    started_at_ms: pod.runtime_status.started_at_ms,
                    finished_at_ms: pod.runtime_status.finished_at_ms,
                    log_path: Some(stderr_log.to_string_lossy().into_owned()),
                    oci_binary: None,
                    oci_container_id: None,
                    oci_root: None,
                    last_terminated: Some(last_term),
                }];
                if let Ok(raw) = serde_json::to_vec(&status_vec) {
                    self.report_raw_kv(
                        &format!("pod_containers/{}/{}", pod.namespace, pod.name),
                        &raw,
                    )
                    .await;
                }
            } else {
                let status_vec = vec![ContainerRuntimeStatus {
                    name: container_name.clone(),
                    image: container_image.clone(),
                    state: "terminated".to_string(),
                    ready: false,
                    started: false,
                    restart_count: pod.runtime_status.restarts,
                    exit_code: Some(exit_code),
                    reason: pod.runtime_status.reason.clone(),
                    message: pod.runtime_status.message.clone(),
                    started_at_ms: pod.runtime_status.started_at_ms,
                    finished_at_ms: pod.runtime_status.finished_at_ms,
                    log_path: Some(stderr_log.to_string_lossy().into_owned()),
                    oci_binary: None,
                    oci_container_id: None,
                    oci_root: None,
                    last_terminated: None,
                }];
                if let Ok(raw) = serde_json::to_vec(&status_vec) {
                    self.report_raw_kv(
                        &format!("pod_containers/{}/{}", pod.namespace, pod.name),
                        &raw,
                    )
                    .await;
                }
            }

            if let Some((bin, cid, oci_root)) = &oci_cleanup {
                let _ = std::process::Command::new(bin)
                    .arg("--root")
                    .arg(oci_root)
                    .args(["delete", "-f", cid])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
            if let Some(ref merged) = overlay_merged {
                unmount_overlay_rootfs(merged);
            }
            cleanup_pod_cgroup(cgroup_dir.as_deref());

            if !should_restart {
                pod.phase = if exit_code == 0 {
                    PodPhase::Succeeded
                } else {
                    PodPhase::Failed
                };
                {
                    let status_vec = vec![ContainerRuntimeStatus {
                        name: container_name.clone(),
                        image: container_image.clone(),
                        state: "terminated".to_string(),
                        ready: false,
                        started: false,
                        restart_count: pod.runtime_status.restarts,
                        exit_code: Some(exit_code),
                        reason: pod.runtime_status.reason.clone(),
                        message: pod.runtime_status.message.clone(),
                        started_at_ms: pod.runtime_status.started_at_ms,
                        finished_at_ms: pod.runtime_status.finished_at_ms,
                        log_path: Some(stderr_log.to_string_lossy().into_owned()),
                        oci_binary: None,
                        oci_container_id: None,
                        oci_root: None,
                        last_terminated: None,
                    }];
                    if let Ok(raw) = serde_json::to_vec(&status_vec) {
                        self.report_raw_kv(
                            &format!("pod_containers/{}/{}", pod.namespace, pod.name),
                            &raw,
                        )
                        .await;
                    }
                }
                let _ = sidecar_cancel_tx.send(true);
                for h in sidecar_handles.into_iter().rev() {
                    let _ = h.await;
                }
                self.report_pod_status(&key, &pod).await;
                return;
            }
            let _ = sidecar_cancel_tx.send(true);
            for h in sidecar_handles.into_iter().rev() {
                let _ = h.await;
            }

            // Bounded restart backoff (50ms, 100ms, 200ms, ..., capped at 1000ms)
            pod.runtime_status.restarts = pod.runtime_status.restarts.saturating_add(1);
            let exp = pod.runtime_status.restarts.min(5);
            let backoff_ms = (50u64.saturating_mul(1u64 << exp)).min(1000);
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => return,
                () = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            }
        }
    }
}

/// Sweeps any pod workdir under `work_dir` that is not in `live_workdirs` (excluding
/// `oci-cache` and internal dot-directories such as `.oci-state` and `.rootfs-template`),
/// force-stopping recorded OCI containers and removing the orphaned directory.
fn pod_key_workdir_folder(key: &str) -> Option<String> {
    let rest = key.strip_prefix("pods/")?;
    let (ns, name) = rest.split_once('/')?;
    if ns.is_empty() || name.is_empty() {
        return None;
    }
    Some(crate::runtime::pod_workdir_folder_name(ns, name))
}

pub(crate) fn cleanup_orphaned_pod_workdirs_sync(
    backend: &RuntimeBackendKind,
    work_dir: &std::path::Path,
    live_workdirs: &std::collections::HashSet<String>,
) {
    let Ok(entries) = std::fs::read_dir(work_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == "oci-cache" || name.starts_with('.') || live_workdirs.contains(name) {
            continue;
        }
        crate::runtime::cleanup_pod_dir_oci_containers(backend, &path);
        let _ = std::fs::remove_dir_all(&path);
    }
}

/// Reads a container's termination message from its workdir bind-mount, overlay rootfs,
/// or (when `FallbackToLogsOnError` is set and `exit_code != 0`) from the container log tail.
pub(crate) fn read_termination_message(
    container_workdir: &std::path::Path,
    overlay_merged: Option<&std::path::Path>,
    term_msg_path: &str,
    term_msg_policy: &str,
    exit_code: i32,
    log_file: &std::path::Path,
) -> Option<String> {
    let truncate_4k = |bytes: Vec<u8>| -> Option<String> {
        if bytes.is_empty() {
            return None;
        }
        let slice = if bytes.len() > 4096 {
            &bytes[bytes.len() - 4096..]
        } else {
            &bytes[..]
        };
        Some(String::from_utf8_lossy(slice).into_owned())
    };

    let work_mount_term_log = container_workdir.join("work").join("termination-log");
    let workdir_term_log = container_workdir.join("termination-log");
    let mut term_message = std::fs::read(&work_mount_term_log)
        .ok()
        .and_then(truncate_4k)
        .or_else(|| std::fs::read(&workdir_term_log).ok().and_then(truncate_4k))
        .or_else(|| {
            overlay_merged.and_then(|merged| {
                let rel = term_msg_path.trim_start_matches('/');
                std::fs::read(merged.join(rel)).ok().and_then(truncate_4k)
            })
        });

    if term_message.is_none()
        && exit_code != 0
        && term_msg_policy == "FallbackToLogsOnError"
        && let Ok(bytes) = std::fs::read(log_file)
    {
        term_message = truncate_4k(bytes);
    }
    term_message
}

/// Bounded exponential backoff for failed OCI image pulls (1s, 2s, 4s, 8s, 16s, capped at 30s).
pub(crate) fn image_pull_backoff_delay(attempt: u32) -> Duration {
    const MAX_BACKOFF_SECS: u64 = 30;
    let exp = attempt.saturating_sub(1).min(5);
    let secs = (1u64 << exp).min(MAX_BACKOFF_SECS);
    Duration::from_secs(secs)
}

async fn run_remote_exec_relay_loop(
    endpoint: Endpoint,
    node_name: String,
    mut stop_rx: watch::Receiver<bool>,
) {
    let req_prefix = format!("{}{}/", crate::streams::POD_EXEC_REQ_PREFIX, node_name);
    'outer: loop {
        if *stop_rx.borrow() {
            break;
        }
        let watch_client = match Client::connect(&endpoint).await {
            Ok(c) => c,
            Err(_) => {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break 'outer,
                    () = tokio::time::sleep(Duration::from_millis(200)) => continue 'outer,
                }
            }
        };
        let mut stream = match watch_client.watch(req_prefix.as_bytes()).await {
            Ok(s) => s,
            Err(_) => {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break 'outer,
                    () = tokio::time::sleep(Duration::from_millis(200)) => continue 'outer,
                }
            }
        };
        // Process any queued requests that arrived before the watch was established.
        if let Ok(mut cli) = Client::connect(&endpoint).await
            && let Ok(existing) = cli.list_prefix(req_prefix.as_bytes()).await
        {
            for entry in existing {
                if let Ok(req) =
                    serde_json::from_slice::<crate::streams::RemoteExecRequest>(&entry.value)
                {
                    let _ = cli.delete(&entry.key, false).await;
                    let ep = endpoint.clone();
                    let nn = node_name.clone();
                    tokio::spawn(async move {
                        execute_remote_exec_request(ep, nn, req).await;
                    });
                }
            }
        }
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break 'outer,
                ev = stream.recv() => {
                    match ev {
                        Ok(event) if event.kind == WatchEventKind::Put => {
                            if let Some(val) = &event.value
                                && let Ok(req) = serde_json::from_slice::<crate::streams::RemoteExecRequest>(val)
                            {
                                let ep = endpoint.clone();
                                let nn = node_name.clone();
                                let req_key = event.key.clone();
                                tokio::spawn(async move {
                                    if let Ok(mut cli) = Client::connect(&ep).await {
                                        let _ = cli.delete(&req_key, false).await;
                                    }
                                    execute_remote_exec_request(ep, nn, req).await;
                                });
                            }
                        }
                        Ok(_) => {}
                        Err(_) => {
                            tokio::select! {
                                biased;
                                _ = stop_rx.changed() => break 'outer,
                                () = tokio::time::sleep(Duration::from_millis(50)) => continue 'outer,
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn execute_remote_exec_request(
    endpoint: Endpoint,
    node_name: String,
    req: crate::streams::RemoteExecRequest,
) {
    use crate::streams::{
        ExecOutputChunk, ExecRequest, POD_EXEC_IN_PREFIX, POD_EXEC_OUT_PREFIX, PodExecSession,
        RemoteExecOutputChunk, RemoteExecStdinChunk,
    };
    use base64::Engine as _;
    use tokio::io::AsyncWriteExt;

    let Ok(mut out_cli) = Client::connect(&endpoint).await else {
        return;
    };
    let mut seq: u64 = 0;
    let out_prefix = format!("{POD_EXEC_OUT_PREFIX}{}/", req.req_id);

    let mut effective_cid = req.container_id.clone();
    let mut effective_root = req.root.clone().filter(|s| !s.is_empty());
    let mut resolved_root =
        crate::streams::detect_oci_container_root(&effective_cid, effective_root.as_deref());
    if resolved_root.is_none() {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
        loop {
            if let (Some(ns), Some(pod_name)) = (req.namespace.as_deref(), req.pod_name.as_deref())
                && let Ok(Some(entry)) = out_cli
                    .get(format!("pod_containers/{ns}/{pod_name}").as_bytes())
                    .await
                && let Ok(statuses) =
                    serde_json::from_slice::<Vec<ContainerRuntimeStatus>>(&entry.value)
            {
                let matched = match req.container_name.as_deref().filter(|s| !s.is_empty()) {
                    Some(cname) => statuses.iter().find(|s| s.name == cname),
                    None => statuses.first(),
                };
                if let Some(st) = matched
                    && let Some(ref cid) = st.oci_container_id
                    && !cid.is_empty()
                {
                    effective_cid = cid.clone();
                    if let Some(ref r) = st.oci_root
                        && !r.is_empty()
                    {
                        effective_root = Some(r.clone());
                    }
                }
            }
            resolved_root = crate::streams::detect_oci_container_root(
                &effective_cid,
                effective_root.as_deref(),
            );
            if resolved_root.is_some() || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    let resolved_root = resolved_root.or(effective_root);
    let mut argv = Vec::with_capacity(req.command.len() + 5);
    argv.push(req.binary);
    if let Some(ref root) = resolved_root {
        argv.push("--root".to_string());
        argv.push(root.clone());
    }
    argv.push("exec".to_string());
    argv.push(effective_cid);
    argv.extend(req.command);

    let mut exec_req = ExecRequest::new(argv);
    exec_req.stdin = req.stdin;
    exec_req.stdout = req.stdout;
    exec_req.stderr = req.stderr;
    exec_req.timeout = Some(Duration::from_secs(req.timeout_secs.clamp(1, 300)));

    let mut session = match PodExecSession::spawn(exec_req) {
        Ok(s) => s,
        Err(e) => {
            let chunk = RemoteExecOutputChunk::Error {
                message: e.to_string(),
            };
            if let Ok(bytes) = serde_json::to_vec(&chunk) {
                let key = format!("{out_prefix}{seq:08}");
                let _ = out_cli.put(key.as_bytes(), &bytes, false).await;
            }
            return;
        }
    };

    let mut stdin_task: Option<JoinHandle<()>> = None;
    if req.stdin
        && let Some(mut child_stdin) = session.take_stdin()
    {
        let in_ep = endpoint.clone();
        let in_prefix = format!("{POD_EXEC_IN_PREFIX}{node_name}/{}/", req.req_id);
        stdin_task = Some(tokio::spawn(async move {
            let Ok(watch_cli) = Client::connect(&in_ep).await else {
                return;
            };
            let Ok(mut in_stream) = watch_cli.watch(in_prefix.as_bytes()).await else {
                return;
            };
            let mut seen = std::collections::BTreeSet::<String>::new();
            if let Ok(mut list_cli) = Client::connect(&in_ep).await
                && let Ok(mut existing) = list_cli.list_prefix(in_prefix.as_bytes()).await
            {
                existing.sort_by(|a, b| a.key.cmp(&b.key));
                for entry in existing {
                    let k = String::from_utf8_lossy(&entry.key).into_owned();
                    if seen.insert(k)
                        && let Ok(chunk) =
                            serde_json::from_slice::<RemoteExecStdinChunk>(&entry.value)
                    {
                        match chunk {
                            RemoteExecStdinChunk::Data { data_b64 } => {
                                if let Ok(raw) =
                                    base64::engine::general_purpose::STANDARD.decode(&data_b64)
                                {
                                    let _ = child_stdin.write_all(&raw).await;
                                    let _ = child_stdin.flush().await;
                                }
                            }
                            RemoteExecStdinChunk::Eof => {
                                drop(child_stdin);
                                return;
                            }
                        }
                    }
                }
            }
            while let Ok(ev) = in_stream.recv().await {
                if ev.kind != WatchEventKind::Put {
                    continue;
                }
                let k = String::from_utf8_lossy(&ev.key).into_owned();
                if !seen.insert(k) {
                    continue;
                }
                if let Some(val) = &ev.value
                    && let Ok(chunk) = serde_json::from_slice::<RemoteExecStdinChunk>(val)
                {
                    match chunk {
                        RemoteExecStdinChunk::Data { data_b64 } => {
                            if let Ok(raw) =
                                base64::engine::general_purpose::STANDARD.decode(&data_b64)
                            {
                                let _ = child_stdin.write_all(&raw).await;
                                let _ = child_stdin.flush().await;
                            }
                        }
                        RemoteExecStdinChunk::Eof => {
                            drop(child_stdin);
                            return;
                        }
                    }
                }
            }
        }));
    }

    let mut sent_exit = false;
    while let Some(chunk) = session.next_chunk().await {
        let wire = match chunk {
            ExecOutputChunk::Stdout(b) => RemoteExecOutputChunk::Stdout {
                data_b64: base64::engine::general_purpose::STANDARD.encode(&b),
            },
            ExecOutputChunk::Stderr(b) => RemoteExecOutputChunk::Stderr {
                data_b64: base64::engine::general_purpose::STANDARD.encode(&b),
            },
            ExecOutputChunk::Exit(code) => {
                sent_exit = true;
                RemoteExecOutputChunk::Exit { code }
            }
        };
        if let Ok(bytes) = serde_json::to_vec(&wire) {
            let key = format!("{out_prefix}{seq:08}");
            seq = seq.saturating_add(1);
            let _ = out_cli.put(key.as_bytes(), &bytes, false).await;
        }
        if sent_exit {
            break;
        }
    }
    if !sent_exit {
        let wire = RemoteExecOutputChunk::Exit { code: 0 };
        if let Ok(bytes) = serde_json::to_vec(&wire) {
            let key = format!("{out_prefix}{seq:08}");
            let _ = out_cli.put(key.as_bytes(), &bytes, false).await;
        }
    }
    if let Some(h) = stdin_task {
        h.abort();
    }
}

async fn run_remote_attach_relay_loop(
    endpoint: Endpoint,
    node_name: String,
    container_stdins: Arc<crate::streams::ContainerStdinRegistry>,
    logs: Arc<PodLogRegistry>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let req_prefix = format!("{}{}/", crate::streams::POD_ATTACH_REQ_PREFIX, node_name);
    'outer: loop {
        if *stop_rx.borrow() {
            break;
        }
        let watch_client = match Client::connect(&endpoint).await {
            Ok(c) => c,
            Err(_) => {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break 'outer,
                    () = tokio::time::sleep(Duration::from_millis(500)) => continue 'outer,
                }
            }
        };
        let mut stream = match watch_client.watch(req_prefix.as_bytes()).await {
            Ok(s) => s,
            Err(_) => {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break 'outer,
                    () = tokio::time::sleep(Duration::from_millis(500)) => continue 'outer,
                }
            }
        };

        if let Ok(mut cli) = Client::connect(&endpoint).await
            && let Ok(existing) = cli.list_prefix(req_prefix.as_bytes()).await
        {
            for entry in existing {
                if let Ok(req) =
                    serde_json::from_slice::<crate::streams::RemoteAttachRequest>(&entry.value)
                {
                    let _ = cli.delete(&entry.key, false).await;
                    let ep = endpoint.clone();
                    let nn = node_name.clone();
                    let st = Arc::clone(&container_stdins);
                    let lg = Arc::clone(&logs);
                    tokio::spawn(async move {
                        execute_remote_attach_request(ep, nn, st, lg, req).await;
                    });
                }
            }
        }

        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break 'outer,
                ev = stream.recv() => {
                    let Ok(ev) = ev else {
                        break;
                    };
                    if ev.kind == WatchEventKind::Put
                        && let Some(ref val) = ev.value
                        && let Ok(req) = serde_json::from_slice::<crate::streams::RemoteAttachRequest>(val)
                    {
                        if let Ok(mut cli) = Client::connect(&endpoint).await {
                            let _ = cli.delete(&ev.key, false).await;
                        }
                        let ep = endpoint.clone();
                        let nn = node_name.clone();
                        let st = Arc::clone(&container_stdins);
                        let lg = Arc::clone(&logs);
                        tokio::spawn(async move {
                            execute_remote_attach_request(ep, nn, st, lg, req).await;
                        });
                    }
                }
            }
        }
    }
}

async fn execute_remote_attach_request(
    endpoint: Endpoint,
    node_name: String,
    container_stdins: Arc<crate::streams::ContainerStdinRegistry>,
    logs: Arc<PodLogRegistry>,
    req: crate::streams::RemoteAttachRequest,
) {
    use crate::streams::{
        LogQuery, LogStreamKind, POD_ATTACH_IN_PREFIX, POD_ATTACH_OUT_PREFIX,
        RemoteAttachOutputChunk, RemoteExecStdinChunk,
    };
    use base64::Engine as _;

    let Ok(mut out_cli) = Client::connect(&endpoint).await else {
        return;
    };
    let out_prefix = format!("{POD_ATTACH_OUT_PREFIX}{}/", req.req_id);
    let mut seq: u64 = 0;

    let log_key = match req.container_name.as_deref().filter(|s| !s.is_empty()) {
        Some(c) => format!("pods/{}/{}/{}", req.namespace, req.pod_name, c),
        None => format!("pods/{}/{}", req.namespace, req.pod_name),
    };
    let log_buf = logs.get_or_create(&log_key).await;
    let (_snapshot, mut log_rx) = log_buf.follow(&LogQuery::default());

    let (stdin_done_tx, mut stdin_done_rx) = tokio::sync::oneshot::channel::<()>();
    let mut stdin_task: Option<JoinHandle<()>> = None;
    if req.stdin {
        let in_ep = endpoint.clone();
        let in_prefix = format!("{POD_ATTACH_IN_PREFIX}{node_name}/{}/", req.req_id);
        let st = Arc::clone(&container_stdins);
        let ns = req.namespace.clone();
        let pod_name = req.pod_name.clone();
        let cname = req.container_name.clone();
        stdin_task = Some(tokio::spawn(async move {
            let Ok(watch_cli) = Client::connect(&in_ep).await else {
                let _ = stdin_done_tx.send(());
                return;
            };
            let Ok(mut in_stream) = watch_cli.watch(in_prefix.as_bytes()).await else {
                let _ = stdin_done_tx.send(());
                return;
            };
            let mut seen = std::collections::BTreeSet::<String>::new();
            if let Ok(mut list_cli) = Client::connect(&in_ep).await
                && let Ok(mut existing) = list_cli.list_prefix(in_prefix.as_bytes()).await
            {
                existing.sort_by(|a, b| a.key.cmp(&b.key));
                for entry in existing {
                    let k = String::from_utf8_lossy(&entry.key).into_owned();
                    if !seen.insert(k) {
                        continue;
                    }
                    if let Ok(chunk) = serde_json::from_slice::<RemoteExecStdinChunk>(&entry.value)
                    {
                        match chunk {
                            RemoteExecStdinChunk::Data { data_b64 } => {
                                if let Ok(raw) =
                                    base64::engine::general_purpose::STANDARD.decode(data_b64)
                                {
                                    let _ = st.write(&ns, &pod_name, cname.as_deref(), &raw).await;
                                }
                            }
                            RemoteExecStdinChunk::Eof => {
                                let _ = st.close(&ns, &pod_name, cname.as_deref()).await;
                                let _ = stdin_done_tx.send(());
                                return;
                            }
                        }
                    }
                }
            }
            while let Ok(ev) = in_stream.recv().await {
                if ev.kind != WatchEventKind::Put {
                    continue;
                }
                let k = String::from_utf8_lossy(&ev.key).into_owned();
                if !seen.insert(k) {
                    continue;
                }
                if let Some(ref val) = ev.value
                    && let Ok(chunk) = serde_json::from_slice::<RemoteExecStdinChunk>(val)
                {
                    match chunk {
                        RemoteExecStdinChunk::Data { data_b64 } => {
                            if let Ok(raw) =
                                base64::engine::general_purpose::STANDARD.decode(data_b64)
                            {
                                let _ = st.write(&ns, &pod_name, cname.as_deref(), &raw).await;
                            }
                        }
                        RemoteExecStdinChunk::Eof => {
                            let _ = st.close(&ns, &pod_name, cname.as_deref()).await;
                            let _ = stdin_done_tx.send(());
                            return;
                        }
                    }
                }
            }
            let _ = stdin_done_tx.send(());
        }));
    }

    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(req.timeout_secs.clamp(5, 300));
    let mut poll_tick = tokio::time::interval(Duration::from_millis(100));
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let stdin_closed = !req.stdin;

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            _ = &mut stdin_done_rx, if !stdin_closed => {
                let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                while tokio::time::Instant::now() < drain_deadline {
                    if let Ok(Some(entry)) = out_cli
                        .get(format!("pod_containers/{}/{}", req.namespace, req.pod_name).as_bytes())
                        .await
                        && let Ok(statuses) = serde_json::from_slice::<Vec<ContainerRuntimeStatus>>(&entry.value)
                    {
                        let matched = match req.container_name.as_deref().filter(|s| !s.is_empty()) {
                            Some(cname) => statuses.iter().find(|s| s.name == cname),
                            None => statuses.first(),
                        };
                        if let Some(st) = matched && st.state == "terminated" {
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                break;
            }
            entry = log_rx.recv() => {
                if let Ok(e) = entry {
                    let mut out = e.line.into_bytes();
                    out.push(b'\n');
                    let data_b64 = base64::engine::general_purpose::STANDARD.encode(&out);
                    let wire = match e.stream {
                        LogStreamKind::Stdout if req.stdout => Some(RemoteAttachOutputChunk::Stdout { data_b64 }),
                        LogStreamKind::Stderr if req.stderr => Some(RemoteAttachOutputChunk::Stderr { data_b64 }),
                        _ => None,
                    };
                    if let Some(w) = wire
                        && let Ok(bytes) = serde_json::to_vec(&w)
                    {
                        let key = format!("{out_prefix}{seq:08}");
                        seq = seq.saturating_add(1);
                        let _ = out_cli.put(key.as_bytes(), &bytes, false).await;
                    }
                }
            }
            _ = poll_tick.tick() => {
                if let Ok(Some(entry)) = out_cli
                    .get(format!("pod_containers/{}/{}", req.namespace, req.pod_name).as_bytes())
                    .await
                    && let Ok(statuses) = serde_json::from_slice::<Vec<ContainerRuntimeStatus>>(&entry.value)
                {
                    let matched = match req.container_name.as_deref().filter(|s| !s.is_empty()) {
                        Some(cname) => statuses.iter().find(|s| s.name == cname),
                        None => statuses.first(),
                    };
                    if let Some(st) = matched
                        && st.state == "terminated"
                    {
                        break;
                    }
                }
            }
        }
    }

    if let Ok(bytes) = serde_json::to_vec(&RemoteAttachOutputChunk::Done) {
        let key = format!("{out_prefix}{seq:08}");
        let _ = out_cli.put(key.as_bytes(), &bytes, false).await;
    }
    if let Some(h) = stdin_task {
        h.abort();
    }
}

async fn run_remote_portforward_relay_loop(
    endpoint: Endpoint,
    node_name: String,
    mut stop_rx: watch::Receiver<bool>,
) {
    let req_prefix = format!("{}{}/", crate::streams::POD_PF_REQ_PREFIX, node_name);
    'outer: loop {
        if *stop_rx.borrow() {
            break;
        }
        let watch_client = match Client::connect(&endpoint).await {
            Ok(c) => c,
            Err(_) => {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break 'outer,
                    () = tokio::time::sleep(Duration::from_millis(500)) => continue 'outer,
                }
            }
        };
        let mut stream = match watch_client.watch(req_prefix.as_bytes()).await {
            Ok(s) => s,
            Err(_) => {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break 'outer,
                    () = tokio::time::sleep(Duration::from_millis(500)) => continue 'outer,
                }
            }
        };

        if let Ok(mut cli) = Client::connect(&endpoint).await
            && let Ok(existing) = cli.list_prefix(req_prefix.as_bytes()).await
        {
            for entry in existing {
                if let Ok(req) =
                    serde_json::from_slice::<crate::streams::RemotePortForwardRequest>(&entry.value)
                {
                    let _ = cli.delete(&entry.key, false).await;
                    let ep = endpoint.clone();
                    let nn = node_name.clone();
                    tokio::spawn(async move {
                        execute_remote_portforward_request(ep, nn, req).await;
                    });
                }
            }
        }

        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break 'outer,
                ev = stream.recv() => {
                    let Ok(ev) = ev else {
                        break;
                    };
                    if ev.kind == WatchEventKind::Put
                        && let Some(ref val) = ev.value
                        && let Ok(req) = serde_json::from_slice::<crate::streams::RemotePortForwardRequest>(val)
                    {
                        if let Ok(mut cli) = Client::connect(&endpoint).await {
                            let _ = cli.delete(&ev.key, false).await;
                        }
                        let ep = endpoint.clone();
                        let nn = node_name.clone();
                        tokio::spawn(async move {
                            execute_remote_portforward_request(ep, nn, req).await;
                        });
                    }
                }
            }
        }
    }
}

async fn execute_remote_portforward_request(
    endpoint: Endpoint,
    node_name: String,
    req: crate::streams::RemotePortForwardRequest,
) {
    use crate::streams::{
        POD_PF_IN_PREFIX, POD_PF_OUT_PREFIX, RemotePortForwardChunk, connect_in_pod_netns,
    };
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Ok(mut out_cli) = Client::connect(&endpoint).await else {
        return;
    };
    let out_prefix = format!("{POD_PF_OUT_PREFIX}{}/", req.req_id);
    let mut seq: u64 = 0;

    let pod_key = format!("pods/{}/{}", req.namespace, req.pod_name);
    let netns_path = crate::pod_netns::pod_netns_names(&pod_key).netns_path;
    let tcp = if std::path::Path::new(&netns_path).exists() {
        connect_in_pod_netns(&netns_path, req.port).await
    } else {
        let addr: std::net::SocketAddr = (std::net::Ipv4Addr::LOCALHOST, req.port).into();
        match tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect(addr))
            .await
        {
            Ok(res) => res,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connect timed out",
            )),
        }
    };

    let stream = match tcp {
        Ok(s) => {
            let _ = s.set_nodelay(true);
            s
        }
        Err(e) => {
            let err_chunk = RemotePortForwardChunk::Error {
                message: format!("error forwarding port {}: {e}", req.port),
            };
            if let Ok(bytes) = serde_json::to_vec(&err_chunk) {
                let key = format!("{out_prefix}{seq:08}");
                let _ = out_cli.put(key.as_bytes(), &bytes, false).await;
            }
            return;
        }
    };

    let (mut tcp_read, mut tcp_write) = stream.into_split();
    let in_ep = endpoint.clone();
    let in_prefix = format!("{POD_PF_IN_PREFIX}{node_name}/{}/", req.req_id);
    let writer_task = tokio::spawn(async move {
        let Ok(watch_cli) = Client::connect(&in_ep).await else {
            return;
        };
        let Ok(mut in_stream) = watch_cli.watch(in_prefix.as_bytes()).await else {
            return;
        };
        let mut seen = std::collections::BTreeSet::<String>::new();
        if let Ok(mut list_cli) = Client::connect(&in_ep).await
            && let Ok(mut existing) = list_cli.list_prefix(in_prefix.as_bytes()).await
        {
            existing.sort_by(|a, b| a.key.cmp(&b.key));
            for entry in existing {
                let k = String::from_utf8_lossy(&entry.key).into_owned();
                if !seen.insert(k) {
                    continue;
                }
                if let Ok(chunk) = serde_json::from_slice::<RemotePortForwardChunk>(&entry.value) {
                    match chunk {
                        RemotePortForwardChunk::Data { data_b64 } => {
                            if let Ok(raw) =
                                base64::engine::general_purpose::STANDARD.decode(data_b64)
                            {
                                if tcp_write.write_all(&raw).await.is_err() {
                                    return;
                                }
                                let _ = tcp_write.flush().await;
                            }
                        }
                        RemotePortForwardChunk::Close | RemotePortForwardChunk::Error { .. } => {
                            let _ = tcp_write.shutdown().await;
                            return;
                        }
                    }
                }
            }
        }
        while let Ok(ev) = in_stream.recv().await {
            if ev.kind != WatchEventKind::Put {
                continue;
            }
            let k = String::from_utf8_lossy(&ev.key).into_owned();
            if !seen.insert(k) {
                continue;
            }
            if let Some(ref val) = ev.value
                && let Ok(chunk) = serde_json::from_slice::<RemotePortForwardChunk>(val)
            {
                match chunk {
                    RemotePortForwardChunk::Data { data_b64 } => {
                        if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(data_b64)
                        {
                            if tcp_write.write_all(&raw).await.is_err() {
                                return;
                            }
                            let _ = tcp_write.flush().await;
                        }
                    }
                    RemotePortForwardChunk::Close | RemotePortForwardChunk::Error { .. } => {
                        let _ = tcp_write.shutdown().await;
                        return;
                    }
                }
            }
        }
    });

    let mut buf = [0u8; 8192];
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(req.timeout_secs.clamp(5, 300));
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            res = tcp_read.read(&mut buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let chunk = RemotePortForwardChunk::Data {
                            data_b64: base64::engine::general_purpose::STANDARD.encode(&buf[..n]),
                        };
                        if let Ok(bytes) = serde_json::to_vec(&chunk) {
                            let key = format!("{out_prefix}{seq:08}");
                            seq = seq.saturating_add(1);
                            let _ = out_cli.put(key.as_bytes(), &bytes, false).await;
                        }
                    }
                }
            }
        }
    }

    if let Ok(bytes) = serde_json::to_vec(&RemotePortForwardChunk::Close) {
        let key = format!("{out_prefix}{seq:08}");
        let _ = out_cli.put(key.as_bytes(), &bytes, false).await;
    }
    writer_task.abort();
}

#[cfg(test)]
mod image_pull_backoff_tests {
    use super::*;

    #[test]
    fn image_pull_backoff_delay_is_exponential_and_bounded() {
        assert_eq!(image_pull_backoff_delay(1), Duration::from_secs(1));
        assert_eq!(image_pull_backoff_delay(2), Duration::from_secs(2));
        assert_eq!(image_pull_backoff_delay(3), Duration::from_secs(4));
        assert_eq!(image_pull_backoff_delay(4), Duration::from_secs(8));
        assert_eq!(image_pull_backoff_delay(5), Duration::from_secs(16));
        assert_eq!(image_pull_backoff_delay(6), Duration::from_secs(30));
        assert_eq!(image_pull_backoff_delay(50), Duration::from_secs(30));
    }

    #[tokio::test]
    async fn image_pull_backoff_sleep_cancels_immediately() {
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let delay = image_pull_backoff_delay(6); // 30s
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => true,
                () = tokio::time::sleep(delay) => false,
            }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = cancel_tx.send(true);
        let cancelled = tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("backoff did not cancel promptly")
            .unwrap();
        assert!(cancelled);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn image_volume_uses_shared_cache_and_survives_orphan_sweeps() {
        use std::io::{Read as _, Write as _};

        let mut builder = tar::Builder::new(Vec::new());
        let content = b"image volume content";
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "data.txt", &content[..])
            .unwrap();
        let layer = builder.into_inner().unwrap();

        let dir = tempfile::tempdir().unwrap();
        let pod_dir = crate::runtime::pod_workdir_path(dir.path(), "default", "image-pod");
        let volumes_dir = pod_dir.join("volumes");
        let live = std::collections::HashSet::from([pod_dir
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()]);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let work_dir = dir.path().to_path_buf();
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_stop = stop.clone();
        let server_live = live.clone();
        let server = std::thread::spawn(move || {
            while !server_stop.load(std::sync::atomic::Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(conn) => conn,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("registry accept failed: {e}"),
                };
                stream.set_nonblocking(false).unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                // Reconcile sweeps can run while a registry request is in flight.
                cleanup_orphaned_pod_workdirs_sync(
                    &RuntimeBackendKind::Sandbox,
                    &work_dir,
                    &server_live,
                );
                let digest = "a".repeat(64);
                let layer_digest = "b".repeat(64);
                let is_blob = String::from_utf8_lossy(&request).contains("/blobs/");
                let body = if is_blob {
                    layer.clone()
                } else {
                    serde_json::to_vec(&serde_json::json!({
                        "schemaVersion": 2,
                        "layers": [{
                            "digest": format!("sha256:{layer_digest}"),
                            "mediaType": "application/vnd.oci.image.layer.v1.tar"
                        }]
                    }))
                    .unwrap()
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nDocker-Content-Digest: sha256:{digest}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });

        let agent = NodeAgent::new(AgentConfig {
            work_dir: dir.path().to_path_buf(),
            ..AgentConfig::default()
        })
        .unwrap();
        let image = format!("{addr}/test/image:1");
        let mut env = BTreeMap::new();
        env.insert(
            "TACHYK_VOLUMES_JSON".to_string(),
            serde_json::json!([{
                "name": "volume",
                "kind": "image",
                "image_reference": image,
                "image_pull_policy": "Always"
            }])
            .to_string(),
        );
        let result = agent.prepare_image_volumes(&volumes_dir, &env).await;
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        server.join().unwrap();
        result.unwrap();

        agent.sweep_orphaned_pod_workdirs(&live).await;
        let target = std::fs::read_link(volumes_dir.join("volume")).unwrap();
        let expected_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "layers": [{
                "digest": format!("sha256:{}", "b".repeat(64)),
                "mediaType": "application/vnd.oci.image.layer.v1.tar"
            }]
        }))
        .unwrap();
        let expected_hex = crate::image_signature::manifest_digest(&expected_manifest)
            .strip_prefix("sha256:")
            .unwrap()
            .to_string();
        assert_eq!(
            target,
            dir.path().join("oci-cache/rootfs").join(expected_hex)
        );
        assert_eq!(
            std::fs::read(volumes_dir.join("volume/data.txt")).unwrap(),
            content
        );
        assert!(!dir.path().join("images").exists());
    }

    #[test]
    fn orphaned_pod_workdir_sweep_removes_stale_dirs_and_preserves_live_and_cache() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("oci-cache");
        let oci_state_cid = crate::runtime::oci_state_root(dir.path()).join("tachyk-live-1");
        let oci_status = oci_state_cid.join("status");
        let rootfs_template = dir.path().join(".rootfs-template");
        let live_dir = dir.path().join("default_keep-pod");
        let stale_dir = dir.path().join("ephemeral-ns_sample-webhook");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&oci_state_cid).unwrap();
        std::fs::write(&oci_status, b"{}").unwrap();
        std::fs::create_dir_all(&rootfs_template).unwrap();
        std::fs::create_dir_all(&live_dir).unwrap();
        std::fs::create_dir_all(stale_dir.join("containers/webhook")).unwrap();
        std::fs::write(stale_dir.join("containers/webhook/.oci-cid"), "stale-cid").unwrap();

        let mut live = std::collections::HashSet::new();
        live.insert("default_keep-pod".to_string());

        cleanup_orphaned_pod_workdirs_sync(&RuntimeBackendKind::Sandbox, dir.path(), &live);

        assert!(cache_dir.exists(), "oci-cache must be preserved");
        assert!(
            oci_status.exists(),
            ".oci-state/<cid>/status must be preserved across orphan sweeps"
        );
        assert!(
            rootfs_template.exists(),
            ".rootfs-template must be preserved across orphan sweeps"
        );
        assert!(live_dir.exists(), "live pod workdir must be preserved");
        assert!(!stale_dir.exists(), "orphaned pod workdir must be removed");
    }

    #[tokio::test]
    async fn stop_pods_cancels_tasks_and_cleans_up_workdirs_concurrently() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AgentConfig {
            work_dir: dir.path().to_path_buf(),
            grace_period: Duration::from_millis(50),
            ..AgentConfig::default()
        };
        let agent = NodeAgent::new(cfg).unwrap();

        let mut keys = Vec::new();
        for i in 0..4 {
            let name = format!("marker-{i}");
            let key = format!("pods/ephemeral/{name}");
            let pdir = crate::runtime::pod_workdir_path(dir.path(), "ephemeral", &name);
            std::fs::create_dir_all(&pdir).unwrap();
            let (cancel_tx, mut cancel_rx) = watch::channel(false);
            let handle = tokio::spawn(async move {
                let _ = cancel_rx.changed().await;
            });
            agent
                .running
                .lock()
                .await
                .insert(key.clone(), RunningPodEntry { cancel_tx, handle });
            keys.push(key);
        }

        agent.stop_pods(keys).await;

        assert!(agent.running.lock().await.is_empty());
        for i in 0..4 {
            let pdir =
                crate::runtime::pod_workdir_path(dir.path(), "ephemeral", &format!("marker-{i}"));
            assert!(!pdir.exists(), "stopped pod workdir must be removed");
        }
    }
}

#[cfg(test)]
mod w7_node_tests {
    use super::*;

    #[test]
    fn termination_message_reads_file_on_success_and_falls_back_on_error() {
        let dir = tempfile::tempdir().unwrap();
        let term_log = dir.path().join("termination-log");
        let output_log = dir.path().join("output.log");
        std::fs::write(&term_log, b"OK").unwrap();
        std::fs::write(&output_log, b"stderr line\n").unwrap();

        let msg_ok = read_termination_message(
            dir.path(),
            None,
            "/dev/termination-log",
            "FallbackToLogsOnError",
            0,
            &output_log,
        );
        assert_eq!(msg_ok.as_deref(), Some("OK"));

        std::fs::write(&term_log, b"").unwrap();
        let msg_fallback = read_termination_message(
            dir.path(),
            None,
            "/dev/termination-log",
            "FallbackToLogsOnError",
            1,
            &output_log,
        );
        assert_eq!(msg_fallback.as_deref(), Some("stderr line\n"));

        let msg_file_only = read_termination_message(
            dir.path(),
            None,
            "/dev/termination-log",
            "File",
            1,
            &output_log,
        );
        assert_eq!(msg_file_only, None);
    }

    #[test]
    fn termination_message_reads_oci_work_bind_mount_and_truncates_4k() {
        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path().join("work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let term_log = work_dir.join("termination-log");
        let output_log = dir.path().join("output.log");
        std::fs::write(&term_log, b"DONE").unwrap();
        std::fs::write(&output_log, b"ignored stdout\n").unwrap();

        let msg_custom = read_termination_message(
            dir.path(),
            None,
            "/tmp/custom-termination-log",
            "File",
            0,
            &output_log,
        );
        assert_eq!(msg_custom.as_deref(), Some("DONE"));

        let msg_fallback_success = read_termination_message(
            dir.path(),
            None,
            "/dev/termination-log",
            "FallbackToLogsOnError",
            0,
            &output_log,
        );
        assert_eq!(msg_fallback_success.as_deref(), Some("DONE"));

        let large = format!("{}TAIL", "x".repeat(5000));
        std::fs::write(&term_log, large.as_bytes()).unwrap();
        let msg_trunc = read_termination_message(
            dir.path(),
            None,
            "/dev/termination-log",
            "File",
            0,
            &output_log,
        )
        .unwrap();
        assert_eq!(msg_trunc.len(), 4096);
        assert!(msg_trunc.ends_with("TAIL"));
    }

    #[tokio::test]
    async fn sidecar_init_container_starts_in_background_and_stops_on_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = AgentConfig {
            work_dir: dir.path().to_path_buf(),
            grace_period: Duration::from_millis(100),
            ..AgentConfig::default()
        };
        let agent = NodeAgent::new(cfg).unwrap();
        let mut pod = Pod {
            namespace: "default".to_string(),
            name: "sidecar-test".to_string(),
            cpu_millis: 100,
            mem_mib: 64,
            node_selector: Default::default(),
            phase: PodPhase::Scheduled,
            node_name: Some("node-1".to_string()),
            created_at_ns: 1,
            scheduled_at_ns: 2,
            runtime_spec: Default::default(),
            runtime_status: Default::default(),
            pod_ip: None,
            priority: 0,
            owner_deployment: None,
            labels: Default::default(),
            pod_port: None,
            tolerations: Vec::new(),
            node_affinity: None,
            pod_affinity: None,
            pod_anti_affinity: None,
            topology_spread_constraints: Vec::new(),
            extended_resources: Default::default(),
        };
        let init_spec = vec![ContainerSpecInput {
            name: "sidecar".to_string(),
            image: String::new(),
            command: vec!["sleep".to_string(), "30".to_string()],
            args: Vec::new(),
            env: Default::default(),
            working_dir: None,
            volume_mounts: Vec::new(),
            restart_policy: Some("Always".to_string()),
        }];
        pod.runtime_spec.env.insert(
            "TACHYK_INIT_LAUNCH_JSON".to_string(),
            serde_json::to_string(&init_spec).unwrap(),
        );
        let pod_workdir = pod_workdir_path(dir.path(), &pod.namespace, &pod.name);
        let volumes_dir = pod_workdir.join("volumes");
        let (cancel_tx, mut cancel_rx) = watch::channel(false);

        let (sidecar_cancel_tx, handles) = tokio::time::timeout(
            Duration::from_secs(3),
            agent.run_oci_init_containers(
                "pods/default/sidecar-test",
                &mut pod,
                &pod_workdir,
                &volumes_dir,
                &mut cancel_rx,
            ),
        )
        .await
        .expect("sidecar initContainer must not block waiting for exit")
        .expect("sidecar initContainer should succeed");
        assert_eq!(handles.len(), 1, "expected one background sidecar handle");

        // KEP-753: pod cancel_tx must NOT kill sidecars while app containers run preStop hooks.
        let _ = cancel_tx.send(true);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            !handles[0].is_finished(),
            "sidecar must stay alive after pod cancel until sidecar_cancel_tx fires"
        );

        let _ = sidecar_cancel_tx.send(true);
        for h in handles {
            tokio::time::timeout(Duration::from_secs(2), h)
                .await
                .expect("sidecar handle must stop promptly on sidecar_cancel_tx")
                .unwrap();
        }
    }
}

#[cfg(test)]
mod stale_pending_put_tests {
    use super::*;
    use tachyk_api::Server;
    use tachyk_scheduler::{PodRuntimeSpec, RestartPolicy};
    use tachyk_store::{Store, StoreConfig};

    async fn start_store() -> (tempfile::TempDir, Endpoint, tokio::task::JoinHandle<()>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let sock = dir.path().join("api.sock");
        let server = Server::bind(&Endpoint::Unix(sock), store).await.unwrap();
        let bound = server.local_endpoint().unwrap();
        let handle = tokio::spawn(async move {
            server.serve(std::future::pending::<()>()).await.unwrap();
        });
        (dir, bound, handle)
    }

    fn pod(phase: PodPhase, node: Option<&str>) -> Pod {
        Pod {
            namespace: "default".to_string(),
            name: "echo-pod".to_string(),
            phase,
            node_name: node.map(str::to_string),
            runtime_spec: PodRuntimeSpec {
                command: vec!["/bin/true".to_string()],
                args: vec![],
                env: BTreeMap::new(),
                restart_policy: RestartPolicy::Never,
            },
            ..Pod::default()
        }
    }

    async fn track(agent: &NodeAgent, key: &str) {
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let handle = tokio::spawn(async move {
            let _ = cancel_rx.changed().await;
        });
        agent
            .running
            .lock()
            .await
            .insert(key.to_string(), RunningPodEntry { cancel_tx, handle });
    }

    #[tokio::test]
    async fn stale_pending_put_does_not_delete_logs_of_pod_still_bound_here() {
        let (_dir, ep, _server) = start_store().await;
        let work = tempfile::tempdir().unwrap();
        let agent = NodeAgent::new(AgentConfig {
            endpoint: ep.clone(),
            node_name: "node-a".to_string(),
            work_dir: work.path().to_path_buf(),
            grace_period: Duration::from_millis(50),
            ..AgentConfig::default()
        })
        .unwrap();

        let current = pod(PodPhase::Succeeded, Some("node-a"));
        let key = current.key();
        let mut cli = Client::connect(&ep).await.unwrap();
        cli.put(key.as_bytes(), &current.encode(), false)
            .await
            .unwrap();

        let log =
            crate::runtime::pod_workdir_path(work.path(), "default", "echo-pod").join("stdout.log");
        std::fs::create_dir_all(log.parent().unwrap()).unwrap();
        std::fs::write(&log, b"hello-tachyk:echo-pod:node-a\n").unwrap();
        track(&agent, &key).await;

        // The watch stream can still deliver the original Pending object after
        // reconcile has already started the scheduled pod.
        let stale = pod(PodPhase::Pending, None);
        agent.handle_pod_put(key.clone(), stale).await;

        assert!(
            log.exists(),
            "stale Pending event must not delete logs of a pod still bound to this node"
        );
        assert!(agent.running.lock().await.contains_key(&key));
    }

    #[tokio::test]
    async fn unassigned_put_still_stops_pod_moved_to_another_node() {
        let (_dir, ep, _server) = start_store().await;
        let work = tempfile::tempdir().unwrap();
        let agent = NodeAgent::new(AgentConfig {
            endpoint: ep.clone(),
            node_name: "node-a".to_string(),
            work_dir: work.path().to_path_buf(),
            grace_period: Duration::from_millis(50),
            ..AgentConfig::default()
        })
        .unwrap();

        let current = pod(PodPhase::Running, Some("node-b"));
        let key = current.key();
        let mut cli = Client::connect(&ep).await.unwrap();
        cli.put(key.as_bytes(), &current.encode(), false)
            .await
            .unwrap();
        let dir = crate::runtime::pod_workdir_path(work.path(), "default", "echo-pod");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stdout.log"), b"old\n").unwrap();
        track(&agent, &key).await;

        agent.handle_pod_put(key.clone(), current).await;

        assert!(
            !dir.exists(),
            "pod assigned to another node must be cleaned up"
        );
        assert!(!agent.running.lock().await.contains_key(&key));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod restrictive_umask_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const CHILD: &str = "TACHYK_RESTRICTIVE_UMASK_TEST_CHILD";

    fn mode(path: &std::path::Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn assert_traversable(path: &std::path::Path) {
        assert_eq!(
            mode(path) & 0o555,
            0o555,
            "{} has mode {:o}",
            path.display(),
            mode(path)
        );
        assert_eq!(
            mode(path) & 0o022,
            0,
            "{} must not be writable by group or others",
            path.display()
        );
    }

    #[tokio::test]
    async fn agent_prepares_traversable_pod_dirs_under_umask_077() {
        // umask is process-wide, so run the actual checks in a child process.
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "restrictive_umask_tests::agent_prepares_traversable_pod_dirs_under_umask_077",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child test failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "child test did not run"
            );
            return;
        }

        unsafe {
            libc::umask(0o077);
        }
        let tmp = tempfile::tempdir().unwrap();
        let private_parent = tmp.path().join("private-parent");
        std::fs::create_dir(&private_parent).unwrap();
        let work = private_parent.join("pods");

        let agent = NodeAgent::new(AgentConfig {
            work_dir: work.clone(),
            runtime_mode: crate::runtime::RuntimeMode::LinuxNs,
            ..AgentConfig::default()
        })
        .unwrap();
        assert_traversable(&work);

        for multi in [false, true] {
            let mut pod = Pod {
                namespace: "default".to_string(),
                name: if multi {
                    "multi".into()
                } else {
                    "single".into()
                },
                ..Pod::default()
            };
            pod.runtime_spec.command = vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()];
            pod.runtime_spec.env.insert(
                "TACHYK_VOLUMES_JSON".into(),
                serde_json::json!([
                    {"name":"data","kind":"emptyDir"},
                    {"name":"creds","kind":"files","files":[
                        {"path":"token","content_b64":"c2VjcmV0","mode":256}
                    ]}
                ])
                .to_string(),
            );
            let pod_dir = crate::runtime::pod_workdir_path(&work, &pod.namespace, &pod.name);
            let containers = vec![ContainerSpecInput {
                name: "main".into(),
                image: String::new(),
                command: pod.runtime_spec.command.clone(),
                args: vec![],
                env: Default::default(),
                working_dir: None,
                volume_mounts: vec![],
                restart_policy: None,
            }];
            let key = format!("pods/default/{}", pod.name);
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let mut runner = if multi {
                tokio::spawn(
                    agent
                        .clone()
                        .run_multi_container_pod_lifecycle(key, pod, containers, cancel_rx),
                )
            } else {
                tokio::spawn(agent.clone().run_pod_lifecycle(key, pod, cancel_rx))
            };
            // Wait until the container has created its log before inspecting.
            let container_dir = if multi {
                pod_dir.join("containers").join("main")
            } else {
                pod_dir.clone()
            };
            let mut started = false;
            for _ in 0..100 {
                if (if multi {
                    container_dir.join("output.log")
                } else {
                    container_dir.join("stdout.log")
                })
                .exists()
                    || runner.is_finished()
                {
                    started = (if multi {
                        container_dir.join("output.log")
                    } else {
                        container_dir.join("stdout.log")
                    })
                    .exists();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(started, "agent did not start pod (multi={multi})");
            assert_traversable(&pod_dir);
            assert_traversable(&container_dir);
            if multi {
                assert_traversable(&pod_dir.join("containers"));
            }
            assert_traversable(&pod_dir.join("volumes"));
            let secret = pod_dir.join("volumes/creds/token");
            assert_eq!(mode(&secret), 0o400);
            let _ = cancel_tx.send(true);
            if tokio::time::timeout(Duration::from_secs(3), &mut runner)
                .await
                .is_err()
            {
                runner.abort();
            }

            let overlay =
                crate::runtime::prepare_overlay_rootfs(tmp.path(), &container_dir).unwrap();
            assert_traversable(&container_dir.join("overlay"));
            assert_traversable(&container_dir.join("overlay/upper"));
            assert_traversable(&container_dir.join("overlay/work"));
            if overlay.mounted_overlay {
                crate::runtime::unmount_overlay_rootfs(&overlay.root_path);
            }
        }

        let template = work.join(".rootfs-template");
        crate::runtime::prepare_shared_rootfs_template(&template).unwrap();
        assert_traversable(&template);
        assert_traversable(&template.join("tmp"));

        // Existing restrictive pod directories are repaired on restart.
        let old = work.join("old-pod");
        let old_container = old.join("containers/main");
        std::fs::create_dir_all(&old_container).unwrap();
        assert_eq!(mode(&old), 0o700);
        crate::runtime::prepare_container_workdir_dirs(&work, &old_container).unwrap();
        assert_traversable(&old);
        assert_traversable(&old.join("containers"));
        assert_traversable(&old_container);

        // Do not change directories outside the agent's work directory,
        // including through a symbolic link.
        assert_eq!(mode(&private_parent), 0o700);
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, work.join("link")).unwrap();
        assert!(crate::runtime::set_agent_traversable_dir(&work.join("link")).is_err());
        assert_eq!(mode(&outside), 0o700);
    }
}
