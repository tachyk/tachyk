pub mod csi;
pub mod env;
pub mod oci_image;
pub mod probes;
pub mod runtime;
pub mod streams;
pub mod volumes;

use crate::streams::PodLogRegistry;

use crate::probes::{
    InitContainerSpec, PodProbeConfig, PodReadinessRegistry, ProbeRunner, run_init_containers,
};
use crate::runtime::{
    HostResources, RuntimeBackendKind, RuntimeCapabilities, RuntimeMode, detect_host_resources,
    spawn_pod_process, terminate_process_group, unmount_overlay_rootfs,
};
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
        }
    }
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
    status_client: Mutex<Option<Client>>,
    readiness: Arc<PodReadinessRegistry>,
    logs: Arc<PodLogRegistry>,
}

impl NodeAgent {
    pub fn new(cfg: AgentConfig) -> Result<Arc<Self>, AgentError> {
        std::fs::create_dir_all(&cfg.work_dir)?;
        let caps = RuntimeCapabilities::probe();
        let backend = caps.select_backend(cfg.runtime_mode);
        let detected = detect_host_resources();
        let resources = HostResources {
            cpu_millis: cfg.cpu_millis.unwrap_or(detected.cpu_millis),
            mem_mib: cfg.mem_mib.unwrap_or(detected.mem_mib),
        };
        Ok(Arc::new(Self {
            cfg,
            caps,
            backend,
            resources,
            running: Mutex::new(HashMap::new()),
            status_client: Mutex::new(None),
            readiness: PodReadinessRegistry::new(),
            logs: PodLogRegistry::new(),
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

    pub fn readiness_registry(&self) -> Arc<PodReadinessRegistry> {
        Arc::clone(&self.readiness)
    }

    pub fn log_registry(&self) -> Arc<PodLogRegistry> {
        Arc::clone(&self.logs)
    }

    fn build_node_object(&self) -> Node {
        let mut labels = self.cfg.labels.clone();
        labels.insert("tachyk.io/runtime".to_string(), self.backend.as_str());
        labels.insert(
            "tachyk.io/userns".to_string(),
            self.caps.linux_user_pid_ns.to_string(),
        );
        labels.insert(
            "tachyk.io/cgroups-v2".to_string(),
            self.caps.cgroups_v2_mounted.to_string(),
        );
        labels.insert("tachyk.io/os".to_string(), std::env::consts::OS.to_string());
        labels.insert(
            "tachyk.io/arch".to_string(),
            std::env::consts::ARCH.to_string(),
        );
        labels.insert("tachyk.io/heartbeat-ms".to_string(), now_ms().to_string());

        Node {
            name: self.cfg.node_name.clone(),
            cpu_capacity_millis: self.resources.cpu_millis,
            mem_capacity_mib: self.resources.mem_mib,
            cpu_allocatable_millis: self.resources.cpu_millis,
            mem_allocatable_mib: self.resources.mem_mib,
            labels,
            taints: Vec::new(),
            ready: true,
            extended_allocatable: Default::default(),
        }
    }

    /// Registers or refreshes this Node in `tachyk serve`.
    pub async fn register_node(&self) -> Result<(), AgentError> {
        let mut cli = Client::connect(&self.cfg.endpoint).await?;
        let node = self.build_node_object();
        cli.put(
            node_key(&node.name).as_bytes(),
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

            loop {
                tokio::select! {
                    biased;
                    () = &mut shutdown => break 'reconnect,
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
        self.stop_all_pods().await;
        Ok(())
    }

    async fn reconcile_all_pods(self: &Arc<Self>) -> Result<(), AgentError> {
        let mut cli = Client::connect(&self.cfg.endpoint).await?;
        let entries = cli.list_prefix(PODS_PREFIX).await?;

        let mut desired_keys = std::collections::HashSet::new();
        for entry in entries {
            let key = String::from_utf8_lossy(&entry.key).into_owned();
            if let Ok(pod) = Pod::decode(&entry.value)
                && pod.node_name.as_deref() == Some(self.cfg.node_name.as_str())
                && matches!(
                    pod.phase,
                    PodPhase::Scheduled | PodPhase::Starting | PodPhase::Running
                )
            {
                desired_keys.insert(key.clone());
                self.ensure_pod_running(key, pod).await;
            }
        }

        // Stop any locally tracked pod that was deleted or evicted while disconnected/lagged.
        let to_stop: Vec<String> = {
            let guard = self.running.lock().await;
            guard
                .keys()
                .filter(|k| !desired_keys.contains(*k))
                .cloned()
                .collect()
        };
        for k in to_stop {
            self.stop_pod(&k).await;
        }
        Ok(())
    }

    async fn handle_pod_put(self: &Arc<Self>, key: String, pod: Pod) {
        let assigned_here = pod.node_name.as_deref() == Some(self.cfg.node_name.as_str());
        if !assigned_here {
            // Pod was evicted or reassigned away from this node.
            self.stop_pod(&key).await;
            return;
        }

        match pod.phase {
            PodPhase::Scheduled | PodPhase::Starting | PodPhase::Running => {
                self.ensure_pod_running(key, pod).await;
            }
            PodPhase::Pending | PodPhase::Succeeded | PodPhase::Failed => {}
        }
    }

    async fn ensure_pod_running(self: &Arc<Self>, key: String, pod: Pod) {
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
                return;
            }
            guard.remove(&key);
        }

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let agent = Arc::clone(self);
        let key_clone = key.clone();
        let handle = tokio::spawn(async move {
            agent.run_pod_lifecycle(key_clone, pod, cancel_rx).await;
        });
        guard.insert(key, RunningPodEntry { cancel_tx, handle });
    }

    async fn stop_pod(&self, key: &str) {
        let entry = {
            let mut guard = self.running.lock().await;
            guard.remove(key)
        };
        if let Some(e) = entry {
            let _ = e.cancel_tx.send(true);
            let _ = e.handle.await;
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

    async fn report_pod_status(&self, key: &str, pod: &Pod) {
        let encoded = pod.encode();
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

    async fn run_pod_lifecycle(
        self: Arc<Self>,
        key: String,
        mut pod: Pod,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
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

            // Auto-pull OCI image into content-addressed rootfs cache when TACHYK_IMAGE is specified.
            if !pod.runtime_spec.env.contains_key("TACHYK_ROOTFS")
                && let Some(image_ref) = pod.runtime_spec.env.get("TACHYK_IMAGE").cloned()
            {
                let cache_dir = self.cfg.work_dir.join("oci-cache");
                match crate::oci_image::pull_image(&image_ref, &cache_dir).await {
                    Ok(rootfs) => {
                        pod.runtime_spec
                            .env
                            .insert("TACHYK_ROOTFS".to_string(), rootfs.display().to_string());
                    }
                    Err(err) => {
                        let msg = format!("failed to pull/unpack image {image_ref}: {err}");
                        eprintln!(
                            "tachyk-agent [ERROR] pod={key} stage=image_pull image={image_ref} error={err}"
                        );
                        pod.phase = PodPhase::Failed;
                        pod.runtime_status.exit_code = Some(-1);
                        pod.runtime_status.reason = Some("ImagePullError".to_string());
                        pod.runtime_status.message = Some(msg);
                        pod.runtime_status.finished_at_ms = now_ms();
                        self.report_pod_status(&key, &pod).await;
                        return;
                    }
                }
            }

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
            let spawned = match spawn_pod_process(
                &self.backend,
                &self.cfg.work_dir,
                &self.cfg.node_name,
                &pod,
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
            let pgid = spawned.pgid;
            let oci_cleanup = spawned.oci_cleanup;
            let overlay_merged = spawned.overlay_merged;
            let stderr_log = spawned.stderr_log;

            // Start configured pod probes and register live readiness state.
            let probe_cfg: PodProbeConfig = pod
                .runtime_spec
                .env
                .get("TACHYK_PROBES_JSON")
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or_default();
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
            self.report_pod_status(&key, &pod).await;

            // Wait for process exit, liveness failure, or cancellation.
            let mut liveness_killed = false;
            let exit_status = tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    let _ = probe_cancel_tx.send(true);
                    if let Some(h) = probe_handle {
                        let _ = h.await;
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
                    return;
                }
                _ = async {
                    loop {
                        if !probe_sub.borrow().alive {
                            break;
                        }
                        if probe_sub.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                }, if has_probes => {
                    liveness_killed = true;
                    terminate_process_group(
                        &mut child,
                        pgid,
                        self.cfg.grace_period,
                        oci_cleanup.as_ref(),
                    ).await;
                    Err(std::io::Error::other("liveness probe failed"))
                }
                res = child.wait() => res,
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
            if exit_code == 0 {
                pod.runtime_status.reason = Some("Completed".to_string());
                pod.runtime_status.message = None;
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
                let diag = match (wait_err, stderr_tail) {
                    (Some(we), Some(se)) => format!("{we}; stderr: {se}"),
                    (Some(we), None) => we,
                    (None, Some(se)) => se,
                    (None, None) => format!("container exited with code {exit_code}"),
                };
                eprintln!(
                    "tachyk-agent [ERROR] pod={key} stage=exit exit_code={exit_code} message={diag}"
                );
                pod.runtime_status.reason = Some("Error".to_string());
                pod.runtime_status.message = Some(diag);
            }

            if let Some((bin, cid)) = &oci_cleanup {
                let _ = std::process::Command::new(bin)
                    .args(["delete", "-f", cid])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
            if let Some(ref merged) = overlay_merged {
                unmount_overlay_rootfs(merged);
            }

            let should_restart = match pod.runtime_spec.restart_policy {
                RestartPolicy::Never => false,
                RestartPolicy::OnFailure => exit_code != 0,
                RestartPolicy::Always => true,
            };

            if !should_restart {
                pod.phase = if exit_code == 0 {
                    PodPhase::Succeeded
                } else {
                    PodPhase::Failed
                };
                self.report_pod_status(&key, &pod).await;
                return;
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
