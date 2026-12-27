//! Zero-config NVIDIA Container Device Interface (CDI) parser, host GPU auto-detection,
//! time-slicing / MIG profile discovery, and OCI runtime device injection.
//!
//! Discovery order:
//! 1. Standard CDI JSON and YAML specifications in `/etc/cdi` and `/var/run/cdi`
//!    (overridable via `--gpu-cdi-dir` / `TACHYK_GPU_CDI_DIR`).
//! 2. Native host NVIDIA GPU probing via `/proc/driver/nvidia/gpus/*` and `/dev/nvidia[0-9]+`
//!    when no `nvidia.com/gpu` CDI spec is present.
//! 3. Clean zero-overhead fallback on CPU-only hosts (no labels, no extended resources).

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Default CDI specification search directories per the CNCF CDI specification.
pub const DEFAULT_CDI_DIRS: &[&str] = &["/etc/cdi", "/var/run/cdi"];

/// Standard Kubernetes extended resource name for NVIDIA GPUs.
pub const NVIDIA_GPU_RESOURCE: &str = "nvidia.com/gpu";

/// Node label set to `"true"` when at least one GPU/CDI accelerator is present.
pub const LABEL_GPU_PRESENT: &str = "tachyk.dev/gpu.present";
/// Node label advertising the physical GPU count on this node.
pub const LABEL_GPU_COUNT: &str = "tachyk.dev/gpu.count";
/// Node label advertising the GPU vendor (e.g. `"nvidia"`).
pub const LABEL_GPU_VENDOR: &str = "tachyk.dev/gpu.vendor";
/// Node label advertising the sanitized GPU model when discovered from `/proc`.
pub const LABEL_GPU_PRODUCT: &str = "tachyk.dev/gpu.product";
/// Node label set to `"true"` when MIG profiles are discovered.
pub const LABEL_GPU_MIG: &str = "tachyk.dev/gpu.mig";
/// Node label advertising the configured time-slicing replica factor when `> 1`.
pub const LABEL_GPU_REPLICAS: &str = "tachyk.dev/gpu.replicas";

/// Internal control env key carrying serialized `ResolvedCdiInjection` into `runtime.rs`.
/// Stripped from the container environment by `is_internal_control_env`.
pub const TACHYK_CDI_INJECTION_ENV: &str = "TACHYK_CDI_INJECTION_JSON";

/// Runtime configuration for CDI / GPU auto-detection and time-slicing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuConfig {
    /// Enable zero-config CDI / host GPU discovery (enabled by default).
    pub enabled: bool,
    /// Directories scanned for CDI JSON/YAML specification files.
    pub cdi_dirs: Vec<PathBuf>,
    /// Number of logical schedulable replicas per physical GPU (default `1`).
    pub time_slicing_replicas: u32,
    /// Root path for device nodes (defaults to `/dev`; overridable in tests).
    pub dev_root: PathBuf,
    /// Root path for procfs (defaults to `/proc`; overridable in tests).
    pub proc_root: PathBuf,
}

impl Default for GpuConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cdi_dirs: DEFAULT_CDI_DIRS.iter().map(PathBuf::from).collect(),
            time_slicing_replicas: 1,
            dev_root: PathBuf::from("/dev"),
            proc_root: PathBuf::from("/proc"),
        }
    }
}

impl GpuConfig {
    /// Builds `GpuConfig` from environment variables (`TACHYK_ENABLE_GPU_CDI`,
    /// `TACHYK_GPU_CDI_DIR`, `TACHYK_GPU_TIME_SLICING_REPLICAS`).
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(raw) = std::env::var("TACHYK_ENABLE_GPU_CDI") {
            let trimmed = raw.trim().to_ascii_lowercase();
            cfg.enabled = !matches!(trimmed.as_str(), "0" | "false" | "no" | "off");
        }
        if let Ok(raw) = std::env::var("TACHYK_GPU_CDI_DIR") {
            let dirs = parse_cdi_dir_list(&raw);
            if !dirs.is_empty() {
                cfg.cdi_dirs = dirs;
            }
        }
        if let Ok(raw) = std::env::var("TACHYK_GPU_TIME_SLICING_REPLICAS")
            && let Ok(v) = raw.trim().parse::<u32>()
        {
            cfg.time_slicing_replicas = v.max(1);
        }
        cfg
    }

    /// Returns the effective replica multiplier (always `>= 1`).
    pub fn effective_replicas(&self) -> u32 {
        self.time_slicing_replicas.max(1)
    }
}

/// Parses a colon- or comma-separated list of CDI directories.
pub fn parse_cdi_dir_list(raw: &str) -> Vec<PathBuf> {
    raw.split([':', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// CNCF Container Device Interface (CDI) specification (v0.3–v0.8 compatible).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CdiSpec {
    #[serde(default)]
    pub cdi_version: String,
    pub kind: String,
    #[serde(default)]
    pub devices: Vec<CdiDevice>,
    #[serde(default)]
    pub container_edits: Option<CdiContainerEdits>,
}

/// Single device entry inside a CDI specification.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CdiDevice {
    pub name: String,
    #[serde(default)]
    pub container_edits: CdiContainerEdits,
}

/// Container runtime modifications declared by a CDI spec or device.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CdiContainerEdits {
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub device_nodes: Vec<CdiDeviceNode>,
    #[serde(default)]
    pub mounts: Vec<CdiMount>,
    #[serde(default)]
    pub hooks: Vec<CdiHook>,
    #[serde(default)]
    pub additional_gids: Vec<u32>,
}

/// Device node entry in a CDI `containerEdits` block.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CdiDeviceNode {
    pub path: String,
    #[serde(default)]
    pub host_path: Option<String>,
    #[serde(rename = "type", default)]
    pub device_type: Option<String>,
    #[serde(default)]
    pub major: Option<i64>,
    #[serde(default)]
    pub minor: Option<i64>,
    #[serde(default)]
    pub file_mode: Option<u32>,
    #[serde(default)]
    pub permissions: Option<String>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
}

/// Bind mount entry in a CDI `containerEdits` block.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CdiMount {
    pub host_path: String,
    pub container_path: String,
    #[serde(rename = "type", default)]
    pub mount_type: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
}

/// OCI lifecycle hook entry in a CDI `containerEdits` block.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CdiHook {
    pub hook_name: String,
    pub path: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub timeout: Option<u32>,
}

/// Resolved, deduplicated CDI edits ready for OCI `config.json` injection.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedCdiInjection {
    #[serde(default)]
    pub device_ids: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub device_nodes: Vec<CdiDeviceNode>,
    #[serde(default)]
    pub mounts: Vec<CdiMount>,
    #[serde(default)]
    pub hooks: Vec<CdiHook>,
    #[serde(default)]
    pub additional_gids: Vec<u32>,
}

/// A single discovered GPU or CDI accelerator device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub resource_name: String,
    pub id: String,
    pub vendor: String,
    pub model: Option<String>,
    pub mig_profile: Option<String>,
    pub edits: CdiContainerEdits,
}

/// Complete accelerator inventory discovered on this node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuInventory {
    /// Map from Kubernetes extended resource name (e.g. `nvidia.com/gpu`) to physical devices.
    pub resources: BTreeMap<String, Vec<DiscoveredDevice>>,
    /// Configured time-slicing replica factor per physical device (`>= 1`).
    pub time_slicing_replicas: u32,
    /// Discovered MIG profiles (e.g. `mig-1g.5gb`, `0:0`).
    pub mig_profiles: Vec<String>,
    /// Primary GPU vendor (e.g. `nvidia`), when present.
    pub vendor: Option<String>,
    /// Primary GPU product model (sanitized for Kubernetes label values), when known.
    pub product_model: Option<String>,
}

impl GpuInventory {
    /// Runs zero-config CDI spec discovery followed by native host NVIDIA probing.
    pub fn discover(cfg: &GpuConfig) -> Self {
        if !cfg.enabled {
            return Self {
                time_slicing_replicas: cfg.effective_replicas(),
                ..Self::default()
            };
        }

        let mut inv = Self {
            resources: BTreeMap::new(),
            time_slicing_replicas: cfg.effective_replicas(),
            mig_profiles: Vec::new(),
            vendor: None,
            product_model: None,
        };

        let specs = load_cdi_specs_from_dirs(&cfg.cdi_dirs);
        let mut mig_set = BTreeSet::new();

        for spec in specs {
            if spec.kind.trim().is_empty() || !spec.kind.contains('/') {
                continue;
            }
            let kind = spec.kind.trim().to_string();
            let vendor = vendor_from_kind(&kind);
            let global_edits = spec.container_edits.clone().unwrap_or_default();

            let non_all_devices: Vec<&CdiDevice> = spec
                .devices
                .iter()
                .filter(|d| !d.name.eq_ignore_ascii_case("all"))
                .collect();

            let effective_devices: Vec<&CdiDevice> = if non_all_devices.is_empty() {
                spec.devices.iter().collect()
            } else {
                non_all_devices
            };

            let kind_mig = extract_mig_profile_from_kind(&kind);

            for dev in effective_devices {
                let mut merged_edits = CdiContainerEdits::default();
                merge_edits(&mut merged_edits, &global_edits);
                merge_edits(&mut merged_edits, &dev.container_edits);

                let dev_mig = kind_mig
                    .clone()
                    .or_else(|| extract_mig_profile_from_device_name(&dev.name));

                let resource_name = if let Some(ref prof) = dev_mig {
                    mig_set.insert(prof.clone());
                    if kind_mig.is_some() {
                        kind.clone()
                    } else if prof.starts_with("mig-") {
                        let prefix = kind.split('/').next().unwrap_or("nvidia.com");
                        format!("{prefix}/{prof}")
                    } else {
                        kind.clone()
                    }
                } else {
                    kind.clone()
                };

                if inv.vendor.is_none() {
                    inv.vendor = Some(vendor.clone());
                }

                let entries = inv.resources.entry(resource_name.clone()).or_default();
                // Later CDI directories override earlier specs for the same device ID.
                if let Some(existing) = entries.iter_mut().find(|d| d.id == dev.name) {
                    existing.edits = merged_edits;
                    existing.mig_profile = dev_mig;
                } else {
                    entries.push(DiscoveredDevice {
                        resource_name,
                        id: dev.name.clone(),
                        vendor: vendor.clone(),
                        model: None,
                        mig_profile: dev_mig,
                        edits: merged_edits,
                    });
                }
            }
        }

        // Native host NVIDIA fallback when no `nvidia.com/gpu` CDI spec was loaded.
        if !inv.resources.contains_key(NVIDIA_GPU_RESOURCE) {
            let native_gpus = probe_host_nvidia_gpus(&cfg.dev_root, &cfg.proc_root);
            if !native_gpus.is_empty() {
                if inv.vendor.is_none() {
                    inv.vendor = Some("nvidia".to_string());
                }
                if inv.product_model.is_none() {
                    inv.product_model = native_gpus
                        .iter()
                        .find_map(|g| g.model.as_deref())
                        .map(sanitize_k8s_label_value)
                        .filter(|s| !s.is_empty());
                }
                inv.resources
                    .insert(NVIDIA_GPU_RESOURCE.to_string(), native_gpus);
            }
        } else if inv.product_model.is_none() {
            // Enrich model label from /proc if present alongside CDI specs.
            let proc_infos = read_proc_nvidia_gpu_info(&cfg.proc_root);
            inv.product_model = proc_infos
                .into_iter()
                .find_map(|i| i.model)
                .map(|m| sanitize_k8s_label_value(&m))
                .filter(|s| !s.is_empty());
        }

        inv.mig_profiles = mig_set.into_iter().collect();
        inv
    }

    /// Returns `true` when no GPU or CDI accelerator devices were discovered.
    pub fn is_empty(&self) -> bool {
        self.resources.values().all(Vec::is_empty)
    }

    /// Returns the total physical GPU / accelerator count across discovered resources.
    pub fn physical_gpu_count(&self) -> u64 {
        if let Some(nvidia) = self.resources.get(NVIDIA_GPU_RESOURCE) {
            return nvidia.len() as u64;
        }
        self.resources.values().map(|v| v.len() as u64).sum()
    }

    /// Returns the extended allocatable resource map advertised on the Node object,
    /// applying `time_slicing_replicas` to each physical device.
    pub fn allocatable_resources(&self) -> BTreeMap<String, u64> {
        let replicas = u64::from(self.time_slicing_replicas.max(1));
        let mut out = BTreeMap::new();
        for (res, devs) in &self.resources {
            if !devs.is_empty() {
                out.insert(res.clone(), (devs.len() as u64).saturating_mul(replicas));
            }
        }
        out
    }

    /// Returns standard `tachyk.dev/gpu.*` node labels when GPUs are present,
    /// or an empty map on CPU-only hosts.
    pub fn node_labels(&self) -> BTreeMap<String, String> {
        let mut labels = BTreeMap::new();
        if self.is_empty() {
            return labels;
        }
        labels.insert(LABEL_GPU_PRESENT.to_string(), "true".to_string());
        labels.insert(
            LABEL_GPU_COUNT.to_string(),
            self.physical_gpu_count().to_string(),
        );
        if let Some(ref vendor) = self.vendor {
            labels.insert(LABEL_GPU_VENDOR.to_string(), vendor.clone());
        }
        if let Some(ref product) = self.product_model {
            labels.insert(LABEL_GPU_PRODUCT.to_string(), product.clone());
        }
        if !self.mig_profiles.is_empty() {
            labels.insert(LABEL_GPU_MIG.to_string(), "true".to_string());
        }
        if self.time_slicing_replicas > 1 {
            labels.insert(
                LABEL_GPU_REPLICAS.to_string(),
                self.time_slicing_replicas.to_string(),
            );
        }
        labels
    }
}

#[derive(Debug, Default)]
struct AllocationState {
    /// Active allocations keyed by pod key -> list of `(resource_name, device_id)`.
    by_pod: HashMap<String, Vec<(String, String)>>,
    /// Active slot count per `(resource_name, device_id)` (up to `time_slicing_replicas`).
    slot_usage: HashMap<(String, String), u32>,
}

/// Thread-safe per-node GPU/CDI device allocator with RAII slot release and metrics.
#[derive(Debug)]
pub struct GpuDeviceManager {
    inventory: GpuInventory,
    state: Mutex<AllocationState>,
}

/// RAII guard that releases a pod's allocated GPU slots when dropped.
#[derive(Debug)]
pub struct GpuAllocationGuard {
    manager: Arc<GpuDeviceManager>,
    pod_key: String,
}

impl Drop for GpuAllocationGuard {
    fn drop(&mut self) {
        self.manager.release_for_pod(&self.pod_key);
    }
}

impl GpuDeviceManager {
    /// Discovers host CDI specs / GPUs and initializes the allocator.
    pub fn discover(cfg: &GpuConfig) -> Arc<Self> {
        Arc::new(Self {
            inventory: GpuInventory::discover(cfg),
            state: Mutex::new(AllocationState::default()),
        })
    }

    /// Creates a manager from a pre-built `GpuInventory`.
    pub fn from_inventory(inventory: GpuInventory) -> Arc<Self> {
        Arc::new(Self {
            inventory,
            state: Mutex::new(AllocationState::default()),
        })
    }

    pub fn inventory(&self) -> &GpuInventory {
        &self.inventory
    }

    pub fn allocatable_resources(&self) -> BTreeMap<String, u64> {
        self.inventory.allocatable_resources()
    }

    pub fn node_labels(&self) -> BTreeMap<String, String> {
        self.inventory.node_labels()
    }

    /// Total allocatable GPU/CDI device slots on this node.
    pub fn total_slots(&self) -> u64 {
        self.inventory.allocatable_resources().values().sum()
    }

    /// Currently allocated GPU/CDI device slots on this node.
    pub fn allocated_slots(&self) -> u64 {
        let st = self.state.lock();
        st.slot_usage.values().map(|&v| u64::from(v)).sum()
    }

    /// Renders node-local Prometheus exposition metrics for GPU devices.
    pub fn render_prometheus(&self) -> String {
        let total = self.total_slots();
        let allocated = self.allocated_slots();
        let mut out = String::new();
        out.push_str(
            "# HELP tachyk_gpu_devices_total Total allocatable GPU device slots advertised on cluster nodes.\n",
        );
        out.push_str("# TYPE tachyk_gpu_devices_total gauge\n");
        let _ = writeln!(out, "tachyk_gpu_devices_total {total}");
        out.push_str(
            "# HELP tachyk_gpu_devices_allocated Currently allocated GPU device slots across active pods.\n",
        );
        out.push_str("# TYPE tachyk_gpu_devices_allocated gauge\n");
        let _ = writeln!(out, "tachyk_gpu_devices_allocated {allocated}");
        out
    }

    /// Allocates requested extended GPU/CDI resources for `pod_key` and returns the
    /// resolved OCI runtime edits plus an RAII guard that releases slots on drop.
    ///
    /// Returns `Ok(None)` with zero overhead when `requested` contains no resources
    /// managed by this node's GPU/CDI inventory.
    pub fn allocate_for_pod(
        self: &Arc<Self>,
        pod_key: &str,
        requested: &BTreeMap<String, u64>,
    ) -> Result<Option<(ResolvedCdiInjection, GpuAllocationGuard)>, String> {
        let relevant: Vec<(&String, u64)> = requested
            .iter()
            .filter(|(_, qty)| **qty > 0)
            .filter(|(res, _)| {
                self.inventory.resources.contains_key(*res) || is_gpu_resource_name(res)
            })
            .map(|(res, &qty)| (res, qty))
            .collect();

        if relevant.is_empty() {
            return Ok(None);
        }

        let replicas = self.inventory.time_slicing_replicas.max(1);
        let mut st = self.state.lock();

        // Release any stale allocation for the same pod_key before re-allocating.
        release_locked(&mut st, pod_key);

        let mut chosen: Vec<(String, DiscoveredDevice)> = Vec::new();
        let mut pending_usage = st.slot_usage.clone();

        for (res, qty) in &relevant {
            let Some(devices) = self.inventory.resources.get(*res) else {
                return Err(format!(
                    "requested GPU resource `{res}` is not available on this node"
                ));
            };
            let need = *qty as usize;
            // Pick least-loaded devices first so time-slicing distributes pods evenly.
            for picked_for_res in 0..need {
                let candidate = devices
                    .iter()
                    .filter(|d| {
                        pending_usage
                            .get(&((*res).clone(), d.id.clone()))
                            .copied()
                            .unwrap_or(0)
                            < replicas
                    })
                    .min_by_key(|d| {
                        (
                            pending_usage
                                .get(&((*res).clone(), d.id.clone()))
                                .copied()
                                .unwrap_or(0),
                            d.id.clone(),
                        )
                    });

                let Some(dev) = candidate else {
                    return Err(format!(
                        "insufficient `{res}` capacity on node: requested {qty}, only {picked_for_res} available"
                    ));
                };

                *pending_usage
                    .entry(((*res).clone(), dev.id.clone()))
                    .or_insert(0) += 1;
                chosen.push(((*res).clone(), dev.clone()));
            }
        }

        // Commit allocation.
        st.slot_usage = pending_usage;
        st.by_pod.insert(
            pod_key.to_string(),
            chosen
                .iter()
                .map(|(res, dev)| (res.clone(), dev.id.clone()))
                .collect(),
        );
        drop(st);

        let injection = build_resolved_injection(&chosen);
        let guard = GpuAllocationGuard {
            manager: Arc::clone(self),
            pod_key: pod_key.to_string(),
        };
        Ok(Some((injection, guard)))
    }

    /// Releases any GPU/CDI slots held by `pod_key`.
    pub fn release_for_pod(&self, pod_key: &str) {
        let mut st = self.state.lock();
        release_locked(&mut st, pod_key);
    }
}

fn release_locked(st: &mut AllocationState, pod_key: &str) {
    if let Some(entries) = st.by_pod.remove(pod_key) {
        for key in entries {
            if let Some(cnt) = st.slot_usage.get_mut(&key) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    st.slot_usage.remove(&key);
                }
            }
        }
    }
}

fn build_resolved_injection(chosen: &[(String, DiscoveredDevice)]) -> ResolvedCdiInjection {
    let mut merged = CdiContainerEdits::default();
    let mut device_ids = Vec::new();
    let mut nvidia_ids = Vec::new();

    for (res, dev) in chosen {
        if !device_ids.contains(&dev.id) {
            device_ids.push(dev.id.clone());
        }
        if (res == NVIDIA_GPU_RESOURCE || dev.vendor == "nvidia") && !nvidia_ids.contains(&dev.id) {
            nvidia_ids.push(dev.id.clone());
        }
        merge_edits(&mut merged, &dev.edits);
    }

    // Ensure NVIDIA_VISIBLE_DEVICES reflects the exact allocated GPU IDs.
    if !nvidia_ids.is_empty() {
        let visible_val = nvidia_ids.join(",");
        upsert_env(&mut merged.env, "NVIDIA_VISIBLE_DEVICES", &visible_val);
        if !has_env_key(&merged.env, "NVIDIA_DRIVER_CAPABILITIES") {
            merged
                .env
                .push("NVIDIA_DRIVER_CAPABILITIES=compute,utility".to_string());
        }
    }

    ResolvedCdiInjection {
        device_ids,
        env: merged.env,
        device_nodes: merged.device_nodes,
        mounts: merged.mounts,
        hooks: merged.hooks,
        additional_gids: merged.additional_gids,
    }
}

/// Returns `true` if `resource` is a GPU/accelerator extended resource name.
pub fn is_gpu_resource_name(resource: &str) -> bool {
    let lower = resource.to_ascii_lowercase();
    lower == NVIDIA_GPU_RESOURCE
        || lower.starts_with("nvidia.com/")
        || lower.starts_with("amd.com/gpu")
        || lower.starts_with("gpu.intel.com/")
        || lower.ends_with("/gpu")
}

/// Parses a single CDI spec string (JSON or YAML).
pub fn parse_cdi_spec(content: &str, is_yaml: bool) -> Result<CdiSpec, String> {
    if is_yaml {
        serde_saphyr::from_str::<CdiSpec>(content).map_err(|e| format!("CDI YAML parse error: {e}"))
    } else {
        serde_json::from_str::<CdiSpec>(content)
            .or_else(|_| serde_saphyr::from_str::<CdiSpec>(content))
            .map_err(|e| format!("CDI JSON parse error: {e}"))
    }
}

/// Scans CDI directories in order and parses all `.json`, `.yaml`, and `.yml` specs.
pub fn load_cdi_specs_from_dirs(dirs: &[PathBuf]) -> Vec<CdiSpec> {
    let mut specs = Vec::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        paths.sort();

        for path in paths {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            let is_yaml = match ext.as_deref() {
                Some("json") => false,
                Some("yaml" | "yml") => true,
                _ => continue,
            };
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            if let Ok(spec) = parse_cdi_spec(&raw, is_yaml) {
                specs.push(spec);
            }
        }
    }
    specs
}

#[derive(Debug, Default)]
struct ProcGpuInfo {
    model: Option<String>,
    uuid: Option<String>,
    device_minor: Option<u32>,
}

fn read_proc_nvidia_gpu_info(proc_root: &Path) -> Vec<ProcGpuInfo> {
    let gpus_dir = proc_root.join("driver/nvidia/gpus");
    let Ok(entries) = fs::read_dir(&gpus_dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();

    let mut out = Vec::new();
    for dir in dirs {
        let info_path = dir.join("information");
        let Ok(raw) = fs::read_to_string(&info_path) else {
            continue;
        };
        let mut info = ProcGpuInfo::default();
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if val.is_empty() {
                    continue;
                }
                match key {
                    "Model" => info.model = Some(val.to_string()),
                    "GPU UUID" => info.uuid = Some(val.to_string()),
                    "Device Minor" => info.device_minor = val.parse::<u32>().ok(),
                    _ => {}
                }
            }
        }
        out.push(info);
    }
    out
}

/// Probes host NVIDIA GPUs natively via `/proc/driver/nvidia/gpus/*` and `/dev/nvidia[0-9]+`.
fn probe_host_nvidia_gpus(dev_root: &Path, proc_root: &Path) -> Vec<DiscoveredDevice> {
    let proc_infos = read_proc_nvidia_gpu_info(proc_root);
    let mut info_by_minor: HashMap<u32, &ProcGpuInfo> = HashMap::new();
    for (idx, info) in proc_infos.iter().enumerate() {
        let minor = info.device_minor.unwrap_or(idx as u32);
        info_by_minor.insert(minor, info);
    }

    let mut dev_indices: BTreeSet<u32> = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(dev_root) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(num_str) = name_str.strip_prefix("nvidia")
                && !num_str.is_empty()
                && num_str.chars().all(|c| c.is_ascii_digit())
                && let Ok(idx) = num_str.parse::<u32>()
            {
                dev_indices.insert(idx);
            }
        }
    }

    // If /proc/driver/nvidia/gpus/* reported GPUs even when /dev/nvidia* nodes are absent
    // (e.g., synthetic proc-only fixture), include their minors.
    for &minor in info_by_minor.keys() {
        dev_indices.insert(minor);
    }

    if dev_indices.is_empty() {
        return Vec::new();
    }

    // Collect shared NVIDIA control device nodes when present in dev_root.
    let mut shared_nodes = Vec::new();
    for (ctrl_name, default_major, default_minor) in [
        ("nvidiactl", 195_i64, 255_i64),
        ("nvidia-modeset", 195_i64, 254_i64),
        ("nvidia-uvm", 510_i64, 0_i64),
        ("nvidia-uvm-tools", 510_i64, 1_i64),
    ] {
        let host_p = dev_root.join(ctrl_name);
        if host_p.exists() {
            let (major, minor) =
                probe_char_major_minor(&host_p).unwrap_or((default_major, default_minor));
            shared_nodes.push(CdiDeviceNode {
                path: format!("/dev/{ctrl_name}"),
                host_path: Some(host_p.to_string_lossy().into_owned()),
                device_type: Some("c".to_string()),
                major: Some(major),
                minor: Some(minor),
                file_mode: Some(0o666),
                permissions: Some("rwm".to_string()),
                uid: Some(0),
                gid: Some(0),
            });
        }
    }

    let mut devices = Vec::with_capacity(dev_indices.len());
    for idx in dev_indices {
        let host_dev_path = dev_root.join(format!("nvidia{idx}"));
        let (major, minor) =
            probe_char_major_minor(&host_dev_path).unwrap_or((195, i64::from(idx)));
        let mut device_nodes = vec![CdiDeviceNode {
            path: format!("/dev/nvidia{idx}"),
            host_path: Some(host_dev_path.to_string_lossy().into_owned()),
            device_type: Some("c".to_string()),
            major: Some(major),
            minor: Some(minor),
            file_mode: Some(0o666),
            permissions: Some("rwm".to_string()),
            uid: Some(0),
            gid: Some(0),
        }];
        device_nodes.extend(shared_nodes.iter().cloned());

        let proc_info = info_by_minor.get(&idx).copied();
        let id = proc_info
            .and_then(|i| i.uuid.clone())
            .unwrap_or_else(|| idx.to_string());
        let model = proc_info.and_then(|i| i.model.clone());

        let edits = CdiContainerEdits {
            env: vec![
                format!("NVIDIA_VISIBLE_DEVICES={id}"),
                "NVIDIA_DRIVER_CAPABILITIES=compute,utility".to_string(),
            ],
            device_nodes,
            mounts: Vec::new(),
            hooks: Vec::new(),
            additional_gids: Vec::new(),
        };

        devices.push(DiscoveredDevice {
            resource_name: NVIDIA_GPU_RESOURCE.to_string(),
            id,
            vendor: "nvidia".to_string(),
            model,
            mig_profile: None,
            edits,
        });
    }

    devices
}

#[cfg(unix)]
fn probe_char_major_minor(path: &Path) -> Option<(i64, i64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = fs::metadata(path).ok()?;
    if !meta.file_type().is_char_device() {
        return None;
    }
    let rdev = meta.rdev();
    let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
    let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);
    Some((major as i64, minor as i64))
}

#[cfg(not(unix))]
fn probe_char_major_minor(_path: &Path) -> Option<(i64, i64)> {
    None
}

fn vendor_from_kind(kind: &str) -> String {
    let prefix = kind.split('/').next().unwrap_or(kind);
    let base = prefix.split('.').next().unwrap_or(prefix);
    base.to_ascii_lowercase()
}

fn extract_mig_profile_from_kind(kind: &str) -> Option<String> {
    let class = kind.split('/').nth(1)?;
    if class.to_ascii_lowercase().starts_with("mig-") {
        Some(class.to_string())
    } else {
        None
    }
}

fn extract_mig_profile_from_device_name(name: &str) -> Option<String> {
    if let Some((_, suffix)) = name.split_once(':') {
        if suffix.to_ascii_lowercase().starts_with("mig-") {
            return Some(suffix.to_string());
        }
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
            return Some(format!("mig-{name}"));
        }
    }
    if name.to_ascii_lowercase().starts_with("mig-") {
        return Some(name.to_string());
    }
    None
}

fn sanitize_k8s_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(63));
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '-' {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if trimmed.len() > 63 {
        trimmed[..63]
            .trim_end_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_string()
    } else {
        trimmed.to_string()
    }
}

fn merge_edits(dst: &mut CdiContainerEdits, src: &CdiContainerEdits) {
    for kv in &src.env {
        if let Some((k, v)) = kv.split_once('=') {
            upsert_env(&mut dst.env, k, v);
        } else if !dst.env.contains(kv) {
            dst.env.push(kv.clone());
        }
    }
    for node in &src.device_nodes {
        if !dst
            .device_nodes
            .iter()
            .any(|existing| existing.path == node.path)
        {
            dst.device_nodes.push(node.clone());
        }
    }
    for mount in &src.mounts {
        if !dst
            .mounts
            .iter()
            .any(|m| m.container_path == mount.container_path && m.host_path == mount.host_path)
        {
            dst.mounts.push(mount.clone());
        }
    }
    for hook in &src.hooks {
        if !dst.hooks.contains(hook) {
            dst.hooks.push(hook.clone());
        }
    }
    for &gid in &src.additional_gids {
        if !dst.additional_gids.contains(&gid) {
            dst.additional_gids.push(gid);
        }
    }
}

fn has_env_key(env: &[String], key: &str) -> bool {
    let prefix = format!("{key}=");
    env.iter().any(|kv| kv.starts_with(&prefix))
}

fn upsert_env(env: &mut Vec<String>, key: &str, value: &str) {
    let prefix = format!("{key}=");
    let entry = format!("{key}={value}");
    if let Some(slot) = env.iter_mut().find(|kv| kv.starts_with(&prefix)) {
        *slot = entry;
    } else {
        env.push(entry);
    }
}
