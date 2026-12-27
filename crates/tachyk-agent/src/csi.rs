use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::Mutex;

pub type CsiFuture<'a> = Pin<Box<dyn Future<Output = Result<(), CsiError>> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum CsiError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("CSI driver not registered: {0}")]
    DriverNotFound(String),
    #[error("persistent volume not found: {0}")]
    VolumeNotFound(String),
    #[error("persistent volume claim not found: {0}")]
    ClaimNotFound(String),
    #[error("claim '{0}' is not bound to any persistent volume")]
    ClaimNotBound(String),
    #[error("no matching persistent volume available for claim '{0}'")]
    NoMatchingVolume(String),
    #[error("volume '{0}' is not staged")]
    NotStaged(String),
    #[error("invalid identifier or path: {0}")]
    InvalidPath(String),
    #[error("CSI gRPC {method} failed with status {code}: {message}")]
    GrpcStatus {
        method: String,
        code: u32,
        message: String,
    },
    #[error("CSI gRPC protocol error on {method}: {detail}")]
    GrpcProtocol { method: String, detail: String },
    #[error("CSI gRPC {method} timed out after {timeout_ms} ms")]
    GrpcTimeout { method: String, timeout_ms: u64 },
    #[error("volume snapshot not found: {0}")]
    SnapshotNotFound(String),
    #[error("volume snapshot '{snapshot_id}' failed integrity verification: {detail}")]
    SnapshotCorrupted { snapshot_id: String, detail: String },
    #[error("storage quota exceeded: requested {requested} bytes, limit {limit} bytes")]
    QuotaExceeded { requested: u64, limit: u64 },
}

#[path = "csi_grpc.rs"]
pub mod grpc;
pub use grpc::ExternalGrpcCsiDriver;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AccessMode {
    ReadWriteOnce,
    ReadOnlyMany,
    ReadWriteMany,
    ReadWriteOncePod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ReclaimPolicy {
    #[default]
    Retain,
    Delete,
    Recycle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum VolumePhase {
    #[default]
    Available,
    Bound,
    Released,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentVolume {
    pub name: String,
    pub capacity_bytes: u64,
    pub access_modes: Vec<AccessMode>,
    pub reclaim_policy: ReclaimPolicy,
    pub storage_class: String,
    pub csi_driver: String,
    pub volume_handle: String,
    pub volume_attributes: BTreeMap<String, String>,
    pub phase: VolumePhase,
    pub claim_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentVolumeClaim {
    pub namespace: String,
    pub name: String,
    pub requested_bytes: u64,
    pub access_modes: Vec<AccessMode>,
    pub storage_class: String,
    pub volume_name: Option<String>,
    pub phase: VolumePhase,
}

impl PersistentVolumeClaim {
    pub fn key(&self) -> String {
        format!("{}/{}", self.namespace, self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStageRequest {
    pub volume_id: String,
    pub staging_target_path: PathBuf,
    pub access_mode: AccessMode,
    pub volume_context: BTreeMap<String, String>,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodePublishRequest {
    pub volume_id: String,
    pub staging_target_path: PathBuf,
    pub target_path: PathBuf,
    pub access_mode: AccessMode,
    pub read_only: bool,
    pub volume_context: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeUnpublishRequest {
    pub volume_id: String,
    pub target_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeUnstageRequest {
    pub volume_id: String,
    pub staging_target_path: PathBuf,
}

/// CSI Node service lifecycle interface.
pub trait CsiDriver: Send + Sync {
    fn name(&self) -> &str;
    fn node_stage_volume<'a>(&'a self, req: NodeStageRequest) -> CsiFuture<'a>;
    fn node_publish_volume<'a>(&'a self, req: NodePublishRequest) -> CsiFuture<'a>;
    fn node_unpublish_volume<'a>(&'a self, req: NodeUnpublishRequest) -> CsiFuture<'a>;
    fn node_unstage_volume<'a>(&'a self, req: NodeUnstageRequest) -> CsiFuture<'a>;
}

pub const LOCAL_PATH_CSI_DRIVER: &str = "local-path.csi.tachyk.io";
pub const DEFAULT_LOCAL_STORAGE_PATH: &str = "/var/lib/tachyk/local-path-provisioner";
pub const DEFAULT_STORAGE_CLASS_NAME: &str = "tachyk-local-path";
pub const DEFAULT_VOLUME_SNAPSHOT_CLASS_NAME: &str = "tachyk-local-path-snapclass";

static SNAPSHOT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnapshotCopyStrategy {
    Reflink,
    Copy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileEntry {
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub snapshot_id: String,
    pub source_volume_id: String,
    pub created_unix_secs: u64,
    pub total_bytes: u64,
    pub file_count: u64,
    pub copy_strategy: SnapshotCopyStrategy,
    pub root_sha256: String,
    pub entries: Vec<SnapshotFileEntry>,
}

/// Lock-free / low-contention Prometheus metrics for the built-in local-path CSI driver.
#[derive(Default)]
pub struct CsiMetrics {
    volumes_total: AtomicU64,
    volume_bytes: AtomicU64,
    snapshots_total: AtomicU64,
    duration_nanos_sum: AtomicU64,
    duration_count: AtomicU64,
    operations: parking_lot::Mutex<BTreeMap<(&'static str, &'static str), u64>>,
    operation_errors: parking_lot::Mutex<BTreeMap<&'static str, u64>>,
}

impl CsiMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_gauges(&self, volumes_total: u64, volume_bytes: u64, snapshots_total: u64) {
        self.volumes_total.store(volumes_total, Ordering::Relaxed);
        self.volume_bytes.store(volume_bytes, Ordering::Relaxed);
        self.snapshots_total
            .store(snapshots_total, Ordering::Relaxed);
    }

    pub fn record_operation(&self, operation: &'static str, ok: bool, elapsed: Duration) {
        let result = if ok { "ok" } else { "error" };
        {
            let mut ops = self.operations.lock();
            *ops.entry((operation, result)).or_insert(0) += 1;
        }
        if !ok {
            let mut errs = self.operation_errors.lock();
            *errs.entry(operation).or_insert(0) += 1;
        }
        self.duration_nanos_sum
            .fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
        self.duration_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn volumes_total(&self) -> u64 {
        self.volumes_total.load(Ordering::Relaxed)
    }

    pub fn volume_bytes(&self) -> u64 {
        self.volume_bytes.load(Ordering::Relaxed)
    }

    pub fn snapshots_total(&self) -> u64 {
        self.snapshots_total.load(Ordering::Relaxed)
    }

    pub fn render_prometheus(&self, out: &mut String) {
        let volumes = self.volumes_total.load(Ordering::Relaxed);
        let bytes = self.volume_bytes.load(Ordering::Relaxed);
        let snapshots = self.snapshots_total.load(Ordering::Relaxed);
        let dur_secs = self.duration_nanos_sum.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        let dur_count = self.duration_count.load(Ordering::Relaxed);

        out.push_str(
            "# HELP tachyk_csi_volumes_total Number of provisioned local-path CSI persistent volumes.
",
        );
        out.push_str(
            "# TYPE tachyk_csi_volumes_total gauge
",
        );
        let _ = writeln!(out, "tachyk_csi_volumes_total {volumes}");

        out.push_str(
            "# HELP tachyk_csi_volume_bytes Total capacity in bytes across provisioned local-path CSI volumes.
",
        );
        out.push_str(
            "# TYPE tachyk_csi_volume_bytes gauge
",
        );
        let _ = writeln!(out, "tachyk_csi_volume_bytes {bytes}");

        out.push_str(
            "# HELP tachyk_csi_snapshots_total Number of local-path CSI volume snapshots.
",
        );
        out.push_str(
            "# TYPE tachyk_csi_snapshots_total gauge
",
        );
        let _ = writeln!(out, "tachyk_csi_snapshots_total {snapshots}");

        out.push_str(
            "# HELP tachyk_csi_operations_total Total local-path CSI operations by type and result.
",
        );
        out.push_str(
            "# TYPE tachyk_csi_operations_total counter
",
        );
        {
            let ops = self.operations.lock();
            for ((op, res), count) in ops.iter() {
                let _ = writeln!(
                    out,
                    "tachyk_csi_operations_total{{operation=\"{op}\",result=\"{res}\"}} {count}"
                );
            }
        }

        out.push_str(
            "# HELP tachyk_csi_operation_errors_total Total failed local-path CSI operations by type.
",
        );
        out.push_str(
            "# TYPE tachyk_csi_operation_errors_total counter
",
        );
        {
            let errs = self.operation_errors.lock();
            for (op, count) in errs.iter() {
                let _ = writeln!(
                    out,
                    "tachyk_csi_operation_errors_total{{operation=\"{op}\"}} {count}"
                );
            }
        }

        out.push_str(
            "# HELP tachyk_csi_operation_duration_seconds Local-path CSI operation latency in seconds.
",
        );
        out.push_str(
            "# TYPE tachyk_csi_operation_duration_seconds summary
",
        );
        let _ = writeln!(
            out,
            "tachyk_csi_operation_duration_seconds_sum {dur_secs:.9}"
        );
        let _ = writeln!(
            out,
            "tachyk_csi_operation_duration_seconds_count {dur_count}"
        );
    }
}

/// Local-path CSI driver for single-node, edge, and integration testing workloads.
pub struct LocalPathCsiDriver {
    root_dir: PathBuf,
    staged: Mutex<HashMap<String, PathBuf>>,
}

impl LocalPathCsiDriver {
    pub fn new(root_dir: PathBuf) -> Result<Self, CsiError> {
        fs::create_dir_all(root_dir.join("volumes"))?;
        fs::create_dir_all(root_dir.join("snapshots"))?;
        Ok(Self {
            root_dir,
            staged: Mutex::new(HashMap::new()),
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn backing_dir(&self, volume_id: &str) -> Result<PathBuf, CsiError> {
        validate_csi_id(volume_id)?;
        Ok(self.root_dir.join("volumes").join(volume_id))
    }

    pub fn snapshot_dir(&self, snapshot_id: &str) -> Result<PathBuf, CsiError> {
        validate_csi_id(snapshot_id)?;
        Ok(self.root_dir.join("snapshots").join(snapshot_id))
    }

    /// Creates the local backing directory for a dynamically provisioned volume.
    pub fn provision_volume(&self, volume_id: &str) -> Result<PathBuf, CsiError> {
        let dir = self.backing_dir(volume_id)?;
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o777));
        }
        Ok(dir)
    }

    /// Deletes a volume's local backing directory (used by ReclaimPolicy::Delete).
    pub fn delete_volume(&self, volume_id: &str) -> Result<(), CsiError> {
        let dir = self.backing_dir(volume_id)?;
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        Ok(())
    }

    /// Computes total recursive regular-file byte usage for a volume.
    pub fn volume_usage_bytes(&self, volume_id: &str) -> Result<u64, CsiError> {
        let dir = self.backing_dir(volume_id)?;
        if !dir.exists() {
            return Ok(0);
        }
        Ok(dir_size_bytes(&dir)?)
    }

    /// Creates an atomic point-in-time snapshot of `volume_id` under `snapshots/<snapshot_id>`.
    /// Uses Linux FICLONE copy-on-write reflinks when supported by the underlying filesystem,
    /// falling back to a full byte copy so subsequent in-place writes to the live volume never
    /// mutate the snapshot. Writes a SHA-256 manifest before atomically renaming into place.
    pub fn create_snapshot(
        &self,
        volume_id: &str,
        snapshot_id: &str,
    ) -> Result<SnapshotManifest, CsiError> {
        let src_dir = self.backing_dir(volume_id)?;
        if !src_dir.exists() {
            return Err(CsiError::VolumeNotFound(volume_id.to_string()));
        }
        let final_dir = self.snapshot_dir(snapshot_id)?;
        if final_dir.exists() {
            return self.verify_snapshot(snapshot_id);
        }

        let seq = SNAPSHOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = self
            .root_dir
            .join("snapshots")
            .join(format!(".tmp-{snapshot_id}-{}-{seq}", std::process::id()));
        let stage_data = stage_dir.join("data");
        fs::create_dir_all(&stage_data)?;

        let result = (|| -> Result<SnapshotManifest, CsiError> {
            let mut entries = Vec::new();
            let mut total_bytes = 0u64;
            let mut file_count = 0u64;
            let mut used_reflink = false;
            let mut used_copy = false;

            copy_tree_for_snapshot(
                &src_dir,
                &stage_data,
                Path::new(""),
                &mut entries,
                &mut total_bytes,
                &mut file_count,
                &mut used_reflink,
                &mut used_copy,
            )?;

            entries.sort_by(|a, b| a.path.cmp(&b.path));
            let root_sha256 = compute_manifest_root_hash(&entries);
            let copy_strategy = if used_reflink && !used_copy {
                SnapshotCopyStrategy::Reflink
            } else {
                SnapshotCopyStrategy::Copy
            };
            let created_unix_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);

            let manifest = SnapshotManifest {
                snapshot_id: snapshot_id.to_string(),
                source_volume_id: volume_id.to_string(),
                created_unix_secs,
                total_bytes,
                file_count,
                copy_strategy,
                root_sha256,
                entries,
            };

            let manifest_bytes = serde_json::to_vec_pretty(&manifest)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let manifest_path = stage_dir.join("manifest.json");
            fs::write(&manifest_path, &manifest_bytes)?;
            if let Ok(f) = fs::File::open(&manifest_path) {
                let _ = f.sync_all();
            }

            fs::rename(&stage_dir, &final_dir)?;
            Ok(manifest)
        })();

        if result.is_err() {
            let _ = fs::remove_dir_all(&stage_dir);
        }
        result
    }

    /// Reads and verifies the SHA-256 manifest of an existing snapshot.
    pub fn verify_snapshot(&self, snapshot_id: &str) -> Result<SnapshotManifest, CsiError> {
        let snap_dir = self.snapshot_dir(snapshot_id)?;
        let manifest_path = snap_dir.join("manifest.json");
        if !manifest_path.exists() {
            return Err(CsiError::SnapshotNotFound(snapshot_id.to_string()));
        }
        let raw = fs::read(&manifest_path)?;
        let manifest: SnapshotManifest =
            serde_json::from_slice(&raw).map_err(|e| CsiError::SnapshotCorrupted {
                snapshot_id: snapshot_id.to_string(),
                detail: format!("invalid manifest JSON: {e}"),
            })?;

        let expected_root = compute_manifest_root_hash(&manifest.entries);
        if manifest.root_sha256 != expected_root {
            return Err(CsiError::SnapshotCorrupted {
                snapshot_id: snapshot_id.to_string(),
                detail: format!(
                    "root sha256 mismatch: manifest={} computed={}",
                    manifest.root_sha256, expected_root
                ),
            });
        }

        let data_dir = snap_dir.join("data");
        for entry in &manifest.entries {
            let rel = Path::new(&entry.path);
            if rel.is_absolute()
                || rel
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(CsiError::SnapshotCorrupted {
                    snapshot_id: snapshot_id.to_string(),
                    detail: format!("unsafe path in manifest: {}", entry.path),
                });
            }
            let target = data_dir.join(rel);
            match entry.kind.as_str() {
                "file" => {
                    let meta =
                        fs::symlink_metadata(&target).map_err(|e| CsiError::SnapshotCorrupted {
                            snapshot_id: snapshot_id.to_string(),
                            detail: format!("missing file '{}': {e}", entry.path),
                        })?;
                    if !meta.is_file() || meta.len() != entry.size_bytes {
                        return Err(CsiError::SnapshotCorrupted {
                            snapshot_id: snapshot_id.to_string(),
                            detail: format!(
                                "size mismatch for '{}': expected {}, got {}",
                                entry.path,
                                entry.size_bytes,
                                meta.len()
                            ),
                        });
                    }
                    let actual_hash = sha256_file(&target)?;
                    if entry.sha256.as_deref() != Some(actual_hash.as_str()) {
                        return Err(CsiError::SnapshotCorrupted {
                            snapshot_id: snapshot_id.to_string(),
                            detail: format!(
                                "sha256 mismatch for '{}': expected {:?}, got {}",
                                entry.path, entry.sha256, actual_hash
                            ),
                        });
                    }
                }
                "dir" => {
                    if !target.is_dir() {
                        return Err(CsiError::SnapshotCorrupted {
                            snapshot_id: snapshot_id.to_string(),
                            detail: format!("missing directory '{}'", entry.path),
                        });
                    }
                }
                "symlink" => {
                    let link = fs::read_link(&target).map_err(|e| CsiError::SnapshotCorrupted {
                        snapshot_id: snapshot_id.to_string(),
                        detail: format!("missing symlink '{}': {e}", entry.path),
                    })?;
                    if entry.symlink_target.as_deref() != link.to_str() {
                        return Err(CsiError::SnapshotCorrupted {
                            snapshot_id: snapshot_id.to_string(),
                            detail: format!("symlink target mismatch for '{}'", entry.path),
                        });
                    }
                }
                other => {
                    return Err(CsiError::SnapshotCorrupted {
                        snapshot_id: snapshot_id.to_string(),
                        detail: format!("unknown entry kind '{other}'"),
                    });
                }
            }
        }
        Ok(manifest)
    }

    /// Verifies `snapshot_id` and restores its data tree atomically into `volumes/<target_volume_id>`.
    pub fn restore_volume_from_snapshot(
        &self,
        snapshot_id: &str,
        target_volume_id: &str,
    ) -> Result<PathBuf, CsiError> {
        let _manifest = self.verify_snapshot(snapshot_id)?;
        let snap_data = self.snapshot_dir(snapshot_id)?.join("data");
        let target_dir = self.backing_dir(target_volume_id)?;

        let seq = SNAPSHOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = self.root_dir.join("volumes").join(format!(
            ".tmp-restore-{target_volume_id}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&stage_dir)?;

        let res = (|| -> Result<PathBuf, CsiError> {
            let mut entries = Vec::new();
            let mut total_bytes = 0u64;
            let mut file_count = 0u64;
            let mut used_reflink = false;
            let mut used_copy = false;
            copy_tree_for_snapshot(
                &snap_data,
                &stage_dir,
                Path::new(""),
                &mut entries,
                &mut total_bytes,
                &mut file_count,
                &mut used_reflink,
                &mut used_copy,
            )?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o777));
            }
            if target_dir.exists() {
                fs::remove_dir_all(&target_dir)?;
            }
            fs::rename(&stage_dir, &target_dir)?;
            Ok(target_dir)
        })();

        if res.is_err() {
            let _ = fs::remove_dir_all(&stage_dir);
        }
        res
    }

    /// Removes a snapshot directory from local storage.
    pub fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), CsiError> {
        let dir = self.snapshot_dir(snapshot_id)?;
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        Ok(())
    }
}

impl CsiDriver for LocalPathCsiDriver {
    fn name(&self) -> &str {
        LOCAL_PATH_CSI_DRIVER
    }

    fn node_stage_volume<'a>(&'a self, req: NodeStageRequest) -> CsiFuture<'a> {
        Box::pin(async move {
            let backing = self.backing_dir(&req.volume_id)?;
            fs::create_dir_all(&backing)?;
            if let Some(parent) = req.staging_target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            link_or_bind_dir(&backing, &req.staging_target_path, req.read_only)?;
            let mut staged = self.staged.lock().await;
            staged.insert(req.volume_id, req.staging_target_path);
            Ok(())
        })
    }

    fn node_publish_volume<'a>(&'a self, req: NodePublishRequest) -> CsiFuture<'a> {
        Box::pin(async move {
            validate_csi_id(&req.volume_id)?;
            let staged_path = {
                let staged = self.staged.lock().await;
                staged
                    .get(&req.volume_id)
                    .cloned()
                    .ok_or_else(|| CsiError::NotStaged(req.volume_id.clone()))?
            };
            let source = if req.staging_target_path.exists() {
                &req.staging_target_path
            } else {
                &staged_path
            };
            if let Some(parent) = req.target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            link_or_bind_dir(source, &req.target_path, req.read_only)?;
            Ok(())
        })
    }

    fn node_unpublish_volume<'a>(&'a self, req: NodeUnpublishRequest) -> CsiFuture<'a> {
        Box::pin(async move {
            validate_csi_id(&req.volume_id)?;
            unlink_or_unmount_dir(&req.target_path)?;
            Ok(())
        })
    }

    fn node_unstage_volume<'a>(&'a self, req: NodeUnstageRequest) -> CsiFuture<'a> {
        Box::pin(async move {
            validate_csi_id(&req.volume_id)?;
            unlink_or_unmount_dir(&req.staging_target_path)?;
            let mut staged = self.staged.lock().await;
            staged.remove(&req.volume_id);
            Ok(())
        })
    }
}

struct VolumeManagerState {
    drivers: HashMap<String, Arc<dyn CsiDriver>>,
    pvs: HashMap<String, PersistentVolume>,
    pvcs: HashMap<String, PersistentVolumeClaim>,
    /// volume_handle -> set of pod_uids currently publishing this volume
    active_mounts: HashMap<String, HashSet<String>>,
}

/// Coordinates PV/PVC binding and CSI NodeStage/NodePublish/NodeUnpublish/NodeUnstage lifecycle.
pub struct VolumeManager {
    base_dir: PathBuf,
    state: Mutex<VolumeManagerState>,
}

impl VolumeManager {
    pub fn new(base_dir: PathBuf) -> Result<Self, CsiError> {
        fs::create_dir_all(base_dir.join("staging"))?;
        fs::create_dir_all(base_dir.join("pods"))?;
        Ok(Self {
            base_dir,
            state: Mutex::new(VolumeManagerState {
                drivers: HashMap::new(),
                pvs: HashMap::new(),
                pvcs: HashMap::new(),
                active_mounts: HashMap::new(),
            }),
        })
    }

    pub async fn register_driver(&self, driver: Arc<dyn CsiDriver>) {
        let mut st = self.state.lock().await;
        st.drivers.insert(driver.name().to_string(), driver);
    }

    pub async fn register_pv(&self, pv: PersistentVolume) {
        let mut st = self.state.lock().await;
        st.pvs.insert(pv.name.clone(), pv);
    }

    pub async fn bind_pvc(
        &self,
        mut pvc: PersistentVolumeClaim,
    ) -> Result<(PersistentVolume, PersistentVolumeClaim), CsiError> {
        let mut st = self.state.lock().await;
        let pvc_key = pvc.key();

        let matched_name = st
            .pvs
            .values()
            .filter(|pv| {
                pv.phase == VolumePhase::Available
                    && pv.storage_class == pvc.storage_class
                    && pv.capacity_bytes >= pvc.requested_bytes
                    && pvc.access_modes.iter().all(|m| pv.access_modes.contains(m))
            })
            .min_by_key(|pv| pv.capacity_bytes)
            .map(|pv| pv.name.clone())
            .ok_or_else(|| CsiError::NoMatchingVolume(pvc_key.clone()))?;

        let pv = st.pvs.get_mut(&matched_name).expect("matched pv exists");
        pv.phase = VolumePhase::Bound;
        pv.claim_ref = Some(pvc_key.clone());
        let bound_pv = pv.clone();

        pvc.volume_name = Some(matched_name);
        pvc.phase = VolumePhase::Bound;
        st.pvcs.insert(pvc_key, pvc.clone());

        Ok((bound_pv, pvc))
    }

    pub async fn mount_pvc_for_pod(
        &self,
        pod_uid: &str,
        namespace: &str,
        claim_name: &str,
        read_only: bool,
    ) -> Result<PathBuf, CsiError> {
        validate_csi_id(pod_uid)?;
        validate_csi_id(claim_name)?;
        let pvc_key = format!("{namespace}/{claim_name}");

        let (driver, pv, access_mode, needs_stage) = {
            let st = self.state.lock().await;
            let pvc = st
                .pvcs
                .get(&pvc_key)
                .ok_or_else(|| CsiError::ClaimNotFound(pvc_key.clone()))?;
            let pv_name = pvc
                .volume_name
                .as_ref()
                .ok_or_else(|| CsiError::ClaimNotBound(pvc_key.clone()))?;
            let pv = st
                .pvs
                .get(pv_name)
                .ok_or_else(|| CsiError::VolumeNotFound(pv_name.clone()))?
                .clone();
            let driver = st
                .drivers
                .get(&pv.csi_driver)
                .cloned()
                .ok_or_else(|| CsiError::DriverNotFound(pv.csi_driver.clone()))?;
            let access_mode = pvc
                .access_modes
                .first()
                .copied()
                .unwrap_or(AccessMode::ReadWriteOnce);
            let needs_stage = st
                .active_mounts
                .get(&pv.volume_handle)
                .is_none_or(HashSet::is_empty);
            (driver, pv, access_mode, needs_stage)
        };

        let staging_path = self.staging_path(&pv.csi_driver, &pv.volume_handle);
        let target_path = self.pod_target_path(pod_uid, &pv.volume_handle);

        if needs_stage {
            driver
                .node_stage_volume(NodeStageRequest {
                    volume_id: pv.volume_handle.clone(),
                    staging_target_path: staging_path.clone(),
                    access_mode,
                    volume_context: pv.volume_attributes.clone(),
                    read_only,
                })
                .await?;
        }

        driver
            .node_publish_volume(NodePublishRequest {
                volume_id: pv.volume_handle.clone(),
                staging_target_path: staging_path,
                target_path: target_path.clone(),
                access_mode,
                read_only,
                volume_context: pv.volume_attributes.clone(),
            })
            .await?;

        let mut st = self.state.lock().await;
        st.active_mounts
            .entry(pv.volume_handle)
            .or_default()
            .insert(pod_uid.to_string());

        Ok(target_path)
    }

    pub async fn unmount_pvc_for_pod(
        &self,
        pod_uid: &str,
        namespace: &str,
        claim_name: &str,
    ) -> Result<(), CsiError> {
        validate_csi_id(pod_uid)?;
        validate_csi_id(claim_name)?;
        let pvc_key = format!("{namespace}/{claim_name}");

        let (driver, pv) = {
            let st = self.state.lock().await;
            let pvc = st
                .pvcs
                .get(&pvc_key)
                .ok_or_else(|| CsiError::ClaimNotFound(pvc_key.clone()))?;
            let pv_name = pvc
                .volume_name
                .as_ref()
                .ok_or_else(|| CsiError::ClaimNotBound(pvc_key.clone()))?;
            let pv = st
                .pvs
                .get(pv_name)
                .ok_or_else(|| CsiError::VolumeNotFound(pv_name.clone()))?
                .clone();
            let driver = st
                .drivers
                .get(&pv.csi_driver)
                .cloned()
                .ok_or_else(|| CsiError::DriverNotFound(pv.csi_driver.clone()))?;
            (driver, pv)
        };

        let target_path = self.pod_target_path(pod_uid, &pv.volume_handle);
        driver
            .node_unpublish_volume(NodeUnpublishRequest {
                volume_id: pv.volume_handle.clone(),
                target_path,
            })
            .await?;

        let should_unstage = {
            let mut st = self.state.lock().await;
            if let Some(pods) = st.active_mounts.get_mut(&pv.volume_handle) {
                pods.remove(pod_uid);
                if pods.is_empty() {
                    st.active_mounts.remove(&pv.volume_handle);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };

        if should_unstage {
            let staging_path = self.staging_path(&pv.csi_driver, &pv.volume_handle);
            driver
                .node_unstage_volume(NodeUnstageRequest {
                    volume_id: pv.volume_handle,
                    staging_target_path: staging_path,
                })
                .await?;
        }

        Ok(())
    }

    pub async fn get_pvc(&self, namespace: &str, name: &str) -> Option<PersistentVolumeClaim> {
        let st = self.state.lock().await;
        st.pvcs.get(&format!("{namespace}/{name}")).cloned()
    }

    pub async fn get_pv(&self, name: &str) -> Option<PersistentVolume> {
        let st = self.state.lock().await;
        st.pvs.get(name).cloned()
    }

    fn staging_path(&self, driver: &str, volume_handle: &str) -> PathBuf {
        self.base_dir
            .join("staging")
            .join(sanitize_segment(driver))
            .join(sanitize_segment(volume_handle))
    }

    fn pod_target_path(&self, pod_uid: &str, volume_handle: &str) -> PathBuf {
        self.base_dir
            .join("pods")
            .join(sanitize_segment(pod_uid))
            .join(sanitize_segment(volume_handle))
    }
}

fn validate_csi_id(id: &str) -> Result<(), CsiError> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains('/')
        || id.contains('\\')
        || id.contains('\0')
    {
        return Err(CsiError::InvalidPath(id.to_string()));
    }
    Ok(())
}

fn sanitize_segment(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn link_or_bind_dir(src: &Path, dst: &Path, read_only: bool) -> Result<(), CsiError> {
    if dst.symlink_metadata().is_ok() {
        unlink_or_unmount_dir(dst)?;
    }

    #[cfg(target_os = "linux")]
    {
        if try_bind_mount(src, dst, read_only) {
            return Ok(());
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = read_only;
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dst)?;
        Ok(())
    }
}

fn unlink_or_unmount_dir(dst: &Path) -> Result<(), CsiError> {
    let Ok(meta) = fs::symlink_metadata(dst) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        fs::remove_file(dst)?;
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        if let Ok(target) = CString::new(dst.as_os_str().as_encoded_bytes()) {
            unsafe {
                let _ = libc::umount2(target.as_ptr(), libc::MNT_DETACH);
            }
        }
    }

    if meta.is_dir() {
        let _ = fs::remove_dir(dst);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn try_bind_mount(src: &Path, dst: &Path, read_only: bool) -> bool {
    use std::ffi::CString;
    if fs::create_dir_all(dst).is_err() {
        return false;
    }
    let Ok(c_src) = CString::new(src.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    let Ok(c_dst) = CString::new(dst.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        let _ = fs::remove_dir(dst);
        return false;
    }
    if read_only {
        unsafe {
            let _ = libc::mount(
                c_src.as_ptr(),
                c_dst.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                std::ptr::null(),
            );
        }
    }
    true
}

fn dir_size_bytes(dir: &Path) -> std::io::Result<u64> {
    let mut total = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&entry.path())?);
        }
    }
    Ok(total)
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn compute_manifest_root_hash(entries: &[SnapshotFileEntry]) -> String {
    let mut hasher = Sha256::new();
    for e in entries {
        hasher.update(e.path.as_bytes());
        hasher.update(b"|");
        hasher.update(e.kind.as_bytes());
        hasher.update(b"|");
        hasher.update(e.size_bytes.to_string().as_bytes());
        hasher.update(b"|");
        if let Some(ref h) = e.sha256 {
            hasher.update(h.as_bytes());
        }
        if let Some(ref t) = e.symlink_target {
            hasher.update(b"->");
            hasher.update(t.as_bytes());
        }
        hasher.update(b"\n");
    }
    hex_lower(&hasher.finalize())
}

#[cfg(target_os = "linux")]
fn try_reflink_file(src: &Path, dst: &Path) -> bool {
    use std::os::unix::io::AsRawFd;
    // Linux FICLONE ioctl number (_IOW(0x94, 9, int)).
    const FICLONE: libc::c_ulong = 0x4004_9409;
    let Ok(src_file) = fs::File::open(src) else {
        return false;
    };
    let Ok(dst_file) = fs::File::create(dst) else {
        return false;
    };
    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE as _, src_file.as_raw_fd()) };
    if rc == 0 {
        if let Ok(meta) = src_file.metadata() {
            let _ = dst_file.set_permissions(meta.permissions());
        }
        true
    } else {
        drop(dst_file);
        let _ = fs::remove_file(dst);
        false
    }
}

#[cfg(not(target_os = "linux"))]
fn try_reflink_file(_src: &Path, _dst: &Path) -> bool {
    false
}

#[allow(clippy::too_many_arguments)]
fn copy_tree_for_snapshot(
    src_root: &Path,
    dst_root: &Path,
    rel: &Path,
    entries: &mut Vec<SnapshotFileEntry>,
    total_bytes: &mut u64,
    file_count: &mut u64,
    used_reflink: &mut bool,
    used_copy: &mut bool,
) -> std::io::Result<()> {
    let cur_src = if rel.as_os_str().is_empty() {
        src_root.to_path_buf()
    } else {
        src_root.join(rel)
    };
    let mut dir_entries: Vec<_> = fs::read_dir(&cur_src)?.collect::<Result<Vec<_>, _>>()?;
    dir_entries.sort_by_key(|e| e.file_name());

    for de in dir_entries {
        let name = de.file_name();
        let child_rel = if rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel.join(&name)
        };
        let child_src = src_root.join(&child_rel);
        let child_dst = dst_root.join(&child_rel);
        let meta = fs::symlink_metadata(&child_src)?;
        let rel_str = child_rel.to_string_lossy().replace('\\', "/");

        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode() & 0o7777)
        };
        #[cfg(not(unix))]
        let mode = None;

        if meta.file_type().is_symlink() {
            let target = fs::read_link(&child_src)?;
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&target, &child_dst)?;
            }
            entries.push(SnapshotFileEntry {
                path: rel_str,
                kind: "symlink".to_string(),
                size_bytes: 0,
                sha256: None,
                mode,
                symlink_target: Some(target.to_string_lossy().into_owned()),
            });
        } else if meta.is_dir() {
            fs::create_dir_all(&child_dst)?;
            let _ = fs::set_permissions(&child_dst, meta.permissions());
            entries.push(SnapshotFileEntry {
                path: rel_str,
                kind: "dir".to_string(),
                size_bytes: 0,
                sha256: None,
                mode,
                symlink_target: None,
            });
            copy_tree_for_snapshot(
                src_root,
                dst_root,
                &child_rel,
                entries,
                total_bytes,
                file_count,
                used_reflink,
                used_copy,
            )?;
        } else if meta.is_file() {
            if try_reflink_file(&child_src, &child_dst) {
                *used_reflink = true;
            } else {
                fs::copy(&child_src, &child_dst)?;
                let _ = fs::set_permissions(&child_dst, meta.permissions());
                *used_copy = true;
            }
            let size = meta.len();
            let digest = sha256_file(&child_dst)?;
            *total_bytes = total_bytes.saturating_add(size);
            *file_count = file_count.saturating_add(1);
            entries.push(SnapshotFileEntry {
                path: rel_str,
                kind: "file".to_string(),
                size_bytes: size,
                sha256: Some(digest),
                mode,
                symlink_target: None,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn csi_local_path_full_bind_mount_persist_unmount_lifecycle() {
        let tmp = tempdir().unwrap();
        let driver = Arc::new(LocalPathCsiDriver::new(tmp.path().join("csi-store")).unwrap());
        let mgr = VolumeManager::new(tmp.path().join("vol-mgr")).unwrap();
        mgr.register_driver(driver).await;

        mgr.register_pv(PersistentVolume {
            name: "pv-data-1".to_string(),
            capacity_bytes: 1024 * 1024 * 1024,
            access_modes: vec![AccessMode::ReadWriteOnce, AccessMode::ReadWriteMany],
            reclaim_policy: ReclaimPolicy::Retain,
            storage_class: "local-path".to_string(),
            csi_driver: LOCAL_PATH_CSI_DRIVER.to_string(),
            volume_handle: "vol-001".to_string(),
            volume_attributes: BTreeMap::new(),
            phase: VolumePhase::Available,
            claim_ref: None,
        })
        .await;

        let (bound_pv, bound_pvc) = mgr
            .bind_pvc(PersistentVolumeClaim {
                namespace: "default".to_string(),
                name: "pg-data".to_string(),
                requested_bytes: 512 * 1024 * 1024,
                access_modes: vec![AccessMode::ReadWriteOnce],
                storage_class: "local-path".to_string(),
                volume_name: None,
                phase: VolumePhase::Available,
            })
            .await
            .unwrap();

        assert_eq!(bound_pv.phase, VolumePhase::Bound);
        assert_eq!(bound_pvc.volume_name.as_deref(), Some("pv-data-1"));

        // Mount into pod-a and write persistent data.
        let path_a = mgr
            .mount_pvc_for_pod("pod-a", "default", "pg-data", false)
            .await
            .unwrap();
        fs::write(path_a.join("wal.log"), b"committed-tx-42").unwrap();

        // Mount into pod-b while pod-a is still mounted (shared stage).
        let path_b = mgr
            .mount_pvc_for_pod("pod-b", "default", "pg-data", true)
            .await
            .unwrap();
        assert_eq!(
            fs::read(path_b.join("wal.log")).unwrap(),
            b"committed-tx-42"
        );

        // Unmount pod-a; volume remains staged for pod-b.
        mgr.unmount_pvc_for_pod("pod-a", "default", "pg-data")
            .await
            .unwrap();
        assert!(path_a.symlink_metadata().is_err());
        assert_eq!(
            fs::read(path_b.join("wal.log")).unwrap(),
            b"committed-tx-42"
        );

        // Unmount pod-b; volume is unstaged.
        mgr.unmount_pvc_for_pod("pod-b", "default", "pg-data")
            .await
            .unwrap();
        assert!(path_b.symlink_metadata().is_err());

        // Remount into pod-c and verify data survived unpublish + unstage.
        let path_c = mgr
            .mount_pvc_for_pod("pod-c", "default", "pg-data", false)
            .await
            .unwrap();
        assert_eq!(
            fs::read(path_c.join("wal.log")).unwrap(),
            b"committed-tx-42"
        );

        mgr.unmount_pvc_for_pod("pod-c", "default", "pg-data")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn pvc_binding_rejects_insufficient_capacity_or_mismatched_class() {
        let tmp = tempdir().unwrap();
        let mgr = VolumeManager::new(tmp.path().join("vol-mgr")).unwrap();
        mgr.register_pv(PersistentVolume {
            name: "pv-small".to_string(),
            capacity_bytes: 100,
            access_modes: vec![AccessMode::ReadWriteOnce],
            reclaim_policy: ReclaimPolicy::Delete,
            storage_class: "fast".to_string(),
            csi_driver: LOCAL_PATH_CSI_DRIVER.to_string(),
            volume_handle: "vol-small".to_string(),
            volume_attributes: BTreeMap::new(),
            phase: VolumePhase::Available,
            claim_ref: None,
        })
        .await;

        let err = mgr
            .bind_pvc(PersistentVolumeClaim {
                namespace: "default".to_string(),
                name: "too-big".to_string(),
                requested_bytes: 200,
                access_modes: vec![AccessMode::ReadWriteOnce],
                storage_class: "fast".to_string(),
                volume_name: None,
                phase: VolumePhase::Available,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, CsiError::NoMatchingVolume(_)));
    }

    #[test]
    fn local_path_snapshot_create_verify_mutate_restore_and_delete() {
        let tmp = tempdir().unwrap();
        let driver = LocalPathCsiDriver::new(tmp.path().join("csi-root")).unwrap();

        let vol_dir = driver.provision_volume("pvc-src-1").unwrap();
        fs::create_dir_all(vol_dir.join("nested")).unwrap();
        fs::write(vol_dir.join("data.txt"), b"original-payload-v1").unwrap();
        fs::write(vol_dir.join("nested/state.bin"), [7u8; 4096]).unwrap();

        let manifest = driver.create_snapshot("pvc-src-1", "snap-001").unwrap();
        assert_eq!(manifest.file_count, 2);
        assert_eq!(manifest.total_bytes, 19 + 4096);
        assert!(!manifest.root_sha256.is_empty());

        // Verify manifest succeeds before and after live volume mutation.
        driver.verify_snapshot("snap-001").unwrap();
        fs::write(vol_dir.join("data.txt"), b"MUTATED-v2-after-snapshot").unwrap();
        fs::remove_file(vol_dir.join("nested/state.bin")).unwrap();

        // Restore into a brand-new volume and confirm original bytes are intact.
        let restored_dir = driver
            .restore_volume_from_snapshot("snap-001", "pvc-restored-1")
            .unwrap();
        assert_eq!(
            fs::read(restored_dir.join("data.txt")).unwrap(),
            b"original-payload-v1"
        );
        assert_eq!(
            fs::read(restored_dir.join("nested/state.bin")).unwrap(),
            vec![7u8; 4096]
        );

        // Corrupt a snapshot file and confirm verify_snapshot detects it.
        let snap_file = driver
            .snapshot_dir("snap-001")
            .unwrap()
            .join("data/data.txt");
        fs::write(&snap_file, b"tampered-payload-xx").unwrap();
        let err = driver.verify_snapshot("snap-001").unwrap_err();
        assert!(matches!(err, CsiError::SnapshotCorrupted { .. }));

        // Clean deletion removes the snapshot directory.
        driver.delete_snapshot("snap-001").unwrap();
        assert!(!driver.snapshot_dir("snap-001").unwrap().exists());
    }

    #[test]
    fn csi_metrics_render_prometheus_format() {
        let metrics = CsiMetrics::new();
        metrics.set_gauges(3, 3 * 1024 * 1024 * 1024, 2);
        metrics.record_operation("provision", true, Duration::from_millis(5));
        metrics.record_operation("snapshot_create", false, Duration::from_millis(2));

        let mut out = String::new();
        metrics.render_prometheus(&mut out);
        assert!(out.contains("tachyk_csi_volumes_total 3"));
        assert!(out.contains("tachyk_csi_volume_bytes 3221225472"));
        assert!(out.contains("tachyk_csi_snapshots_total 2"));
        assert!(
            out.contains("tachyk_csi_operations_total{operation=\"provision\",result=\"ok\"} 1")
        );
        assert!(out.contains("tachyk_csi_operation_errors_total{operation=\"snapshot_create\"} 1"));
    }
}
