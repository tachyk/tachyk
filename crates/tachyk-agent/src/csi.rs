use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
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

/// Local-path CSI driver for single-node, edge, and integration testing workloads.
pub struct LocalPathCsiDriver {
    root_dir: PathBuf,
    staged: Mutex<HashMap<String, PathBuf>>,
}

impl LocalPathCsiDriver {
    pub fn new(root_dir: PathBuf) -> Result<Self, CsiError> {
        fs::create_dir_all(root_dir.join("volumes"))?;
        Ok(Self {
            root_dir,
            staged: Mutex::new(HashMap::new()),
        })
    }

    pub fn backing_dir(&self, volume_id: &str) -> Result<PathBuf, CsiError> {
        validate_csi_id(volume_id)?;
        Ok(self.root_dir.join("volumes").join(volume_id))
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
}
