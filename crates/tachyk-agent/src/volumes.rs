use crate::env::{PodDownwardContext, resolve_field_ref, resolve_resource_field_ref};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

static ATOMIC_GEN: AtomicU64 = AtomicU64::new(1);
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VolumeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid volume name: {0}")]
    InvalidVolumeName(String),
    #[error("path traversal rejected: {0}")]
    PathTraversal(String),
    #[error("invalid hostPath '{path}': {reason}")]
    InvalidHostPath { path: String, reason: String },
    #[error("volume '{name}' exceeds size limit ({used} > {limit} bytes)")]
    SizeLimitExceeded { name: String, used: u64, limit: u64 },
    #[error("missing required key '{key}' in volume '{volume}'")]
    MissingKey { volume: String, key: String },
    #[error("CSI volume '{0}' must be mounted through VolumeManager")]
    CsiRequiresManager(String),
    #[error("downward API error in volume '{volume}': {reason}")]
    DownwardApi { volume: String, reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum EmptyDirMedium {
    #[default]
    Default,
    Memory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HostPathType {
    #[default]
    Unset,
    DirectoryOrCreate,
    Directory,
    FileOrCreate,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyToPath {
    pub key: String,
    pub path: String,
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceFieldRef {
    pub container_name: Option<String>,
    pub resource: String,
    pub divisor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownwardApiVolumeFile {
    pub path: String,
    pub field_ref: Option<String>,
    pub resource_field_ref: Option<ResourceFieldRef>,
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownwardApiVolumeSource {
    pub items: Vec<DownwardApiVolumeFile>,
    pub default_mode: u32,
    pub context: PodDownwardContext,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VolumeProjection {
    ConfigMap {
        name: String,
        items: Vec<KeyToPath>,
        optional: bool,
        data: BTreeMap<String, String>,
    },
    Secret {
        name: String,
        items: Vec<KeyToPath>,
        optional: bool,
        data: BTreeMap<String, Vec<u8>>,
    },
    DownwardApi {
        items: Vec<DownwardApiVolumeFile>,
        context: PodDownwardContext,
    },
    ServiceAccountToken {
        audience: Option<String>,
        expiration_seconds: Option<u64>,
        path: String,
        token: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedVolumeSource {
    pub sources: Vec<VolumeProjection>,
    pub default_mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VolumeSource {
    EmptyDir {
        medium: EmptyDirMedium,
        size_limit_bytes: Option<u64>,
    },
    ConfigMap {
        name: String,
        items: Vec<KeyToPath>,
        default_mode: u32,
        optional: bool,
        data: BTreeMap<String, String>,
    },
    Secret {
        secret_name: String,
        items: Vec<KeyToPath>,
        default_mode: u32,
        optional: bool,
        data: BTreeMap<String, Vec<u8>>,
    },
    HostPath {
        path: PathBuf,
        path_type: HostPathType,
    },
    PersistentVolumeClaim {
        claim_name: String,
        read_only: bool,
    },
    DownwardApi(DownwardApiVolumeSource),
    Projected(ProjectedVolumeSource),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSpec {
    pub name: String,
    pub source: VolumeSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMount {
    pub name: String,
    pub mount_path: PathBuf,
    pub sub_path: Option<String>,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedVolume {
    pub name: String,
    pub host_path: PathBuf,
    pub mount_path: PathBuf,
    pub read_only: bool,
    pub is_tmpfs: bool,
    pub size_limit_bytes: Option<u64>,
}

pub struct VolumeMounter {
    base_dir: PathBuf,
    allowed_host_prefixes: Vec<PathBuf>,
}

impl VolumeMounter {
    pub fn new(base_dir: PathBuf) -> Self {
        Self {
            base_dir,
            allowed_host_prefixes: Vec::new(),
        }
    }

    pub fn with_allowed_host_prefixes(mut self, prefixes: Vec<PathBuf>) -> Self {
        self.allowed_host_prefixes = prefixes;
        self
    }

    pub fn pod_volumes_dir(&self, pod_uid: &str) -> Result<PathBuf, VolumeError> {
        validate_name(pod_uid)?;
        Ok(self.base_dir.join(pod_uid).join("volumes"))
    }

    pub fn prepare_volume(
        &self,
        pod_uid: &str,
        spec: &VolumeSpec,
        mount: &VolumeMount,
    ) -> Result<PreparedVolume, VolumeError> {
        validate_name(pod_uid)?;
        validate_name(&spec.name)?;
        if let Some(sub) = &mount.sub_path {
            validate_relative_subpath(sub)?;
        }

        let pod_root = self.pod_volumes_dir(pod_uid)?;
        let (mut host_path, is_tmpfs, size_limit_bytes, forced_ro) = match &spec.source {
            VolumeSource::EmptyDir {
                medium,
                size_limit_bytes,
            } => {
                let dir = pod_root.join("empty-dir").join(&spec.name);
                fs::create_dir_all(&dir)?;
                let tmpfs = if *medium == EmptyDirMedium::Memory {
                    try_mount_tmpfs(&dir, *size_limit_bytes)
                } else {
                    false
                };
                set_dir_mode(&dir, 0o755)?;
                (dir, tmpfs, *size_limit_bytes, false)
            }
            VolumeSource::ConfigMap {
                items,
                default_mode,
                optional,
                data,
                ..
            } => {
                let dir = pod_root.join("configmap").join(&spec.name);
                fs::create_dir_all(&dir)?;
                set_dir_mode(&dir, 0o755)?;
                let mode = normalize_configmap_mode(*default_mode);
                project_configmap(&spec.name, &dir, items, mode, *optional, data)?;
                (dir, false, None, true)
            }
            VolumeSource::Secret {
                items,
                default_mode,
                optional,
                data,
                ..
            } => {
                let dir = pod_root.join("secret").join(&spec.name);
                fs::create_dir_all(&dir)?;
                set_dir_mode(&dir, 0o700)?;
                let tmpfs = try_mount_tmpfs(&dir, Some(16 * 1024 * 1024));
                set_dir_mode(&dir, 0o700)?;
                let mode = normalize_secret_mode(*default_mode);
                project_secret(&spec.name, &dir, items, mode, *optional, data)?;
                (dir, tmpfs, None, true)
            }
            VolumeSource::HostPath { path, path_type } => {
                let validated = self.validate_host_path(path, *path_type)?;
                (validated, false, None, false)
            }
            VolumeSource::PersistentVolumeClaim { claim_name, .. } => {
                return Err(VolumeError::CsiRequiresManager(claim_name.clone()));
            }
            VolumeSource::DownwardApi(src) => {
                let dir = pod_root.join("downward-api").join(&spec.name);
                fs::create_dir_all(&dir)?;
                set_dir_mode(&dir, 0o755)?;
                let default_mode = normalize_configmap_mode(src.default_mode);
                let mut files: BTreeMap<String, (Vec<u8>, u32)> = BTreeMap::new();
                collect_downward_api_files(
                    &spec.name,
                    &src.items,
                    &src.context,
                    default_mode,
                    &mut files,
                )?;
                write_atomic_projected_tree(&dir, &files)?;
                (dir, false, None, true)
            }
            VolumeSource::Projected(proj) => {
                let dir = pod_root.join("projected").join(&spec.name);
                fs::create_dir_all(&dir)?;
                set_dir_mode(&dir, 0o755)?;
                let default_mode = normalize_configmap_mode(proj.default_mode);
                let mut files: BTreeMap<String, (Vec<u8>, u32)> = BTreeMap::new();
                collect_projected_files(&spec.name, &proj.sources, default_mode, &mut files)?;
                let has_sensitive = proj.sources.iter().any(|s| {
                    matches!(
                        s,
                        VolumeProjection::Secret { .. }
                            | VolumeProjection::ServiceAccountToken { .. }
                    )
                });
                let tmpfs = if has_sensitive {
                    let mounted = try_mount_tmpfs(&dir, Some(16 * 1024 * 1024));
                    set_dir_mode(&dir, 0o755)?;
                    mounted
                } else {
                    false
                };
                write_atomic_projected_tree(&dir, &files)?;
                (dir, tmpfs, None, true)
            }
        };

        if let Some(sub) = &mount.sub_path {
            host_path = resolve_safe_subpath(&host_path, sub)?;
        }

        if let Some(limit) = size_limit_bytes {
            let used = dir_size_bytes(&host_path)?;
            if used > limit {
                return Err(VolumeError::SizeLimitExceeded {
                    name: spec.name.clone(),
                    used,
                    limit,
                });
            }
        }

        Ok(PreparedVolume {
            name: spec.name.clone(),
            host_path,
            mount_path: mount.mount_path.clone(),
            read_only: mount.read_only || forced_ro,
            is_tmpfs,
            size_limit_bytes,
        })
    }

    pub fn check_size_limit(&self, prepared: &PreparedVolume) -> Result<u64, VolumeError> {
        let used = dir_size_bytes(&prepared.host_path)?;
        if let Some(limit) = prepared.size_limit_bytes
            && used > limit
        {
            return Err(VolumeError::SizeLimitExceeded {
                name: prepared.name.clone(),
                used,
                limit,
            });
        }
        Ok(used)
    }

    pub fn cleanup_pod_volumes(&self, pod_uid: &str) -> Result<(), VolumeError> {
        let pod_root = self.pod_volumes_dir(pod_uid)?;
        if !pod_root.exists() {
            return Ok(());
        }
        for sub in ["empty-dir", "secret"] {
            let parent = pod_root.join(sub);
            if let Ok(entries) = fs::read_dir(&parent) {
                for entry in entries.flatten() {
                    try_unmount_tmpfs(&entry.path());
                }
            }
        }
        fs::remove_dir_all(&pod_root)?;
        Ok(())
    }

    fn validate_host_path(
        &self,
        path: &Path,
        path_type: HostPathType,
    ) -> Result<PathBuf, VolumeError> {
        if !path.is_absolute() {
            return Err(VolumeError::InvalidHostPath {
                path: path.display().to_string(),
                reason: "hostPath must be absolute".to_string(),
            });
        }
        for comp in path.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(VolumeError::PathTraversal(path.display().to_string()));
            }
        }

        if !self.allowed_host_prefixes.is_empty() {
            let check_target = if path.exists() {
                fs::canonicalize(path)?
            } else if let Some(parent) = path.parent()
                && parent.exists()
            {
                let canon_parent = fs::canonicalize(parent)?;
                match path.file_name() {
                    Some(name) => canon_parent.join(name),
                    None => canon_parent,
                }
            } else {
                path.to_path_buf()
            };

            let allowed = self.allowed_host_prefixes.iter().any(|prefix| {
                let canon_prefix = fs::canonicalize(prefix).unwrap_or_else(|_| prefix.clone());
                check_target.starts_with(&canon_prefix)
            });
            if !allowed {
                return Err(VolumeError::InvalidHostPath {
                    path: path.display().to_string(),
                    reason: "hostPath is outside allowed prefixes".to_string(),
                });
            }
        }

        match path_type {
            HostPathType::Unset => Ok(path.to_path_buf()),
            HostPathType::Directory => {
                if !path.is_dir() {
                    return Err(VolumeError::InvalidHostPath {
                        path: path.display().to_string(),
                        reason: "expected existing directory".to_string(),
                    });
                }
                Ok(path.to_path_buf())
            }
            HostPathType::DirectoryOrCreate => {
                if path.exists() && !path.is_dir() {
                    return Err(VolumeError::InvalidHostPath {
                        path: path.display().to_string(),
                        reason: "path exists and is not a directory".to_string(),
                    });
                }
                fs::create_dir_all(path)?;
                Ok(path.to_path_buf())
            }
            HostPathType::File => {
                if !path.is_file() {
                    return Err(VolumeError::InvalidHostPath {
                        path: path.display().to_string(),
                        reason: "expected existing file".to_string(),
                    });
                }
                Ok(path.to_path_buf())
            }
            HostPathType::FileOrCreate => {
                if path.exists() && !path.is_file() {
                    return Err(VolumeError::InvalidHostPath {
                        path: path.display().to_string(),
                        reason: "path exists and is not a regular file".to_string(),
                    });
                }
                if !path.exists() {
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(false)
                        .open(path)?;
                }
                Ok(path.to_path_buf())
            }
        }
    }
}

fn validate_name(name: &str) -> Result<(), VolumeError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(VolumeError::InvalidVolumeName(name.to_string()));
    }
    Ok(())
}

fn validate_relative_subpath(rel: &str) -> Result<(), VolumeError> {
    let p = Path::new(rel);
    if rel.is_empty() || p.is_absolute() {
        return Err(VolumeError::PathTraversal(rel.to_string()));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(VolumeError::PathTraversal(rel.to_string()));
        }
    }
    Ok(())
}

fn normalize_configmap_mode(mode: u32) -> u32 {
    if mode == 0 { 0o644 } else { mode & 0o777 }
}

fn normalize_secret_mode(mode: u32) -> u32 {
    let restricted = if mode == 0 { 0o400 } else { mode & 0o440 };
    if restricted == 0 { 0o400 } else { restricted }
}

fn project_configmap(
    volume_name: &str,
    dir: &Path,
    items: &[KeyToPath],
    default_mode: u32,
    optional: bool,
    data: &BTreeMap<String, String>,
) -> Result<(), VolumeError> {
    if items.is_empty() {
        for (key, val) in data {
            validate_relative_subpath(key)?;
            write_projected_file(&dir.join(key), val.as_bytes(), default_mode)?;
        }
        return Ok(());
    }
    for item in items {
        validate_relative_subpath(&item.path)?;
        match data.get(&item.key) {
            Some(val) => {
                let mode = item
                    .mode
                    .map(normalize_configmap_mode)
                    .unwrap_or(default_mode);
                write_projected_file(&dir.join(&item.path), val.as_bytes(), mode)?;
            }
            None if optional => {}
            None => {
                return Err(VolumeError::MissingKey {
                    volume: volume_name.to_string(),
                    key: item.key.clone(),
                });
            }
        }
    }
    Ok(())
}

fn project_secret(
    volume_name: &str,
    dir: &Path,
    items: &[KeyToPath],
    default_mode: u32,
    optional: bool,
    data: &BTreeMap<String, Vec<u8>>,
) -> Result<(), VolumeError> {
    if items.is_empty() {
        for (key, val) in data {
            validate_relative_subpath(key)?;
            write_projected_file(&dir.join(key), val, default_mode)?;
        }
        return Ok(());
    }
    for item in items {
        validate_relative_subpath(&item.path)?;
        match data.get(&item.key) {
            Some(val) => {
                let mode = item.mode.map(normalize_secret_mode).unwrap_or(default_mode);
                write_projected_file(&dir.join(&item.path), val, mode)?;
            }
            None if optional => {}
            None => {
                return Err(VolumeError::MissingKey {
                    volume: volume_name.to_string(),
                    key: item.key.clone(),
                });
            }
        }
    }
    Ok(())
}

fn collect_downward_api_files(
    volume_name: &str,
    items: &[DownwardApiVolumeFile],
    ctx: &PodDownwardContext,
    default_mode: u32,
    out: &mut BTreeMap<String, (Vec<u8>, u32)>,
) -> Result<(), VolumeError> {
    for item in items {
        validate_relative_subpath(&item.path)?;
        let content = if let Some(field_path) = &item.field_ref {
            resolve_field_ref(field_path, ctx).map_err(|e| VolumeError::DownwardApi {
                volume: volume_name.to_string(),
                reason: e.to_string(),
            })?
        } else if let Some(rref) = &item.resource_field_ref {
            resolve_resource_field_ref(
                rref.container_name.as_deref(),
                &rref.resource,
                rref.divisor.as_deref(),
                ctx,
            )
            .map_err(|e| VolumeError::DownwardApi {
                volume: volume_name.to_string(),
                reason: e.to_string(),
            })?
        } else {
            return Err(VolumeError::DownwardApi {
                volume: volume_name.to_string(),
                reason: format!(
                    "item '{}' has neither fieldRef nor resourceFieldRef",
                    item.path
                ),
            });
        };
        let mode = item
            .mode
            .map(normalize_configmap_mode)
            .unwrap_or(default_mode);
        out.insert(item.path.clone(), (content.into_bytes(), mode));
    }
    Ok(())
}

fn collect_projected_files(
    volume_name: &str,
    sources: &[VolumeProjection],
    default_mode: u32,
    out: &mut BTreeMap<String, (Vec<u8>, u32)>,
) -> Result<(), VolumeError> {
    for source in sources {
        match source {
            VolumeProjection::ConfigMap {
                items,
                optional,
                data,
                ..
            } => {
                if items.is_empty() {
                    if data.is_empty() && !*optional {
                        continue;
                    }
                    for (k, v) in data {
                        validate_relative_subpath(k)?;
                        out.insert(k.clone(), (v.as_bytes().to_vec(), default_mode));
                    }
                } else {
                    for item in items {
                        validate_relative_subpath(&item.path)?;
                        match data.get(&item.key) {
                            Some(v) => {
                                let mode = item
                                    .mode
                                    .map(normalize_configmap_mode)
                                    .unwrap_or(default_mode);
                                out.insert(item.path.clone(), (v.as_bytes().to_vec(), mode));
                            }
                            None if *optional => {}
                            None => {
                                return Err(VolumeError::MissingKey {
                                    volume: volume_name.to_string(),
                                    key: item.key.clone(),
                                });
                            }
                        }
                    }
                }
            }
            VolumeProjection::Secret {
                items,
                optional,
                data,
                ..
            } => {
                if items.is_empty() {
                    if data.is_empty() && !*optional {
                        continue;
                    }
                    for (k, v) in data {
                        validate_relative_subpath(k)?;
                        out.insert(k.clone(), (v.clone(), default_mode));
                    }
                } else {
                    for item in items {
                        validate_relative_subpath(&item.path)?;
                        match data.get(&item.key) {
                            Some(v) => {
                                let mode = item
                                    .mode
                                    .map(normalize_configmap_mode)
                                    .unwrap_or(default_mode);
                                out.insert(item.path.clone(), (v.clone(), mode));
                            }
                            None if *optional => {}
                            None => {
                                return Err(VolumeError::MissingKey {
                                    volume: volume_name.to_string(),
                                    key: item.key.clone(),
                                });
                            }
                        }
                    }
                }
            }
            VolumeProjection::DownwardApi { items, context } => {
                collect_downward_api_files(volume_name, items, context, default_mode, out)?;
            }
            VolumeProjection::ServiceAccountToken { path, token, .. } => {
                validate_relative_subpath(path)?;
                out.insert(path.clone(), (token.as_bytes().to_vec(), default_mode));
            }
        }
    }
    Ok(())
}

/// Writes projected files into a versioned subdirectory and atomically swaps the "..data" symlink.
fn write_atomic_projected_tree(
    dir: &Path,
    files: &BTreeMap<String, (Vec<u8>, u32)>,
) -> Result<(), VolumeError> {
    let gen_id = ATOMIC_GEN.fetch_add(1, Ordering::Relaxed);
    let data_dir_name = format!("..data_{gen_id}");
    let data_dir = dir.join(&data_dir_name);
    fs::create_dir_all(&data_dir)?;
    set_dir_mode(&data_dir, 0o755)?;

    let mut top_entries: Vec<String> = Vec::new();
    for (rel_path, (bytes, mode)) in files {
        write_projected_file(&data_dir.join(rel_path), bytes, *mode)?;
        if let Some(first) = Path::new(rel_path).components().next()
            && let Component::Normal(os) = first
            && let Some(s) = os.to_str()
            && !top_entries.iter().any(|e| e == s)
        {
            top_entries.push(s.to_string());
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let tmp_link = dir.join("..data_tmp");
        if tmp_link.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&tmp_link);
        }
        symlink(&data_dir_name, &tmp_link)?;
        fs::rename(&tmp_link, dir.join("..data"))?;

        // Ensure top-level symlinks point through "..data/<entry>" and remove stale symlinks.
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            let name_str = fname.to_string_lossy();
            if name_str == "..data" || name_str == data_dir_name {
                continue;
            }
            if name_str.starts_with("..data_") {
                let _ = fs::remove_dir_all(entry.path());
                continue;
            }
            if !top_entries.iter().any(|e| e == name_str.as_ref()) {
                let p = entry.path();
                if p.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
        }
        for top in &top_entries {
            let link_path = dir.join(top);
            let target = PathBuf::from("..data").join(top);
            if link_path.symlink_metadata().is_ok() {
                if fs::read_link(&link_path).ok().as_ref() == Some(&target) {
                    continue;
                }
                let _ = fs::remove_file(&link_path);
            }
            symlink(&target, &link_path)?;
        }
    }

    #[cfg(not(unix))]
    {
        for (rel_path, (bytes, mode)) in files {
            write_projected_file(&dir.join(rel_path), bytes, *mode)?;
        }
    }

    Ok(())
}

fn write_projected_file(path: &Path, contents: &[u8], mode: u32) -> Result<(), VolumeError> {
    if let Some(parent) = path.parent() {
        reject_symlink_components(parent)?;
        fs::create_dir_all(parent)?;
        reject_symlink_components(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            // Never write or chmod through a symlink planted in the volume directory.
            fs::remove_file(path)?;
        }
        Ok(_) => {
            // Ensure read-only secret files from a previous projection can be replaced cleanly.
            let _ = set_file_mode(path, 0o600);
        }
        Err(_) => {}
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        file.write_all(contents)?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)?;
    }
    set_file_mode(path, mode)?;
    Ok(())
}

fn reject_symlink_components(path: &Path) -> Result<(), VolumeError> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(VolumeError::PathTraversal(path.display().to_string()));
        }
    }
    Ok(())
}

fn set_file_mode(path: &Path, mode: u32) -> Result<(), VolumeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

fn set_dir_mode(path: &Path, mode: u32) -> Result<(), VolumeError> {
    set_file_mode(path, mode)
}

pub fn dir_size_bytes(path: &Path) -> Result<u64, VolumeError> {
    if !path.exists() {
        return Ok(0);
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.is_file() {
        return Ok(meta.len());
    }
    if !meta.is_dir() {
        return Ok(0);
    }
    let mut total = 0u64;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let p = entry.path();
        let m = fs::symlink_metadata(&p)?;
        if m.is_dir() {
            total = total.saturating_add(dir_size_bytes(&p)?);
        } else if m.is_file() {
            total = total.saturating_add(m.len());
        }
    }
    Ok(total)
}

#[cfg(target_os = "linux")]
fn try_mount_tmpfs(dir: &Path, size_limit_bytes: Option<u64>) -> bool {
    use std::ffi::CString;
    let Ok(src) = CString::new("tmpfs") else {
        return false;
    };
    let Ok(target) = CString::new(dir.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    let Ok(fstype) = CString::new("tmpfs") else {
        return false;
    };
    let opts = match size_limit_bytes {
        Some(limit) => format!("size={limit},mode=0700"),
        None => "mode=0700".to_string(),
    };
    let Ok(data) = CString::new(opts) else {
        return false;
    };
    let rc = unsafe {
        libc::mount(
            src.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            data.as_ptr().cast::<libc::c_void>(),
        )
    };
    rc == 0
}

#[cfg(not(target_os = "linux"))]
fn try_mount_tmpfs(_dir: &Path, _size_limit_bytes: Option<u64>) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn try_unmount_tmpfs(dir: &Path) {
    use std::ffi::CString;
    if let Ok(target) = CString::new(dir.as_os_str().as_encoded_bytes()) {
        unsafe {
            let _ = libc::umount2(target.as_ptr(), libc::MNT_DETACH);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn try_unmount_tmpfs(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn empty_dir_and_size_limit_enforcement() {
        let tmp = tempdir().unwrap();
        let mounter = VolumeMounter::new(tmp.path().to_path_buf());
        let spec = VolumeSpec {
            name: "cache".to_string(),
            source: VolumeSource::EmptyDir {
                medium: EmptyDirMedium::Default,
                size_limit_bytes: Some(128),
            },
        };
        let mount = VolumeMount {
            name: "cache".to_string(),
            mount_path: PathBuf::from("/var/cache"),
            sub_path: None,
            read_only: false,
        };
        let prepared = mounter.prepare_volume("pod-1", &spec, &mount).unwrap();
        assert!(prepared.host_path.is_dir());
        assert!(!prepared.read_only);

        fs::write(prepared.host_path.join("ok.bin"), [1u8; 64]).unwrap();
        assert_eq!(mounter.check_size_limit(&prepared).unwrap(), 64);

        fs::write(prepared.host_path.join("overflow.bin"), [2u8; 100]).unwrap();
        let err = mounter.check_size_limit(&prepared).unwrap_err();
        assert!(matches!(err, VolumeError::SizeLimitExceeded { .. }));

        mounter.cleanup_pod_volumes("pod-1").unwrap();
        assert!(!prepared.host_path.exists());
    }

    #[test]
    fn configmap_projection_and_modes() {
        let tmp = tempdir().unwrap();
        let mounter = VolumeMounter::new(tmp.path().to_path_buf());
        let mut data = BTreeMap::new();
        data.insert("app.conf".to_string(), "port=8080\n".to_string());
        data.insert("nested.yaml".to_string(), "debug: true\n".to_string());

        let spec = VolumeSpec {
            name: "cfg".to_string(),
            source: VolumeSource::ConfigMap {
                name: "my-cfg".to_string(),
                items: vec![
                    KeyToPath {
                        key: "app.conf".to_string(),
                        path: "etc/app.conf".to_string(),
                        mode: Some(0o640),
                    },
                    KeyToPath {
                        key: "nested.yaml".to_string(),
                        path: "nested.yaml".to_string(),
                        mode: None,
                    },
                ],
                default_mode: 0o644,
                optional: false,
                data,
            },
        };
        let mount = VolumeMount {
            name: "cfg".to_string(),
            mount_path: PathBuf::from("/etc/app"),
            sub_path: None,
            read_only: false,
        };
        let prepared = mounter.prepare_volume("pod-2", &spec, &mount).unwrap();
        assert!(prepared.read_only);
        assert_eq!(
            fs::read_to_string(prepared.host_path.join("etc/app.conf")).unwrap(),
            "port=8080\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(prepared.host_path.join("etc/app.conf"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o640);
        }
    }

    #[test]
    fn secret_enforces_restricted_permissions_and_blocks_traversal() {
        let tmp = tempdir().unwrap();
        let mounter = VolumeMounter::new(tmp.path().to_path_buf());
        let mut data = BTreeMap::new();
        data.insert("token".to_string(), b"s3cr3t".to_vec());

        let spec = VolumeSpec {
            name: "creds".to_string(),
            source: VolumeSource::Secret {
                secret_name: "api-secret".to_string(),
                items: vec![],
                default_mode: 0o644,
                optional: false,
                data: data.clone(),
            },
        };
        let mount = VolumeMount {
            name: "creds".to_string(),
            mount_path: PathBuf::from("/var/run/secrets"),
            sub_path: None,
            read_only: true,
        };
        let prepared = mounter.prepare_volume("pod-3", &spec, &mount).unwrap();
        assert_eq!(
            fs::read(prepared.host_path.join("token")).unwrap(),
            b"s3cr3t"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&prepared.host_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            let file_mode = fs::metadata(prepared.host_path.join("token"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o440);
        }

        let bad_spec = VolumeSpec {
            name: "creds".to_string(),
            source: VolumeSource::Secret {
                secret_name: "bad".to_string(),
                items: vec![KeyToPath {
                    key: "token".to_string(),
                    path: "../escape".to_string(),
                    mode: None,
                }],
                default_mode: 0o400,
                optional: false,
                data,
            },
        };
        let err = mounter
            .prepare_volume("pod-3", &bad_spec, &mount)
            .unwrap_err();
        assert!(matches!(err, VolumeError::PathTraversal(_)));
    }

    #[cfg(unix)]
    #[test]
    fn cve_2017_1002102_secret_projection_does_not_follow_symlink_outside_volume() {
        use std::os::unix::fs::symlink;
        let tmp = tempdir().unwrap();
        let outside = tmp.path().join("outside-secret");
        fs::write(&outside, b"original-outside").unwrap();
        let mounter = VolumeMounter::new(tmp.path().join("vols"));
        let mut data = BTreeMap::new();
        data.insert("token".to_string(), b"projected".to_vec());
        let spec = VolumeSpec {
            name: "creds".to_string(),
            source: VolumeSource::Secret {
                secret_name: "api-secret".to_string(),
                items: vec![],
                default_mode: 0o644,
                optional: false,
                data,
            },
        };
        let mount = VolumeMount {
            name: "creds".to_string(),
            mount_path: PathBuf::from("/var/run/secrets"),
            sub_path: None,
            read_only: true,
        };
        let prepared = mounter
            .prepare_volume("pod-symlink", &spec, &mount)
            .unwrap();
        let projected = prepared.host_path.join("token");
        let _ = fs::remove_file(&projected);
        symlink(&outside, &projected).unwrap();
        let _ = mounter.prepare_volume("pod-symlink", &spec, &mount);
        let outside_after = fs::read(&outside).unwrap();
        assert_eq!(
            outside_after, b"original-outside",
            "secret projection must not write through a symlink outside the volume"
        );
    }

    #[test]
    fn host_path_validates_traversal_prefixes_and_types() {
        let tmp = tempdir().unwrap();
        let allowed = tmp.path().join("allowed");
        fs::create_dir_all(&allowed).unwrap();
        let mounter = VolumeMounter::new(tmp.path().join("vols"))
            .with_allowed_host_prefixes(vec![allowed.clone()]);

        let mount = VolumeMount {
            name: "hp".to_string(),
            mount_path: PathBuf::from("/mnt/data"),
            sub_path: None,
            read_only: false,
        };

        let traversal = VolumeSpec {
            name: "hp".to_string(),
            source: VolumeSource::HostPath {
                path: allowed.join("../outside"),
                path_type: HostPathType::DirectoryOrCreate,
            },
        };
        assert!(matches!(
            mounter.prepare_volume("pod-4", &traversal, &mount),
            Err(VolumeError::PathTraversal(_))
        ));

        let outside = VolumeSpec {
            name: "hp".to_string(),
            source: VolumeSource::HostPath {
                path: tmp.path().join("not-allowed"),
                path_type: HostPathType::DirectoryOrCreate,
            },
        };
        assert!(matches!(
            mounter.prepare_volume("pod-4", &outside, &mount),
            Err(VolumeError::InvalidHostPath { .. })
        ));

        let created_dir = allowed.join("sub");
        let ok_dir = VolumeSpec {
            name: "hp".to_string(),
            source: VolumeSource::HostPath {
                path: created_dir.clone(),
                path_type: HostPathType::DirectoryOrCreate,
            },
        };
        let prep = mounter.prepare_volume("pod-4", &ok_dir, &mount).unwrap();
        assert_eq!(prep.host_path, created_dir);
        assert!(created_dir.is_dir());

        let created_file = allowed.join("f.txt");
        let ok_file = VolumeSpec {
            name: "hp".to_string(),
            source: VolumeSource::HostPath {
                path: created_file.clone(),
                path_type: HostPathType::FileOrCreate,
            },
        };
        let prep_f = mounter.prepare_volume("pod-4", &ok_file, &mount).unwrap();
        assert_eq!(prep_f.host_path, created_file);
        assert!(created_file.is_file());
    }
    #[test]
    fn downward_api_volume_renders_field_and_resource_refs_with_modes() {
        let tmp = tempdir().unwrap();
        let mounter = VolumeMounter::new(tmp.path().to_path_buf());
        let mut labels = BTreeMap::new();
        labels.insert("app".to_string(), "api".to_string());
        let mut containers = BTreeMap::new();
        containers.insert(
            "main".to_string(),
            crate::env::ContainerResources {
                limits_cpu_millis: Some(500),
                limits_memory_bytes: Some(256 * 1024 * 1024),
                requests_cpu_millis: Some(100),
                requests_memory_bytes: Some(64 * 1024 * 1024),
            },
        );
        let ctx = PodDownwardContext {
            name: "api-0".to_string(),
            namespace: "prod".to_string(),
            uid: "pod-uid-9".to_string(),
            labels,
            annotations: BTreeMap::new(),
            node_name: "node-1".to_string(),
            service_account_name: "api-sa".to_string(),
            pod_ip: "10.244.0.9".to_string(),
            host_ip: "192.168.1.9".to_string(),
            containers,
        };
        let spec = VolumeSpec {
            name: "podinfo".to_string(),
            source: VolumeSource::DownwardApi(DownwardApiVolumeSource {
                default_mode: 0o644,
                context: ctx,
                items: vec![
                    DownwardApiVolumeFile {
                        path: "labels".to_string(),
                        field_ref: Some("metadata.labels".to_string()),
                        resource_field_ref: None,
                        mode: None,
                    },
                    DownwardApiVolumeFile {
                        path: "pod_name".to_string(),
                        field_ref: Some("metadata.name".to_string()),
                        resource_field_ref: None,
                        mode: Some(0o444),
                    },
                    DownwardApiVolumeFile {
                        path: "cpu_limit_m".to_string(),
                        field_ref: None,
                        resource_field_ref: Some(ResourceFieldRef {
                            container_name: Some("main".to_string()),
                            resource: "limits.cpu".to_string(),
                            divisor: Some("1m".to_string()),
                        }),
                        mode: None,
                    },
                    DownwardApiVolumeFile {
                        path: "mem_limit_mi".to_string(),
                        field_ref: None,
                        resource_field_ref: Some(ResourceFieldRef {
                            container_name: Some("main".to_string()),
                            resource: "limits.memory".to_string(),
                            divisor: Some("1Mi".to_string()),
                        }),
                        mode: None,
                    },
                ],
            }),
        };
        let mount = VolumeMount {
            name: "podinfo".to_string(),
            mount_path: PathBuf::from("/etc/podinfo"),
            sub_path: None,
            read_only: true,
        };
        let prep = mounter.prepare_volume("pod-dw-1", &spec, &mount).unwrap();
        assert!(prep.read_only);
        assert_eq!(
            fs::read_to_string(prep.host_path.join("labels")).unwrap(),
            "app=\"api\""
        );
        assert_eq!(
            fs::read_to_string(prep.host_path.join("pod_name")).unwrap(),
            "api-0"
        );
        assert_eq!(
            fs::read_to_string(prep.host_path.join("cpu_limit_m")).unwrap(),
            "500"
        );
        assert_eq!(
            fs::read_to_string(prep.host_path.join("mem_limit_mi")).unwrap(),
            "256"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(prep.host_path.join("pod_name"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o444);
            assert!(
                prep.host_path
                    .join("..data")
                    .symlink_metadata()
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }
    }

    #[test]
    fn projected_volume_merges_sources_handles_optional_and_swaps_atomically() {
        let tmp = tempdir().unwrap();
        let mounter = VolumeMounter::new(tmp.path().to_path_buf());
        let mut cm_data = BTreeMap::new();
        cm_data.insert(
            "config.ini".to_string(),
            "mode=prod
"
            .to_string(),
        );
        let mut sec_data = BTreeMap::new();
        sec_data.insert("api.key".to_string(), b"secret-v1".to_vec());
        let ctx = PodDownwardContext {
            name: "proj-pod".to_string(),
            namespace: "default".to_string(),
            ..PodDownwardContext::default()
        };
        let spec = VolumeSpec {
            name: "all-in-one".to_string(),
            source: VolumeSource::Projected(ProjectedVolumeSource {
                default_mode: 0o640,
                sources: vec![
                    VolumeProjection::ConfigMap {
                        name: "cfg".to_string(),
                        items: vec![
                            KeyToPath {
                                key: "config.ini".to_string(),
                                path: "config.ini".to_string(),
                                mode: None,
                            },
                            KeyToPath {
                                key: "missing-optional".to_string(),
                                path: "opt.txt".to_string(),
                                mode: None,
                            },
                        ],
                        optional: true,
                        data: cm_data,
                    },
                    VolumeProjection::Secret {
                        name: "sec".to_string(),
                        items: vec![KeyToPath {
                            key: "api.key".to_string(),
                            path: "creds/api.key".to_string(),
                            mode: Some(0o400),
                        }],
                        optional: false,
                        data: sec_data,
                    },
                    VolumeProjection::DownwardApi {
                        items: vec![DownwardApiVolumeFile {
                            path: "meta/pod-name".to_string(),
                            field_ref: Some("metadata.name".to_string()),
                            resource_field_ref: None,
                            mode: None,
                        }],
                        context: ctx,
                    },
                    VolumeProjection::ServiceAccountToken {
                        audience: Some("api".to_string()),
                        expiration_seconds: Some(3600),
                        path: "token".to_string(),
                        token: "eyJhbGciOiJSUzI1NiJ9.payload.sig".to_string(),
                    },
                ],
            }),
        };
        let mount = VolumeMount {
            name: "all-in-one".to_string(),
            mount_path: PathBuf::from("/var/run/projected"),
            sub_path: None,
            read_only: true,
        };
        let prep = mounter.prepare_volume("pod-proj-1", &spec, &mount).unwrap();
        assert_eq!(
            fs::read_to_string(prep.host_path.join("config.ini")).unwrap(),
            "mode=prod
"
        );
        assert!(!prep.host_path.join("opt.txt").exists());
        assert_eq!(
            fs::read(prep.host_path.join("creds/api.key")).unwrap(),
            b"secret-v1"
        );
        assert_eq!(
            fs::read_to_string(prep.host_path.join("meta/pod-name")).unwrap(),
            "proj-pod"
        );
        assert_eq!(
            fs::read_to_string(prep.host_path.join("token")).unwrap(),
            "eyJhbGciOiJSUzI1NiJ9.payload.sig"
        );
    }
}

/// Resolves `sub_path` strictly inside `volume_root`, rejecting any symlink
/// component or canonical escape outside `volume_root` (CVE-2017-1002101 / CVE-2021-25741 defense).
fn resolve_safe_subpath(volume_root: &Path, sub: &str) -> Result<PathBuf, VolumeError> {
    validate_relative_subpath(sub)?;
    let canon_root = fs::canonicalize(volume_root)?;
    let mut cur = canon_root.clone();
    for comp in Path::new(sub).components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(VolumeError::PathTraversal(format!(
                                "subPath '{sub}' traverses a symlink inside volume"
                            )));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(VolumeError::Io(err)),
                }
            }
            _ => {
                return Err(VolumeError::PathTraversal(sub.to_string()));
            }
        }
    }
    if cur.exists() {
        #[cfg(target_os = "linux")]
        {
            // Kernel-enforced TOCTOU-free resolution via openat2(2) (Linux 5.6+):
            // rejects symlinks, magic links, and any escape outside volume_root.
            match tachyk_api::openat2_beneath(&canon_root, Path::new(sub), libc::O_PATH as u64) {
                Ok(_fd) => {}
                Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => {}
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EXDEV | libc::ELOOP | libc::EPERM | libc::EACCES)
                    ) =>
                {
                    return Err(VolumeError::PathTraversal(format!(
                        "subPath '{sub}' blocked by openat2 RESOLVE_BENEATH/NO_SYMLINKS: {err}"
                    )));
                }
                Err(err) => return Err(VolumeError::Io(err)),
            }
        }
        let canon_target = fs::canonicalize(&cur)?;
        if !canon_target.starts_with(&canon_root) {
            return Err(VolumeError::PathTraversal(format!(
                "subPath '{sub}' escapes volume root"
            )));
        }
    }
    Ok(cur)
}

#[cfg(test)]
mod subpath_security_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SUB_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_vol_dir(label: &str) -> PathBuf {
        let id = SUB_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tachyk-vol-sec-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn subpath_rejects_symlink_escape_in_empty_dir() {
        use std::os::unix::fs::symlink;

        let base = temp_vol_dir("subpath-symlink");
        let mgr = VolumeMounter::new(base.clone());
        let spec = VolumeSpec {
            name: "shared".to_string(),
            source: VolumeSource::EmptyDir {
                medium: EmptyDirMedium::Default,
                size_limit_bytes: None,
            },
        };
        let initial = VolumeMount {
            name: "shared".to_string(),
            mount_path: PathBuf::from("/data"),
            read_only: false,
            sub_path: None,
        };
        let prepared = mgr.prepare_volume("pod-sec-1", &spec, &initial).unwrap();

        // Simulate a container creating a symlink inside the shared emptyDir pointing to /etc
        symlink("/etc", prepared.host_path.join("escape")).unwrap();
        fs::write(prepared.host_path.join("safe.txt"), b"ok").unwrap();

        // Direct symlink subPath must be rejected
        let bad_direct = VolumeMount {
            name: "shared".to_string(),
            mount_path: PathBuf::from("/mnt/etc"),
            read_only: true,
            sub_path: Some("escape".to_string()),
        };
        assert!(matches!(
            mgr.prepare_volume("pod-sec-1", &spec, &bad_direct),
            Err(VolumeError::PathTraversal(_))
        ));

        // Nested path through symlink must also be rejected
        let bad_nested = VolumeMount {
            name: "shared".to_string(),
            mount_path: PathBuf::from("/mnt/passwd"),
            read_only: true,
            sub_path: Some("escape/passwd".to_string()),
        };
        assert!(matches!(
            mgr.prepare_volume("pod-sec-1", &spec, &bad_nested),
            Err(VolumeError::PathTraversal(_))
        ));

        // Normal non-symlink subPath continues to work
        let good = VolumeMount {
            name: "shared".to_string(),
            mount_path: PathBuf::from("/mnt/safe.txt"),
            read_only: true,
            sub_path: Some("safe.txt".to_string()),
        };
        let ok = mgr.prepare_volume("pod-sec-1", &spec, &good).unwrap();
        assert!(ok.host_path.ends_with("safe.txt"));

        let _ = fs::remove_dir_all(&base);
    }
}
