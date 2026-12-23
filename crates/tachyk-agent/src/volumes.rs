use serde::{Deserialize, Serialize};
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
        };

        if let Some(sub) = &mount.sub_path {
            host_path = host_path.join(sub);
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

fn write_projected_file(path: &Path, contents: &[u8], mode: u32) -> Result<(), VolumeError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        // Ensure read-only secret files from a previous projection can be replaced cleanly.
        let _ = set_file_mode(path, 0o600);
    }
    fs::write(path, contents)?;
    set_file_mode(path, mode)?;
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
}
