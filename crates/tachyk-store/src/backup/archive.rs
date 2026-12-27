//! Consistent tar.gz archive creation and verified extraction for cluster backups.

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::BackupError;
use super::crypto::sha256_hex;

/// Filename of the integrity manifest embedded inside every backup tar.gz archive.
pub const MANIFEST_FILENAME: &str = "manifest.json";

/// Subdirectory prefix inside the archive for files from `--data-dir`.
const DATA_PREFIX: &str = "data/";

/// Subdirectory prefix inside the archive for extra included PKI/config files.
const EXTRA_PREFIX: &str = "extra/";

/// Per-file integrity entry stored inside `manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupFileEntry {
    pub archive_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Top-level integrity manifest embedded in every tachyk backup archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema_version: u32,
    pub created_at_unix: u64,
    pub tachyk_version: String,
    pub snapshot_revision: Option<u64>,
    pub files: Vec<BackupFileEntry>,
}

/// Packs all durable cluster state from `data_dir` (snapshot, WAL, Raft state, PKI/config
/// files inside `data_dir`) plus optional `extra_paths` into a gzip-compressed tar archive
/// containing a SHA-256 `manifest.json`.
pub fn pack_cluster_archive(
    data_dir: &Path,
    extra_paths: &[PathBuf],
    snapshot_revision: Option<u64>,
) -> Result<(Vec<u8>, BackupManifest), BackupError> {
    if !data_dir.is_dir() {
        return Err(BackupError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("data directory does not exist: {}", data_dir.display()),
        )));
    }

    let mut staged: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    collect_dir_files(data_dir, data_dir, DATA_PREFIX, &mut staged)?;

    for extra in extra_paths {
        if !extra.exists() {
            return Err(BackupError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("included path does not exist: {}", extra.display()),
            )));
        }
        let name = extra.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            BackupError::InvalidTarget(format!("invalid include path: {}", extra.display()))
        })?;
        if extra.is_dir() {
            let prefix = format!("{EXTRA_PREFIX}{name}/");
            collect_dir_files(extra, extra, &prefix, &mut staged)?;
        } else {
            let bytes = fs::read(extra)?;
            staged.insert(format!("{EXTRA_PREFIX}{name}"), bytes);
        }
    }

    let mut manifest_files = Vec::with_capacity(staged.len());
    for (archive_path, bytes) in &staged {
        manifest_files.push(BackupFileEntry {
            archive_path: archive_path.clone(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(bytes),
        });
    }

    let created_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let manifest = BackupManifest {
        schema_version: 1,
        created_at_unix,
        tachyk_version: env!("CARGO_PKG_VERSION").to_string(),
        snapshot_revision,
        files: manifest_files,
    };
    let manifest_json = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| BackupError::Serialization(e.to_string()))?;

    let mut gz_buf = Vec::new();
    {
        let encoder = GzEncoder::new(&mut gz_buf, Compression::default());
        let mut builder = tar::Builder::new(encoder);

        append_tar_bytes(&mut builder, MANIFEST_FILENAME, &manifest_json)?;
        for (archive_path, bytes) in &staged {
            append_tar_bytes(&mut builder, archive_path, bytes)?;
        }
        let encoder = builder.into_inner()?;
        encoder.finish()?;
    }

    Ok((gz_buf, manifest))
}

fn append_tar_bytes<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    data: &[u8],
) -> Result<(), BackupError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    builder.append_data(&mut header, path, Cursor::new(data))?;
    Ok(())
}

fn collect_dir_files(
    root: &Path,
    dir: &Path,
    archive_prefix: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), BackupError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_transient_file(name) {
            continue;
        }
        if meta.is_dir() {
            // Skip OCI image rootfs/registry caches when backing up control-plane state.
            if matches!(name, "oci-cache" | "registry-cache" | "tmp") {
                continue;
            }
            collect_dir_files(root, &path, archive_prefix, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).map_err(|_| {
                BackupError::Archive(format!(
                    "failed to compute relative path for {}",
                    path.display()
                ))
            })?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let archive_path = format!("{archive_prefix}{rel_str}");
            let bytes = fs::read(&path)?;
            out.insert(archive_path, bytes);
        }
    }
    Ok(())
}

fn is_transient_file(name: &str) -> bool {
    name.ends_with(".tmp") || name.ends_with(".lock") || name.starts_with(".tachyk-restore-")
}

/// Verifies and extracts a tar.gz backup archive into `target_dir`.
///
/// Refuses to overwrite a non-empty `target_dir` unless `force == true`.
/// All entries are extracted into a staging directory and verified against
/// `manifest.json` SHA-256 digests before `target_dir` is modified.
pub fn extract_cluster_archive(
    archive_bytes: &[u8],
    target_dir: &Path,
    force: bool,
) -> Result<BackupManifest, BackupError> {
    if target_dir.exists() && is_dir_non_empty(target_dir)? && !force {
        return Err(BackupError::TargetNotEmpty(target_dir.to_path_buf()));
    }

    let decoder = GzDecoder::new(Cursor::new(archive_bytes));
    let mut archive = tar::Archive::new(decoder);

    let mut manifest: Option<BackupManifest> = None;
    let mut extracted: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            return Err(BackupError::Archive(
                "backup archive contains unsupported non-file entry".into(),
            ));
        }
        let path = entry.path()?;
        let normalized = validate_archive_rel_path(&path)?;
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        if normalized == MANIFEST_FILENAME {
            let parsed: BackupManifest = serde_json::from_slice(&buf)
                .map_err(|e| BackupError::Archive(format!("invalid manifest.json: {e}")))?;
            if parsed.schema_version != 1 {
                return Err(BackupError::Archive(format!(
                    "unsupported backup manifest schema version {}",
                    parsed.schema_version
                )));
            }
            manifest = Some(parsed);
        } else {
            extracted.insert(normalized, buf);
        }
    }

    let manifest = manifest
        .ok_or_else(|| BackupError::Archive("backup archive is missing manifest.json".into()))?;

    // Verify every file declared in manifest.json exists and matches its SHA-256 digest.
    if extracted.len() != manifest.files.len() {
        return Err(BackupError::IntegrityMismatch(format!(
            "archive file count mismatch: manifest lists {}, archive contains {}",
            manifest.files.len(),
            extracted.len()
        )));
    }
    for entry in &manifest.files {
        let bytes = extracted.get(&entry.archive_path).ok_or_else(|| {
            BackupError::IntegrityMismatch(format!(
                "missing file declared in manifest: {}",
                entry.archive_path
            ))
        })?;
        if bytes.len() as u64 != entry.size_bytes {
            return Err(BackupError::IntegrityMismatch(format!(
                "size mismatch for {}: expected {}, got {}",
                entry.archive_path,
                entry.size_bytes,
                bytes.len()
            )));
        }
        let actual_sha = sha256_hex(bytes);
        if actual_sha != entry.sha256 {
            return Err(BackupError::IntegrityMismatch(format!(
                "SHA-256 mismatch for {}: expected {}, got {actual_sha}",
                entry.archive_path, entry.sha256
            )));
        }
    }

    // Stage verified files into a temporary directory before committing to target_dir.
    if let Some(parent) = target_dir.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let stage_parent = target_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staging = tempfile::Builder::new()
        .prefix(".tachyk-restore-")
        .tempdir_in(stage_parent)?;

    for (archive_path, bytes) in &extracted {
        let dest_rel = if let Some(rel) = archive_path.strip_prefix(DATA_PREFIX) {
            PathBuf::from(rel)
        } else if let Some(rel) = archive_path.strip_prefix(EXTRA_PREFIX) {
            PathBuf::from("restored-extra").join(rel)
        } else {
            return Err(BackupError::Archive(format!(
                "unexpected archive entry prefix: {archive_path}"
            )));
        };
        let dest = staging.path().join(&dest_rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, bytes)?;
    }

    // Clear target_dir only after staging + full verification succeeded.
    if target_dir.exists() && force {
        for entry in fs::read_dir(target_dir)? {
            let entry = entry?;
            let p = entry.path();
            if p.is_dir() {
                fs::remove_dir_all(&p)?;
            } else {
                fs::remove_file(&p)?;
            }
        }
    } else {
        fs::create_dir_all(target_dir)?;
    }

    // Move staged files into target_dir.
    copy_or_move_dir_contents(staging.path(), target_dir)?;

    Ok(manifest)
}

fn copy_or_move_dir_contents(src: &Path, dst: &Path) -> Result<(), BackupError> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_or_move_dir_contents(&from, &to)?;
        } else if fs::rename(&from, &to).is_err() {
            fs::copy(&from, &to)?;
            fs::remove_file(&from)?;
        }
    }
    Ok(())
}

fn is_dir_non_empty(dir: &Path) -> Result<bool, BackupError> {
    if !dir.is_dir() {
        return Ok(dir.exists());
    }
    let mut iter = fs::read_dir(dir)?;
    Ok(iter.next().is_some())
}

fn validate_archive_rel_path(path: &Path) -> Result<String, BackupError> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => {
                let text = s.to_str().ok_or_else(|| {
                    BackupError::Archive("non-UTF-8 path in backup archive".into())
                })?;
                if text.is_empty() {
                    continue;
                }
                parts.push(text.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(BackupError::Archive(format!(
                    "unsafe path in backup archive: {}",
                    path.display()
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(BackupError::Archive("empty path in backup archive".into()));
    }
    Ok(parts.join("/"))
}
