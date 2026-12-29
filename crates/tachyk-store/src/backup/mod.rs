//! Encrypted S3-compatible and local cluster Disaster Recovery (backup & restore).
//!
//! Features:
//! - Pure-Rust S3-compatible SigV4 client (AWS S3, Cloudflare R2, Hetzner, Scaleway, MinIO)
//! - Client-side AEAD encryption (`AES-256-GCM` / `ChaCha20-Poly1305`) with authenticated
//!   headers and SHA-256 per-file integrity manifests
//! - Atomic consistent snapshots, retention pruning, safe restore with non-empty directory guard
//! - Background scheduled backup controller for `tachyk serve` with Prometheus metrics

pub mod archive;
pub mod crypto;
pub mod prune;
pub mod retention;
pub mod s3;
pub mod scheduler;

#[cfg(test)]
mod minio_object_lock_tests;

pub use archive::{BackupFileEntry, BackupManifest, MANIFEST_FILENAME};
pub use crypto::{
    BACKUP_KEY_LEN, BackupCipher, BackupEncryptionKey, DEFAULT_BACKUP_KEY_ID,
    ENCRYPTED_BACKUP_MAGIC, EncryptedBackupHeader, decrypt_backup_payload, encrypt_backup_payload,
    is_encrypted_backup, sha256_hex,
};
pub use prune::{
    KeptBackup, LockedBackup, PruneOptions, PruneSummary as PolicyPruneSummary,
    plan_pitr_retention, prune_backups_with_policy,
};
pub use retention::{KeepReason, RetentionCandidate, RetentionPolicy, evaluate_retention};
pub use s3::{
    ObjectLockMode, ObjectLockRetention, ObjectLockStatus, S3Client, S3ClientConfig, S3Credentials,
    S3Location, S3Object,
};
pub use scheduler::{
    BackupScheduleConfig, parse_duration_str, run_scheduled_backup_once,
    spawn_scheduled_backup_loop,
};

use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

use crate::Store;

/// Errors returned by backup, restore, encryption, and S3 operations.
#[derive(Debug, Error)]
pub enum BackupError {
    #[error("invalid backup target: {0}")]
    InvalidTarget(String),
    #[error("invalid backup duration: {0}")]
    InvalidDuration(String),
    #[error("invalid backup encryption key: {0}")]
    InvalidKey(String),
    #[error("unsupported backup cipher: {0}")]
    UnsupportedCipher(String),
    #[error("backup is encrypted; provide --encrypt-key-file to decrypt")]
    EncryptionKeyRequired,
    #[error("AEAD authentication failed (wrong encryption key or tampered backup)")]
    AuthenticationFailed,
    #[error("malformed encrypted backup container: {0}")]
    MalformedContainer(String),
    #[error("backup integrity verification failed: {0}")]
    IntegrityMismatch(String),
    #[error("backup archive error: {0}")]
    Archive(String),
    #[error("target data directory is not empty: {} (pass --force to overwrite)", .0.display())]
    TargetNotEmpty(PathBuf),
    #[error("S3 credentials error: {0}")]
    Credentials(String),
    #[error("S3 error: {0}")]
    S3(String),
    #[error("invalid backup retention: {0}")]
    InvalidRetention(String),
    #[error(
        "bucket '{0}' does not have S3 Object Lock enabled; create the bucket with Object Lock enabled (Object Lock cannot be enabled on an existing bucket on most S3-compatible stores) or omit --object-lock-days"
    )]
    ObjectLockNotEnabled(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("store snapshot failed: {0}")]
    Snapshot(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Destination or source location for a backup operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupTarget {
    Local(PathBuf),
    S3(S3Location),
}

impl BackupTarget {
    pub fn parse(raw: &str) -> Result<Self, BackupError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(BackupError::InvalidTarget(
                "empty backup path or URI".into(),
            ));
        }
        if trimmed.starts_with("s3://") {
            Ok(Self::S3(S3Location::parse(trimmed)?))
        } else {
            Ok(Self::Local(PathBuf::from(trimmed)))
        }
    }
}

/// Options controlling backup creation.
#[derive(Debug, Clone, Default)]
pub struct BackupOptions {
    pub encryption_key: Option<BackupEncryptionKey>,
    pub cipher: BackupCipher,
    pub extra_paths: Vec<PathBuf>,
    /// Apply S3 Object Lock retention to the uploaded object (S3 targets only).
    pub object_lock: Option<s3::ObjectLockRetention>,
}

/// Result summary returned after creating a backup.
#[derive(Debug, Clone, Serialize)]
pub struct BackupSummary {
    pub destination: String,
    pub archive_size_bytes: u64,
    pub plaintext_size_bytes: u64,
    pub plaintext_sha256: String,
    pub encrypted: bool,
    pub cipher: Option<String>,
    pub key_id: Option<String>,
    pub file_count: usize,
    pub snapshot_revision: Option<u64>,
}

/// Metadata for a single listed backup object.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackupObjectInfo {
    pub location: String,
    pub name: String,
    pub size_bytes: u64,
    pub last_modified: String,
    pub encrypted: bool,
}

/// Result summary returned after pruning old backups.
#[derive(Debug, Clone, Serialize)]
pub struct PruneSummary {
    pub kept: usize,
    pub deleted: usize,
    pub deleted_locations: Vec<String>,
    /// Backups that exceeded retention but were kept because Object Lock protects them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_locked: Vec<prune::LockedBackup>,
}

/// Result summary returned after restoring a backup.
#[derive(Debug, Clone, Serialize)]
pub struct RestoreSummary {
    pub source: String,
    pub target_dir: PathBuf,
    pub encrypted: bool,
    pub key_id: Option<String>,
    pub restored_files: usize,
    pub snapshot_revision: Option<u64>,
    pub created_at_unix: u64,
}

/// Snapshot of global Prometheus backup metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackupMetricsSnapshot {
    pub runs_success: u64,
    pub runs_error: u64,
    pub last_success_timestamp_seconds: u64,
    pub last_size_bytes: u64,
}

static BACKUP_RUNS_SUCCESS: AtomicU64 = AtomicU64::new(0);
static BACKUP_RUNS_ERROR: AtomicU64 = AtomicU64::new(0);
static BACKUP_LAST_SUCCESS_TS: AtomicU64 = AtomicU64::new(0);
static BACKUP_LAST_SIZE_BYTES: AtomicU64 = AtomicU64::new(0);

/// Records a successful backup run for Prometheus metrics.
pub fn record_backup_run_success(unix_timestamp_secs: u64, size_bytes: u64) {
    BACKUP_RUNS_SUCCESS.fetch_add(1, Ordering::Relaxed);
    BACKUP_LAST_SUCCESS_TS.store(unix_timestamp_secs, Ordering::Relaxed);
    BACKUP_LAST_SIZE_BYTES.store(size_bytes, Ordering::Relaxed);
}

/// Records a failed backup run for Prometheus metrics.
pub fn record_backup_run_error() {
    BACKUP_RUNS_ERROR.fetch_add(1, Ordering::Relaxed);
}

/// Returns a point-in-time snapshot of the Prometheus backup metrics.
pub fn backup_metrics_snapshot() -> BackupMetricsSnapshot {
    BackupMetricsSnapshot {
        runs_success: BACKUP_RUNS_SUCCESS.load(Ordering::Relaxed),
        runs_error: BACKUP_RUNS_ERROR.load(Ordering::Relaxed),
        last_success_timestamp_seconds: BACKUP_LAST_SUCCESS_TS.load(Ordering::Relaxed),
        last_size_bytes: BACKUP_LAST_SIZE_BYTES.load(Ordering::Relaxed),
    }
}

/// Renders Prometheus metrics for scheduled cluster backups.
pub fn render_prometheus_metrics(m: BackupMetricsSnapshot) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(384);
    out.push_str(
        "# HELP tachyk_backup_runs_total Cumulative scheduled cluster backup runs by outcome.\n",
    );
    out.push_str("# TYPE tachyk_backup_runs_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_backup_runs_total{{result=\"success\"}} {}",
        m.runs_success
    );
    let _ = writeln!(
        out,
        "tachyk_backup_runs_total{{result=\"error\"}} {}",
        m.runs_error
    );
    out.push_str("# HELP tachyk_backup_last_success_timestamp_seconds Unix timestamp of the last successful scheduled backup.\n");
    out.push_str("# TYPE tachyk_backup_last_success_timestamp_seconds gauge\n");
    let _ = writeln!(
        out,
        "tachyk_backup_last_success_timestamp_seconds {}",
        m.last_success_timestamp_seconds
    );
    out.push_str("# HELP tachyk_backup_last_size_bytes Size in bytes of the last successful backup archive.\n");
    out.push_str("# TYPE tachyk_backup_last_size_bytes gauge\n");
    let _ = writeln!(out, "tachyk_backup_last_size_bytes {}", m.last_size_bytes);
    out
}

/// Generates a timestamped backup filename.
pub fn default_backup_filename(encrypted: bool) -> String {
    let (amz_date, _) = s3::format_amz_timestamps(SystemTime::now());
    if encrypted {
        format!("tachyk-backup-{amz_date}.tar.gz.enc")
    } else {
        format!("tachyk-backup-{amz_date}.tar.gz")
    }
}

/// Creates a backup of `data_dir` to a local path or `s3://` URI.
pub async fn create_backup(
    data_dir: &Path,
    target: &BackupTarget,
    opts: &BackupOptions,
    s3_client: Option<&S3Client>,
) -> Result<BackupSummary, BackupError> {
    create_backup_with_store(None, data_dir, target, opts, s3_client).await
}

/// Creates a backup, optionally triggering `store.snapshot()` first for an atomic
/// point-in-time snapshot of a live control-plane store.
pub async fn create_backup_with_store(
    live_store: Option<&Store>,
    data_dir: &Path,
    target: &BackupTarget,
    opts: &BackupOptions,
    s3_client: Option<&S3Client>,
) -> Result<BackupSummary, BackupError> {
    let snapshot_revision = if let Some(store) = live_store {
        let stats = store
            .snapshot()
            .map_err(|e| BackupError::Snapshot(e.to_string()))?;
        Some(stats.snapshot_rev)
    } else {
        None
    };

    let (plaintext_tar_gz, manifest) =
        archive::pack_cluster_archive(data_dir, &opts.extra_paths, snapshot_revision)?;
    let plaintext_sha256 = sha256_hex(&plaintext_tar_gz);
    let plaintext_size_bytes = plaintext_tar_gz.len() as u64;

    let (payload, encrypted, cipher, key_id) = match &opts.encryption_key {
        Some(key) => {
            let ct = encrypt_backup_payload(&plaintext_tar_gz, key, opts.cipher)?;
            (
                ct,
                true,
                Some(opts.cipher.as_str().to_string()),
                Some(key.key_id().to_string()),
            )
        }
        None => (plaintext_tar_gz, false, None, None),
    };
    let archive_size_bytes = payload.len() as u64;

    let destination = match target {
        BackupTarget::Local(path) => {
            let dest_path = if path.is_dir()
                || path.to_string_lossy().ends_with('/')
                || path.to_string_lossy().ends_with(std::path::MAIN_SEPARATOR)
            {
                fs::create_dir_all(path)?;
                path.join(default_backup_filename(encrypted))
            } else {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                path.clone()
            };
            let tmp_path = dest_path.with_extension("tachyk-backup.tmp");
            fs::write(&tmp_path, &payload)?;
            fs::rename(&tmp_path, &dest_path)?;
            dest_path.display().to_string()
        }
        BackupTarget::S3(loc) => {
            let client = s3_client.ok_or_else(|| {
                BackupError::S3("S3 client is required for s3:// backup target".into())
            })?;
            let final_key = if loc.key.is_empty() {
                default_backup_filename(encrypted)
            } else if loc.key.ends_with('/') {
                format!("{}{}", loc.key, default_backup_filename(encrypted))
            } else {
                loc.key.clone()
            };
            let content_type = if encrypted {
                "application/octet-stream"
            } else {
                "application/gzip"
            };
            match opts.object_lock {
                Some(lock) => {
                    client.ensure_bucket_object_lock(&loc.bucket).await?;
                    client
                        .put_object_with_lock(&loc.bucket, &final_key, payload, content_type, &lock)
                        .await?;
                }
                None => {
                    client
                        .put_object(&loc.bucket, &final_key, payload, content_type)
                        .await?;
                }
            }
            format!("s3://{}/{final_key}", loc.bucket)
        }
    };

    Ok(BackupSummary {
        destination,
        archive_size_bytes,
        plaintext_size_bytes,
        plaintext_sha256,
        encrypted,
        cipher,
        key_id,
        file_count: manifest.files.len(),
        snapshot_revision: manifest.snapshot_revision,
    })
}

/// Lists backup archives in a local directory or S3 bucket/prefix, sorted newest-first.
pub async fn list_backups(
    target: &BackupTarget,
    s3_client: Option<&S3Client>,
) -> Result<Vec<BackupObjectInfo>, BackupError> {
    match target {
        BackupTarget::Local(dir) => {
            if !dir.exists() {
                return Ok(Vec::new());
            }
            let mut items = Vec::new();
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if !is_backup_filename(&name) {
                    continue;
                }
                let meta = entry.metadata()?;
                let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                let (ts, _) = s3::format_amz_timestamps(mtime);
                items.push(BackupObjectInfo {
                    location: path.display().to_string(),
                    encrypted: name.ends_with(".enc"),
                    name,
                    size_bytes: meta.len(),
                    last_modified: ts,
                });
            }
            items.sort_by(|a, b| {
                b.last_modified
                    .cmp(&a.last_modified)
                    .then_with(|| b.name.cmp(&a.name))
            });
            Ok(items)
        }
        BackupTarget::S3(loc) => {
            let client = s3_client.ok_or_else(|| {
                BackupError::S3("S3 client is required for s3:// list target".into())
            })?;
            let objects = client.list_objects(&loc.bucket, &loc.key).await?;
            let mut items: Vec<BackupObjectInfo> = objects
                .into_iter()
                .filter(|o| is_backup_filename(&o.key))
                .map(|o| {
                    let name = o.key.rsplit('/').next().unwrap_or(&o.key).to_string();
                    BackupObjectInfo {
                        location: format!("s3://{}/{}", loc.bucket, o.key),
                        encrypted: name.ends_with(".enc"),
                        name,
                        size_bytes: o.size_bytes,
                        last_modified: o.last_modified,
                    }
                })
                .collect();
            items.sort_by(|a, b| {
                b.last_modified
                    .cmp(&a.last_modified)
                    .then_with(|| b.name.cmp(&a.name))
            });
            Ok(items)
        }
    }
}

/// Prunes old backups, retaining the `keep` most recent archives.
pub async fn prune_backups(
    target: &BackupTarget,
    keep: usize,
    s3_client: Option<&S3Client>,
) -> Result<PruneSummary, BackupError> {
    match target {
        BackupTarget::Local(_) => {
            let items = list_backups(target, None).await?;
            let mut deleted_locations = Vec::new();
            for item in items.iter().skip(keep) {
                fs::remove_file(&item.location)?;
                deleted_locations.push(item.location.clone());
            }
            let kept = items.len().min(keep);
            Ok(PruneSummary {
                kept,
                deleted: deleted_locations.len(),
                deleted_locations,
                skipped_locked: Vec::new(),
            })
        }
        BackupTarget::S3(loc) => {
            let client = s3_client.ok_or_else(|| {
                BackupError::S3("S3 client is required for s3:// prune target".into())
            })?;
            prune_backups_with_client(loc, keep, client).await
        }
    }
}

pub(crate) async fn prune_backups_with_client(
    loc: &S3Location,
    keep: usize,
    client: &S3Client,
) -> Result<PruneSummary, BackupError> {
    let target = BackupTarget::S3(loc.clone());
    let items = list_backups(&target, Some(client)).await?;
    let mut deleted_locations = Vec::new();
    let mut skipped_locked = Vec::new();
    let bucket_prefix = format!("s3://{}/", loc.bucket);
    // On Object Lock buckets a plain DELETE would place a delete marker that hides
    // a locked backup, so locked objects are detected first and skipped.
    let lock_aware = client.bucket_object_lock_enabled(&loc.bucket).await?;
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for item in items.iter().skip(keep) {
        let key = item
            .location
            .strip_prefix(&bucket_prefix)
            .unwrap_or(&item.name);
        if lock_aware {
            let status = client.object_lock_status(&loc.bucket, key).await?;
            if status.is_locked_at(now) {
                skipped_locked.push(prune::LockedBackup {
                    location: item.location.clone(),
                    mode: status.mode,
                    retain_until: status.retain_until,
                    legal_hold: status.legal_hold,
                });
                continue;
            }
        }
        client.delete_object(&loc.bucket, key).await?;
        deleted_locations.push(item.location.clone());
    }
    let kept = items.len() - deleted_locations.len();
    Ok(PruneSummary {
        kept,
        deleted: deleted_locations.len(),
        deleted_locations,
        skipped_locked,
    })
}

/// Downloads (if S3), decrypts (if encrypted), verifies integrity, and restores a backup
/// into `target_dir`.
pub async fn restore_backup(
    source: &BackupTarget,
    target_dir: &Path,
    encryption_key: Option<&BackupEncryptionKey>,
    force: bool,
    s3_client: Option<&S3Client>,
) -> Result<RestoreSummary, BackupError> {
    // Check non-empty target_dir early before downloading large S3 objects.
    if target_dir.exists() && !force {
        let non_empty = if target_dir.is_dir() {
            fs::read_dir(target_dir)?.next().is_some()
        } else {
            true
        };
        if non_empty {
            return Err(BackupError::TargetNotEmpty(target_dir.to_path_buf()));
        }
    }

    let (raw_bytes, source_str) = match source {
        BackupTarget::Local(path) => (fs::read(path)?, path.display().to_string()),
        BackupTarget::S3(loc) => {
            let client = s3_client.ok_or_else(|| {
                BackupError::S3("S3 client is required for s3:// restore source".into())
            })?;
            if loc.key.is_empty() || loc.key.ends_with('/') {
                return Err(BackupError::InvalidTarget(format!(
                    "restore source must reference a specific backup object key: {}",
                    loc.to_uri()
                )));
            }
            let bytes = client.get_object(&loc.bucket, &loc.key).await?;
            (bytes, loc.to_uri())
        }
    };

    let (archive_bytes, encrypted, key_id) = if is_encrypted_backup(&raw_bytes) {
        let key = encryption_key.ok_or(BackupError::EncryptionKeyRequired)?;
        let (plaintext, header) = decrypt_backup_payload(&raw_bytes, key)?;
        (plaintext, true, Some(header.key_id))
    } else {
        (raw_bytes, false, None)
    };

    let manifest = archive::extract_cluster_archive(&archive_bytes, target_dir, force)?;
    Ok(RestoreSummary {
        source: source_str,
        target_dir: target_dir.to_path_buf(),
        encrypted,
        key_id,
        restored_files: manifest.files.len(),
        snapshot_revision: manifest.snapshot_revision,
        created_at_unix: manifest.created_at_unix,
    })
}

fn is_backup_filename(name: &str) -> bool {
    name.ends_with(".tar.gz.enc") || name.ends_with(".tar.gz") || name.ends_with(".tgz")
}
