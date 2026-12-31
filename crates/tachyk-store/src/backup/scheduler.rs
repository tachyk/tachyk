//! Scheduled background S3 backup controller for `tachyk serve`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

use crate::Store;

use super::crypto::{BackupCipher, BackupEncryptionKey};
use super::s3::{S3Client, S3ClientConfig, S3Credentials, S3Location};
use super::{
    BackupError, BackupOptions, BackupSummary, BackupTarget, create_backup_with_store,
    prune_backups_with_client, record_backup_run_error, record_backup_run_success,
};

/// Configuration for the built-in scheduled S3 backup loop inside `tachyk serve`.
#[derive(Debug, Clone)]
pub struct BackupScheduleConfig {
    pub s3: S3ClientConfig,
    pub bucket: String,
    pub prefix: String,
    pub interval: Duration,
    pub retention: usize,
    /// Tiered retention policy. When set, it replaces count-based `retention`.
    pub retention_policy: Option<super::retention::RetentionPolicy>,
    /// Object Lock retention applied to each scheduled upload.
    pub object_lock: Option<(super::s3::ObjectLockMode, u32)>,
    pub encryption_key: Option<BackupEncryptionKey>,
    pub cipher: BackupCipher,
    pub credentials: S3Credentials,
    pub extra_paths: Vec<PathBuf>,
}

/// Parses human-readable duration strings such as `30s`, `15m`, `1h`, `6h`, `24h`, `7d`.
pub fn parse_duration_str(input: &str) -> Result<Duration, BackupError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(BackupError::InvalidDuration(
            "duration must not be empty".into(),
        ));
    }
    let (num_str, mult_secs) = if let Some(s) = trimmed.strip_suffix("ms") {
        let ms: u64 = s
            .trim()
            .parse()
            .map_err(|_| BackupError::InvalidDuration(trimmed.to_string()))?;
        if ms == 0 {
            return Err(BackupError::InvalidDuration(
                "duration must be greater than zero".into(),
            ));
        }
        return Ok(Duration::from_millis(ms));
    } else if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1u64)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60u64)
    } else if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3600u64)
    } else if let Some(s) = trimmed.strip_suffix('d') {
        (s, 86_400u64)
    } else {
        (trimmed, 1u64)
    };

    let value: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| BackupError::InvalidDuration(trimmed.to_string()))?;
    if value == 0 {
        return Err(BackupError::InvalidDuration(
            "duration must be greater than zero".into(),
        ));
    }
    value
        .checked_mul(mult_secs)
        .map(Duration::from_secs)
        .ok_or_else(|| BackupError::InvalidDuration(format!("duration overflow: {trimmed}")))
}

/// Executes one scheduled backup cycle (snapshot -> pack -> encrypt -> S3 upload -> retention prune)
/// and updates Prometheus backup metrics.
pub async fn run_scheduled_backup_once(
    store: &Store,
    data_dir: &std::path::Path,
    cfg: &BackupScheduleConfig,
) -> Result<BackupSummary, BackupError> {
    let client = S3Client::new(cfg.s3.clone(), cfg.credentials.clone())?;
    let prefix = cfg.prefix.trim_matches('/');
    let key_prefix = if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix}/")
    };
    let target = BackupTarget::S3(S3Location {
        bucket: cfg.bucket.clone(),
        key: key_prefix.clone(),
    });
    let client_for_check = &client;
    if cfg.object_lock.is_some() {
        client_for_check
            .ensure_bucket_object_lock(&cfg.bucket)
            .await?;
    }
    let object_lock = cfg.object_lock.map(|(mode, days)| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        super::s3::ObjectLockRetention::for_days(mode, days, now)
    });
    let opts = BackupOptions {
        encryption_key: cfg.encryption_key.clone(),
        cipher: cfg.cipher,
        extra_paths: cfg.extra_paths.clone(),
        object_lock,
    };

    match create_backup_with_store(Some(store), data_dir, &target, &opts, Some(&client)).await {
        Ok(summary) => {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            record_backup_run_success(now_unix, summary.archive_size_bytes);
            let loc = S3Location {
                bucket: cfg.bucket.clone(),
                key: key_prefix,
            };
            if let Some(policy) = cfg.retention_policy {
                let popts = super::prune::PruneOptions {
                    policy,
                    dry_run: false,
                };
                match super::prune::prune_backups_with_policy(
                    &BackupTarget::S3(loc),
                    &popts,
                    Some(&client),
                )
                .await
                {
                    Ok(p) => {
                        if !p.skipped_locked.is_empty() {
                            eprintln!(
                                "backup-scheduler: retention kept {} object(s) protected by object lock",
                                p.skipped_locked.len()
                            );
                        }
                    }
                    Err(e) => eprintln!("backup-scheduler: retention prune warning: {e}"),
                }
            } else if cfg.retention > 0
                && let Err(e) = prune_backups_with_client(&loc, cfg.retention, &client).await
            {
                eprintln!("backup-scheduler: retention prune warning: {e}");
            }
            Ok(summary)
        }
        Err(e) => {
            record_backup_run_error();
            Err(e)
        }
    }
}

/// Spawns the periodic background S3 backup controller for `tachyk serve`.
pub fn spawn_scheduled_backup_loop(
    store: Arc<Store>,
    data_dir: PathBuf,
    cfg: BackupScheduleConfig,
    mut stop_rx: broadcast::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cfg.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate zero-delay tick so startup completes before the first upload.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = stop_rx.recv() => {
                    break;
                }
                _ = ticker.tick() => {
                    match run_scheduled_backup_once(&store, &data_dir, &cfg).await {
                        Ok(summary) => {
                            eprintln!(
                                "backup-scheduler: uploaded {} ({} bytes, encrypted={}, files={})",
                                summary.destination,
                                summary.archive_size_bytes,
                                summary.encrypted,
                                summary.file_count,
                            );
                        }
                        Err(e) => {
                            eprintln!("backup-scheduler: backup run failed: {e}");
                        }
                    }
                }
            }
        }
    })
}
