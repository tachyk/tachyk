//! CLI subcommands for `tachyk backup` and `tachyk restore`.

use clap::Subcommand;
use std::path::{Path, PathBuf};
use tachyk_store::backup::{
    BackupCipher, BackupEncryptionKey, BackupOptions, BackupTarget, DEFAULT_BACKUP_KEY_ID,
    ObjectLockMode, ObjectLockRetention, PolicyPruneSummary, PruneOptions, RetentionPolicy,
    S3Client, S3ClientConfig, S3Credentials, create_backup, list_backups, prune_backups,
    prune_backups_with_policy, restore_backup,
};

#[derive(Subcommand, Debug)]
pub enum BackupCmd {
    /// Create a consistent, optionally AEAD-encrypted backup archive to a local file or s3:// URI.
    Create {
        /// Destination local path/directory or S3 URI (e.g. ./backups/ or s3://my-bucket/cluster-a/).
        destination: String,
        /// Path to a 256-bit encryption key file for client-side AEAD backup encryption.
        #[arg(long, env = "TACHYK_BACKUP_ENCRYPTION_KEY_FILE")]
        encrypt_key_file: Option<PathBuf>,
        /// AEAD cipher suite when encrypting: aes-256-gcm | chacha20-poly1305.
        #[arg(long, default_value = "aes-256-gcm")]
        cipher: String,
        /// Additional PKI/certificate or configuration files/directories to include in the archive.
        #[arg(long = "include-path")]
        include_paths: Vec<PathBuf>,
        /// Custom S3-compatible endpoint URL (AWS S3, Cloudflare R2, Hetzner, Scaleway, MinIO).
        #[arg(long, env = "TACHYK_S3_ENDPOINT")]
        s3_endpoint: Option<String>,
        /// S3 region name (e.g. us-east-1, auto, eu-central-1, fr-par).
        #[arg(long, env = "TACHYK_S3_REGION", default_value = "us-east-1")]
        s3_region: String,
        /// Optional path to an S3 credentials file (JSON or INI/env KEY=VALUE format).
        #[arg(long, env = "TACHYK_S3_CREDENTIALS_FILE")]
        s3_credentials_file: Option<PathBuf>,
        /// Force S3 path-style addressing (default: enabled for custom endpoints, virtual-hosted for AWS).
        #[arg(long)]
        s3_path_style: bool,
        /// PEM bundle with additional CA certificates trusted for HTTPS S3 endpoints (for example a private CA). Also honored from TACHYK_S3_CA_FILE.
        #[arg(long, env = "TACHYK_S3_CA_FILE", value_name = "PEM")]
        s3_ca_file: Option<PathBuf>,
        /// Protect the uploaded S3 object with Object Lock retention for this many days (requires a bucket created with Object Lock enabled).
        #[arg(long, value_name = "DAYS")]
        object_lock_days: Option<u32>,
        /// Object Lock retention mode: GOVERNANCE or COMPLIANCE (used with --object-lock-days).
        #[arg(long, default_value = "GOVERNANCE", requires = "object_lock_days")]
        object_lock_mode: String,
        /// Output machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },
    /// List available backups in a local directory or S3 bucket/prefix.
    List {
        /// Local directory or S3 URI (e.g. ./backups or s3://my-bucket/cluster-a/).
        location: String,
        /// Custom S3-compatible endpoint URL.
        #[arg(long, env = "TACHYK_S3_ENDPOINT")]
        s3_endpoint: Option<String>,
        /// S3 region name.
        #[arg(long, env = "TACHYK_S3_REGION", default_value = "us-east-1")]
        s3_region: String,
        /// Optional path to an S3 credentials file.
        #[arg(long, env = "TACHYK_S3_CREDENTIALS_FILE")]
        s3_credentials_file: Option<PathBuf>,
        /// Force S3 path-style addressing.
        #[arg(long)]
        s3_path_style: bool,
        /// PEM bundle with additional CA certificates trusted for HTTPS S3 endpoints (for example a private CA). Also honored from TACHYK_S3_CA_FILE.
        #[arg(long, env = "TACHYK_S3_CA_FILE", value_name = "PEM")]
        s3_ca_file: Option<PathBuf>,
        /// Output machine-readable JSON list.
        #[arg(long)]
        json: bool,
    },
    /// Prune old backups in a local directory or S3 bucket/prefix by count or by tiered hourly/daily/weekly retention.
    Prune {
        /// Local directory or S3 URI (e.g. ./backups or s3://my-bucket/cluster-a/). PITR archives (manifest.json with snapshots/ and segments/) are pruned as PITR catalogs.
        location: String,
        /// Number of most recent backups to retain (count-based pruning).
        #[arg(long, conflicts_with = "keep_last")]
        keep: Option<usize>,
        /// Tiered retention: always keep the N newest backups.
        #[arg(long)]
        keep_last: Option<usize>,
        /// Tiered retention: keep the newest backup in each of the N most recent UTC hours that have a backup.
        #[arg(long)]
        keep_hourly: Option<usize>,
        /// Tiered retention: keep the newest backup in each of the N most recent UTC days that have a backup.
        #[arg(long)]
        keep_daily: Option<usize>,
        /// Tiered retention: keep the newest backup in each of the N most recent ISO weeks (Monday 00:00 UTC) that have a backup.
        #[arg(long)]
        keep_weekly: Option<usize>,
        /// Show which backups would be kept or deleted without deleting anything.
        #[arg(long)]
        dry_run: bool,
        /// Custom S3-compatible endpoint URL.
        #[arg(long, env = "TACHYK_S3_ENDPOINT")]
        s3_endpoint: Option<String>,
        /// S3 region name.
        #[arg(long, env = "TACHYK_S3_REGION", default_value = "us-east-1")]
        s3_region: String,
        /// Optional path to an S3 credentials file.
        #[arg(long, env = "TACHYK_S3_CREDENTIALS_FILE")]
        s3_credentials_file: Option<PathBuf>,
        /// Force S3 path-style addressing.
        #[arg(long)]
        s3_path_style: bool,
        /// PEM bundle with additional CA certificates trusted for HTTPS S3 endpoints (for example a private CA). Also honored from TACHYK_S3_CA_FILE.
        #[arg(long, env = "TACHYK_S3_CA_FILE", value_name = "PEM")]
        s3_ca_file: Option<PathBuf>,
        /// Output machine-readable JSON summary.
        #[arg(long)]
        json: bool,
    },
    /// Generate a fresh 256-bit backup encryption key file (mode 0600 on Unix).
    Keygen {
        /// Output path for the generated key file.
        #[arg(long)]
        out: PathBuf,
        /// Key identifier stored in encrypted backup headers.
        #[arg(long, default_value = DEFAULT_BACKUP_KEY_ID)]
        key_id: String,
    },
}

fn build_optional_s3_client(
    target: &BackupTarget,
    endpoint: Option<String>,
    region: String,
    credentials_file: Option<&Path>,
    force_path_style: bool,
    ca_file: Option<PathBuf>,
) -> Result<Option<S3Client>, Box<dyn std::error::Error>> {
    if !matches!(target, BackupTarget::S3(_)) {
        return Ok(None);
    }
    let creds = S3Credentials::resolve(credentials_file)?;
    let cfg = S3ClientConfig {
        endpoint,
        region,
        force_path_style: if force_path_style { Some(true) } else { None },
        ca_file,
        ..S3ClientConfig::default()
    };
    Ok(Some(S3Client::new(cfg, creds)?))
}

pub async fn run_backup_cmd(
    data_dir: &Path,
    cmd: BackupCmd,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        BackupCmd::Create {
            destination,
            encrypt_key_file,
            cipher,
            include_paths,
            s3_endpoint,
            s3_region,
            s3_credentials_file,
            s3_path_style,
            s3_ca_file,
            object_lock_days,
            object_lock_mode,
            json,
        } => {
            let target = BackupTarget::parse(&destination)?;
            let object_lock = match object_lock_days {
                Some(days) => {
                    if days == 0 {
                        return Err("--object-lock-days must be greater than zero".into());
                    }
                    if !matches!(target, BackupTarget::S3(_)) {
                        return Err("--object-lock-days requires an s3:// destination".into());
                    }
                    let mode = ObjectLockMode::parse(&object_lock_mode)?;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    Some(ObjectLockRetention::for_days(mode, days, now))
                }
                None => None,
            };
            let s3_client = build_optional_s3_client(
                &target,
                s3_endpoint,
                s3_region,
                s3_credentials_file.as_deref(),
                s3_path_style,
                s3_ca_file,
            )?;
            let encryption_key = match encrypt_key_file {
                Some(p) => Some(BackupEncryptionKey::from_file(&p)?),
                None => None,
            };
            let cipher = BackupCipher::parse(&cipher)?;
            let opts = BackupOptions {
                encryption_key,
                cipher,
                extra_paths: include_paths,
                object_lock,
            };
            let summary = create_backup(data_dir, &target, &opts, s3_client.as_ref()).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Backup created: {} ({} bytes, files={}, encrypted={}, sha256={})",
                    summary.destination,
                    summary.archive_size_bytes,
                    summary.file_count,
                    summary.encrypted,
                    summary.plaintext_sha256,
                );
                if let Some(lock) = object_lock {
                    println!(
                        "Object Lock: mode={} retain_until={}",
                        lock.mode,
                        lock.retain_until_rfc3339()
                    );
                }
            }
            Ok(())
        }
        BackupCmd::List {
            location,
            s3_endpoint,
            s3_region,
            s3_credentials_file,
            s3_path_style,
            s3_ca_file,
            json,
        } => {
            let target = BackupTarget::parse(&location)?;
            let s3_client = build_optional_s3_client(
                &target,
                s3_endpoint,
                s3_region,
                s3_credentials_file.as_deref(),
                s3_path_style,
                s3_ca_file,
            )?;
            let items = list_backups(&target, s3_client.as_ref()).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("No backups found at {location}");
            } else {
                println!(
                    "{:<22} {:>12} {:<10} LOCATION",
                    "MODIFIED", "SIZE", "ENCRYPTED"
                );
                for item in &items {
                    println!(
                        "{:<22} {:>12} {:<10} {}",
                        item.last_modified,
                        item.size_bytes,
                        if item.encrypted { "yes" } else { "no" },
                        item.location,
                    );
                }
            }
            Ok(())
        }
        BackupCmd::Prune {
            location,
            keep,
            keep_last,
            keep_hourly,
            keep_daily,
            keep_weekly,
            dry_run,
            s3_endpoint,
            s3_region,
            s3_credentials_file,
            s3_path_style,
            s3_ca_file,
            json,
        } => {
            let target = BackupTarget::parse(&location)?;
            let s3_client = build_optional_s3_client(
                &target,
                s3_endpoint,
                s3_region,
                s3_credentials_file.as_deref(),
                s3_path_style,
                s3_ca_file,
            )?;
            let tiered = keep_last.is_some()
                || keep_hourly.is_some()
                || keep_daily.is_some()
                || keep_weekly.is_some();
            if !tiered && !dry_run {
                let keep = keep.ok_or(
                    "specify --keep <N> or a tiered policy (--keep-last, --keep-hourly, --keep-daily, --keep-weekly)",
                )?;
                let summary = prune_backups(&target, keep, s3_client.as_ref()).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    println!(
                        "Pruned backups at {location}: kept={}, deleted={}",
                        summary.kept, summary.deleted
                    );
                }
                return Ok(());
            }
            let policy = RetentionPolicy {
                keep_last: keep_last.or(keep),
                keep_hourly,
                keep_daily,
                keep_weekly,
            };
            policy.validate()?;
            let summary = prune_backups_with_policy(
                &target,
                &PruneOptions { policy, dry_run },
                s3_client.as_ref(),
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                print_policy_prune_summary(&location, &summary);
            }
            Ok(())
        }
        BackupCmd::Keygen { out, key_id } => {
            let key = BackupEncryptionKey::generate(&key_id)?;
            key.write_to_file(&out)?;
            println!(
                "Generated 256-bit backup encryption key (key_id={}) -> {}",
                key.key_id(),
                out.display()
            );
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_restore_cmd(
    target_dir: &Path,
    source: String,
    encrypt_key_file: Option<PathBuf>,
    force: bool,
    s3_endpoint: Option<String>,
    s3_region: String,
    s3_credentials_file: Option<PathBuf>,
    s3_path_style: bool,
    s3_ca_file: Option<PathBuf>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let target = BackupTarget::parse(&source)?;
    let s3_client = build_optional_s3_client(
        &target,
        s3_endpoint,
        s3_region,
        s3_credentials_file.as_deref(),
        s3_path_style,
        s3_ca_file,
    )?;
    let encryption_key = match encrypt_key_file {
        Some(p) => Some(BackupEncryptionKey::from_file(&p)?),
        None => None,
    };
    let summary = restore_backup(
        &target,
        target_dir,
        encryption_key.as_ref(),
        force,
        s3_client.as_ref(),
    )
    .await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "Restored {} -> {} (files={}, encrypted={})",
            summary.source,
            summary.target_dir.display(),
            summary.restored_files,
            summary.encrypted,
        );
    }
    Ok(())
}

fn print_policy_prune_summary(location: &str, s: &PolicyPruneSummary) {
    let verb = if s.dry_run { "Would prune" } else { "Pruned" };
    println!(
        "{verb} {} backups at {location} ({}): kept={}, deleted={}{}{}",
        s.kind,
        s.policy.describe(),
        s.kept,
        s.deleted,
        if s.dry_run {
            " (dry-run, nothing deleted)"
        } else {
            ""
        },
        if s.skipped_locked.is_empty() {
            String::new()
        } else {
            format!(", skipped_locked={}", s.skipped_locked.len())
        }
    );
    for k in &s.kept_backups {
        let reasons: Vec<String> = k
            .reasons
            .iter()
            .map(|r| format!("{r:?}").to_lowercase())
            .collect();
        let why = if reasons.is_empty() {
            "object-lock".to_string()
        } else {
            reasons.join(",")
        };
        println!("  keep    {} ({why})", k.location);
    }
    for d in &s.deleted_locations {
        println!("  delete  {d}");
    }
    if s.kind == "pitr" {
        for seg in &s.kept_segments {
            println!("  keep    {seg} (wal segment needed by a retained snapshot)");
        }
        for seg in &s.deleted_segments {
            println!("  delete  {seg} (wal segment)");
        }
    }
    for l in &s.skipped_locked {
        println!(
            "  locked  {} (mode={}, retain_until={}, legal_hold={})",
            l.location,
            l.mode.as_deref().unwrap_or("-"),
            l.retain_until.as_deref().unwrap_or("-"),
            l.legal_hold
        );
    }
}
