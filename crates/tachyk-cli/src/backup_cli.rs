//! CLI subcommands for `tachyk backup` and `tachyk restore`.

use clap::Subcommand;
use std::path::{Path, PathBuf};
use tachyk_store::backup::{
    BackupCipher, BackupEncryptionKey, BackupOptions, BackupTarget, DEFAULT_BACKUP_KEY_ID,
    S3Client, S3ClientConfig, S3Credentials, create_backup, list_backups, prune_backups,
    restore_backup,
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
        /// Output machine-readable JSON list.
        #[arg(long)]
        json: bool,
    },
    /// Prune old backups in a local directory or S3 bucket/prefix, retaining the newest N archives.
    Prune {
        /// Local directory or S3 URI (e.g. ./backups or s3://my-bucket/cluster-a/).
        location: String,
        /// Number of most recent backups to retain.
        #[arg(long)]
        keep: usize,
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
) -> Result<Option<S3Client>, Box<dyn std::error::Error>> {
    if !matches!(target, BackupTarget::S3(_)) {
        return Ok(None);
    }
    let creds = S3Credentials::resolve(credentials_file)?;
    let cfg = S3ClientConfig {
        endpoint,
        region,
        force_path_style: if force_path_style { Some(true) } else { None },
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
            json,
        } => {
            let target = BackupTarget::parse(&destination)?;
            let s3_client = build_optional_s3_client(
                &target,
                s3_endpoint,
                s3_region,
                s3_credentials_file.as_deref(),
                s3_path_style,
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
            }
            Ok(())
        }
        BackupCmd::List {
            location,
            s3_endpoint,
            s3_region,
            s3_credentials_file,
            s3_path_style,
            json,
        } => {
            let target = BackupTarget::parse(&location)?;
            let s3_client = build_optional_s3_client(
                &target,
                s3_endpoint,
                s3_region,
                s3_credentials_file.as_deref(),
                s3_path_style,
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
            s3_endpoint,
            s3_region,
            s3_credentials_file,
            s3_path_style,
            json,
        } => {
            let target = BackupTarget::parse(&location)?;
            let s3_client = build_optional_s3_client(
                &target,
                s3_endpoint,
                s3_region,
                s3_credentials_file.as_deref(),
                s3_path_style,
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
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let target = BackupTarget::parse(&source)?;
    let s3_client = build_optional_s3_client(
        &target,
        s3_endpoint,
        s3_region,
        s3_credentials_file.as_deref(),
        s3_path_style,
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
