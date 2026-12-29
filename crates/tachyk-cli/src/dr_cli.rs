//! CLI subcommands for Multi-Cluster Disaster Recovery (DR) Federation (`tachyk dr ...`).

use crate::sec_cli::ClientTlsOpts;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use clap::Subcommand;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tachyk_api::Endpoint;
use tachyk_store::backup::{
    BackupCipher, BackupEncryptionKey, S3Client, S3ClientConfig, S3Credentials, parse_duration_str,
};
use tachyk_store::dr::{
    DEFAULT_RPO_STALE_THRESHOLD_SECS, DR_INTERNAL_PREFIX, DR_SCHEMA_VERSION, DR_STATE_KEY, DrError,
    DrRole, DrState, DrStreamTarget, FailbackOptions, FailoverOptions, ReplicatedEntry,
    ReplicationBatch, apply_replication_batch, evaluate_dr_status, failback_rejoin,
    failover_standby, fence_cluster, init_dr_state, load_dr_state, publish_batch_to_stream,
    pull_batches_from_stream, read_stream_manifest,
};
use tachyk_store::{Store, StoreConfig};

#[derive(Subcommand, Debug)]
pub enum DrCmd {
    /// Initialize or update Multi-Cluster DR Federation role and monotonic fencing epoch.
    Init {
        /// Cluster role in the DR federation: primary | standby | fenced.
        #[arg(long)]
        role: String,
        /// Unique identifier for this cluster (e.g. eu-west-1).
        #[arg(long)]
        cluster_id: String,
        /// Shared DR federation identifier (must match across primary and standby).
        #[arg(long)]
        federation_id: String,
        /// Optional peer endpoint (tachyk serve address like 127.0.0.1:7443, s3:// URI, or local stream dir).
        #[arg(long)]
        peer: Option<String>,
        /// Initial monotonic fencing epoch (defaults to 1).
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        /// Output format: table | json.
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Replicate cluster state between primary and standby (direct tachyk-api/mTLS or encrypted S3/local stream).
    Replicate {
        /// Replication stream destination (when primary) or source (when standby): s3:// URI, local dir, or direct primary endpoint (host:port / unix://).
        #[arg(long)]
        target: Option<String>,
        /// Explicit replication source (standby pull from s3:// URI, local dir, or direct primary endpoint).
        #[arg(long)]
        source: Option<String>,
        /// Path to a 256-bit key file for client-side AEAD encryption/decryption of replication batches.
        #[arg(long, env = "TACHYK_BACKUP_ENCRYPTION_KEY_FILE")]
        encrypt_key_file: Option<PathBuf>,
        /// AEAD cipher suite when encrypting: aes-256-gcm | chacha20-poly1305.
        #[arg(long, default_value = "aes-256-gcm")]
        cipher: String,
        /// Force a full state snapshot instead of an incremental delta batch.
        #[arg(long)]
        full_snapshot: bool,
        /// Continuous replication polling interval (e.g. 5s, 30s). Ignored when --once is set.
        #[arg(long, default_value = "5s")]
        interval: String,
        /// Run a single replication cycle and exit.
        #[arg(long)]
        once: bool,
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
        /// PEM bundle with additional CA certificates trusted for HTTPS S3 endpoints (for example a private CA).
        #[arg(long, env = "TACHYK_S3_CA_FILE", value_name = "PEM")]
        s3_ca_file: Option<PathBuf>,
        /// Output format: table | json.
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Inspect DR federation role, fencing epoch, primary reachability, and RPO / revision lag.
    Status {
        /// Optional peer endpoint or replication stream (host:port, unix://, s3://, or local dir) to probe.
        #[arg(long)]
        peer: Option<String>,
        /// Maximum acceptable RPO lag in seconds before standby is reported unhealthy.
        #[arg(long, default_value_t = DEFAULT_RPO_STALE_THRESHOLD_SECS)]
        stale_threshold_secs: u64,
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
        /// PEM bundle with additional CA certificates trusted for HTTPS S3 endpoints (for example a private CA).
        #[arg(long, env = "TACHYK_S3_CA_FILE", value_name = "PEM")]
        s3_ca_file: Option<PathBuf>,
        /// Output format: table | json.
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Promote this standby cluster to primary with monotonic epoch advancement and old-primary fencing.
    Failover {
        /// Optional peer endpoint or shared stream (s3:// or local dir) to probe and update with the new epoch.
        #[arg(long)]
        peer: Option<String>,
        /// Validate and print the failover plan without mutating local state or the stream.
        #[arg(long)]
        dry_run: bool,
        /// Force failover even if the primary appears reachable or this cluster is fenced.
        #[arg(long)]
        force: bool,
        /// Reason recorded in the fencing audit record.
        #[arg(long, default_value = "controlled DR failover")]
        reason: String,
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
        /// PEM bundle with additional CA certificates trusted for HTTPS S3 endpoints (for example a private CA).
        #[arg(long, env = "TACHYK_S3_CA_FILE", value_name = "PEM")]
        s3_ca_file: Option<PathBuf>,
        /// Output format: table | json.
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Rejoin a recovered former primary as standby, replay post-failover state, and optionally switch back.
    Failback {
        /// Active primary replication stream (s3:// URI or local dir).
        #[arg(long)]
        primary: String,
        /// Validate and print the failback plan without mutating state.
        #[arg(long)]
        dry_run: bool,
        /// After converging state as standby, perform a planned switchback to Primary at epoch + 1.
        #[arg(long)]
        switchback: bool,
        /// Path to a 256-bit key file for decrypting/encrypting replication batches.
        #[arg(long, env = "TACHYK_BACKUP_ENCRYPTION_KEY_FILE")]
        encrypt_key_file: Option<PathBuf>,
        /// AEAD cipher suite when publishing switchback snapshot: aes-256-gcm | chacha20-poly1305.
        #[arg(long, default_value = "aes-256-gcm")]
        cipher: String,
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
        /// PEM bundle with additional CA certificates trusted for HTTPS S3 endpoints (for example a private CA).
        #[arg(long, env = "TACHYK_S3_CA_FILE", value_name = "PEM")]
        s3_ca_file: Option<PathBuf>,
        /// Output format: table | json.
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Explicitly fence this cluster to prevent split-brain writes or replication publishes.
    Fence {
        /// Reason for fencing the cluster.
        #[arg(long, default_value = "manual operator fence")]
        reason: String,
        /// Optional new epoch (must be >= current epoch).
        #[arg(long)]
        epoch: Option<u64>,
        /// Output format: table | json.
        #[arg(long, default_value = "table")]
        format: String,
    },
}

fn is_direct_api_endpoint(spec: &str) -> bool {
    let trimmed = spec.trim();
    if trimmed.starts_with("s3://") || trimmed.starts_with('/') || trimmed.starts_with('.') {
        return false;
    }
    trimmed.starts_with("unix://")
        || trimmed.starts_with("tcp://")
        || (trimmed.contains(':') && !trimmed.contains('/'))
}

fn build_optional_s3_client(
    target: &DrStreamTarget,
    s3_endpoint: Option<String>,
    s3_region: String,
    s3_credentials_file: Option<&Path>,
    s3_path_style: bool,
    s3_ca_file: Option<&Path>,
) -> Result<Option<S3Client>, Box<dyn std::error::Error>> {
    if matches!(target, DrStreamTarget::S3(_)) {
        let creds = S3Credentials::resolve(s3_credentials_file)?;
        let cfg = S3ClientConfig {
            endpoint: s3_endpoint,
            region: s3_region,
            force_path_style: if s3_path_style { Some(true) } else { None },
            timeout: Duration::from_secs(60),
            ca_file: s3_ca_file.map(Path::to_path_buf),
        };
        Ok(Some(S3Client::new(cfg, creds)?))
    } else {
        Ok(None)
    }
}

async fn pull_direct_from_primary(
    store: &Store,
    data_dir: &Path,
    endpoint_spec: &str,
    tls: &ClientTlsOpts,
    full_snapshot: bool,
) -> Result<tachyk_store::dr::ReplicationApplyReport, Box<dyn std::error::Error>> {
    let local_state = load_dr_state(store, data_dir)?.ok_or(DrError::NotInitialized)?;
    let ep = Endpoint::parse(endpoint_spec)?;
    let mut client = tls.connect(&ep).await?;

    let remote_state_entry = client.get(DR_STATE_KEY).await?.ok_or(
        "remote primary does not have DR federation initialized (_tachyk/dr/state missing)",
    )?;
    let remote_state: DrState = serde_json::from_slice(&remote_state_entry.value)?;
    if remote_state.role != DrRole::Primary {
        return Err(format!(
            "remote cluster '{}' has role '{}', expected 'primary'",
            remote_state.cluster_id, remote_state.role
        )
        .into());
    }

    let remote_status = client.status().await?;
    let all_remote = client.list_prefix(b"").await?;
    let since_rev = if full_snapshot {
        0
    } else {
        local_state.last_replicated_revision
    };
    let is_full = full_snapshot || since_rev == 0;

    let mut entries = Vec::new();
    let mut remote_keys = BTreeSet::new();
    for e in all_remote {
        if e.key.starts_with(DR_INTERNAL_PREFIX) {
            continue;
        }
        remote_keys.insert(e.key.to_vec());
        if is_full || e.mod_revision > since_rev {
            entries.push(ReplicatedEntry {
                key_b64: B64.encode(&e.key),
                value_b64: B64.encode(&e.value),
                source_revision: e.mod_revision,
            });
        }
    }

    let mut deleted_keys_b64 = Vec::new();
    for local_e in store.list_prefix_raw(b"") {
        if local_e.key.starts_with(DR_INTERNAL_PREFIX) {
            continue;
        }
        if !remote_keys.contains(local_e.key.as_ref()) {
            deleted_keys_b64.push(B64.encode(&local_e.key));
        }
    }

    let (crc, sha) = ReplicationBatch::compute_integrity(&entries, &deleted_keys_b64);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let batch = ReplicationBatch {
        version: DR_SCHEMA_VERSION,
        federation_id: remote_state.federation_id,
        source_cluster_id: remote_state.cluster_id,
        epoch: remote_state.epoch,
        from_revision: since_rev,
        to_revision: remote_status.revision,
        created_at_unix_secs: now,
        full_snapshot: is_full,
        entries,
        deleted_keys_b64,
        payload_crc32: crc,
        payload_sha256: sha,
    };

    let rep = apply_replication_batch(store, data_dir, &batch)?;
    Ok(rep)
}

async fn probe_remote_primary(
    endpoint_spec: &str,
    tls: &ClientTlsOpts,
) -> (Option<bool>, Option<u64>) {
    let Ok(ep) = Endpoint::parse(endpoint_spec) else {
        return (Some(false), None);
    };
    let Ok(mut client) = tls.connect(&ep).await else {
        return (Some(false), None);
    };
    match client.status().await {
        Ok(st) => (Some(true), Some(st.revision)),
        Err(_) => (Some(false), None),
    }
}

pub async fn run_dr_cmd(
    cmd: DrCmd,
    data_dir: &Path,
    tls: &ClientTlsOpts,
) -> Result<(), Box<dyn std::error::Error>> {
    let store = Store::open(data_dir, StoreConfig::default())?;

    match cmd {
        DrCmd::Init {
            role,
            cluster_id,
            federation_id,
            peer,
            epoch,
            format,
        } => {
            let parsed_role: DrRole = role.parse()?;
            let state = init_dr_state(
                &store,
                data_dir,
                cluster_id,
                federation_id,
                parsed_role,
                epoch,
                peer,
            )?;
            if format.eq_ignore_ascii_case("json") {
                println!("{}", serde_json::to_string_pretty(&state)?);
            } else {
                println!(
                    "DR federation initialized: cluster={} federation={} role={} epoch={} peer={}",
                    state.cluster_id,
                    state.federation_id,
                    state.role,
                    state.epoch,
                    state.peer_endpoint.as_deref().unwrap_or("<none>")
                );
            }
        }
        DrCmd::Replicate {
            target,
            source,
            encrypt_key_file,
            cipher,
            full_snapshot,
            interval,
            once,
            s3_endpoint,
            s3_region,
            s3_credentials_file,
            s3_path_style,
            s3_ca_file,
            format,
        } => {
            let state = load_dr_state(&store, data_dir)?.ok_or(DrError::NotInitialized)?;
            let enc_key = match encrypt_key_file {
                Some(p) => Some(BackupEncryptionKey::from_file(&p)?),
                None => None,
            };
            let parsed_cipher = BackupCipher::parse(&cipher)?;
            let poll_interval = parse_duration_str(&interval)?;
            let effective_peer = match state.role {
                DrRole::Primary => target
                    .or(source)
                    .or(state.peer_endpoint.clone())
                    .ok_or("specify --target <s3://...|dir> or configure --peer during `tachyk dr init`")?,
                DrRole::Standby => source
                    .or(target)
                    .or(state.peer_endpoint.clone())
                    .ok_or("specify --source <host:port|s3://...|dir> or configure --peer during `tachyk dr init`")?,
                DrRole::Fenced => {
                    return Err(DrError::ClusterFenced {
                        epoch: state.epoch,
                        reason: state
                            .fenced_reason
                            .unwrap_or_else(|| "cluster is fenced".into()),
                    }
                    .into());
                }
            };

            let mut prev_keys: Option<BTreeSet<Vec<u8>>> = None;
            loop {
                match state.role {
                    DrRole::Primary => {
                        let stream_target = DrStreamTarget::parse(&effective_peer)?;
                        let s3 = build_optional_s3_client(
                            &stream_target,
                            s3_endpoint.clone(),
                            s3_region.clone(),
                            s3_credentials_file.as_deref(),
                            s3_path_style,
                            s3_ca_file.as_deref(),
                        )?;
                        let rep = publish_batch_to_stream(
                            &store,
                            data_dir,
                            &stream_target,
                            s3.as_ref(),
                            enc_key.as_ref(),
                            parsed_cipher,
                            full_snapshot && prev_keys.is_none(),
                            prev_keys.as_ref(),
                        )
                        .await?;
                        prev_keys = Some(
                            store
                                .list_prefix_raw(b"")
                                .into_iter()
                                .filter(|e| !e.key.starts_with(DR_INTERNAL_PREFIX))
                                .map(|e| e.key.to_vec())
                                .collect(),
                        );
                        if format.eq_ignore_ascii_case("json") {
                            println!("{}", serde_json::to_string_pretty(&rep)?);
                        } else {
                            println!(
                                "Replicated primary batch -> {} (segment={} epoch={} rev={}..{} entries={} deleted={} encrypted={})",
                                rep.target,
                                rep.object_name,
                                rep.epoch,
                                rep.from_revision,
                                rep.to_revision,
                                rep.entry_count,
                                rep.deleted_count,
                                rep.encrypted
                            );
                        }
                    }
                    DrRole::Standby => {
                        if is_direct_api_endpoint(&effective_peer) {
                            let rep = pull_direct_from_primary(
                                &store,
                                data_dir,
                                &effective_peer,
                                tls,
                                full_snapshot,
                            )
                            .await?;
                            if format.eq_ignore_ascii_case("json") {
                                println!("{}", serde_json::to_string_pretty(&rep)?);
                            } else {
                                println!(
                                    "Replicated direct from {} (epoch={} rev={}..{} puts={} deletes={} local_rev={})",
                                    rep.source_cluster_id,
                                    rep.epoch,
                                    rep.from_revision,
                                    rep.to_revision,
                                    rep.applied_puts,
                                    rep.applied_deletes,
                                    rep.local_revision_after
                                );
                            }
                        } else {
                            let stream_target = DrStreamTarget::parse(&effective_peer)?;
                            let s3 = build_optional_s3_client(
                                &stream_target,
                                s3_endpoint.clone(),
                                s3_region.clone(),
                                s3_credentials_file.as_deref(),
                                s3_path_style,
                                s3_ca_file.as_deref(),
                            )?;
                            let rep = pull_batches_from_stream(
                                &store,
                                data_dir,
                                &stream_target,
                                s3.as_ref(),
                                enc_key.as_ref(),
                            )
                            .await?;
                            if format.eq_ignore_ascii_case("json") {
                                println!("{}", serde_json::to_string_pretty(&rep)?);
                            } else {
                                println!(
                                    "Pulled from {} (epoch={} segments={} puts={} deletes={} replicated_rev={} local_rev={})",
                                    rep.source,
                                    rep.epoch,
                                    rep.segments_applied,
                                    rep.total_puts,
                                    rep.total_deletes,
                                    rep.last_replicated_revision,
                                    rep.local_revision_after
                                );
                            }
                        }
                    }
                    DrRole::Fenced => unreachable!(),
                }

                if once {
                    break;
                }
                tokio::time::sleep(poll_interval).await;
            }
        }
        DrCmd::Status {
            peer,
            stale_threshold_secs,
            s3_endpoint,
            s3_region,
            s3_credentials_file,
            s3_path_style,
            s3_ca_file,
            format,
        } => {
            let state = load_dr_state(&store, data_dir)?.ok_or(DrError::NotInitialized)?;
            let effective_peer = peer.or(state.peer_endpoint);
            let mut manifest_hint = None;
            let mut primary_reachable = None;
            let mut primary_rev_hint = None;

            if let Some(ref spec) = effective_peer {
                if is_direct_api_endpoint(spec) {
                    let (reach, rev) = probe_remote_primary(spec, tls).await;
                    primary_reachable = reach;
                    primary_rev_hint = rev;
                } else if let Ok(stream_target) = DrStreamTarget::parse(spec)
                    && let Ok(s3) = build_optional_s3_client(
                        &stream_target,
                        s3_endpoint,
                        s3_region,
                        s3_credentials_file.as_deref(),
                        s3_path_style,
                        s3_ca_file.as_deref(),
                    )
                    && let Ok(Some(m)) = read_stream_manifest(&stream_target, s3.as_ref()).await
                {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    primary_reachable =
                        Some(now.saturating_sub(m.updated_at_unix_secs) <= stale_threshold_secs);
                    manifest_hint = Some(m);
                }
            }

            let report = evaluate_dr_status(
                &store,
                data_dir,
                manifest_hint.as_ref(),
                primary_reachable,
                primary_rev_hint,
                stale_threshold_secs,
            )?;

            if format.eq_ignore_ascii_case("json") {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{:<18} {:<16} {:<10} {:<7} {:<10} {:<10} {:<10} {:<9}",
                    "CLUSTER",
                    "FEDERATION",
                    "ROLE",
                    "EPOCH",
                    "LOCAL_REV",
                    "REV_LAG",
                    "RPO_LAG",
                    "HEALTHY"
                );
                println!(
                    "{:<18} {:<16} {:<10} {:<7} {:<10} {:<10} {:<10} {:<9}",
                    report.cluster_id,
                    report.federation_id,
                    report.role,
                    report.epoch,
                    report.local_revision,
                    report.revision_lag,
                    format!("{}s", report.rpo_lag_seconds),
                    report.healthy
                );
                if let Some(reason) = &report.fenced_reason {
                    println!("Fenced reason: {reason}");
                }
            }
        }
        DrCmd::Failover {
            peer,
            dry_run,
            force,
            reason,
            s3_endpoint,
            s3_region,
            s3_credentials_file,
            s3_path_style,
            s3_ca_file,
            format,
        } => {
            let state = load_dr_state(&store, data_dir)?.ok_or(DrError::NotInitialized)?;
            let effective_peer = peer.or(state.peer_endpoint);
            let mut primary_reachable = None;
            let mut stream_bundle: Option<(DrStreamTarget, Option<S3Client>)> = None;

            if let Some(ref spec) = effective_peer {
                if is_direct_api_endpoint(spec) {
                    let (reach, _) = probe_remote_primary(spec, tls).await;
                    primary_reachable = reach;
                } else {
                    let target = DrStreamTarget::parse(spec)?;
                    let s3 = build_optional_s3_client(
                        &target,
                        s3_endpoint,
                        s3_region,
                        s3_credentials_file.as_deref(),
                        s3_path_style,
                        s3_ca_file.as_deref(),
                    )?;
                    stream_bundle = Some((target, s3));
                }
            }

            let opts = FailoverOptions {
                dry_run,
                force,
                primary_reachable,
                stale_threshold_secs: DEFAULT_RPO_STALE_THRESHOLD_SECS,
                reason,
            };

            let report = match stream_bundle {
                Some((ref t, ref s3)) => {
                    failover_standby(&store, data_dir, &opts, Some((t, s3.as_ref()))).await?
                }
                None => failover_standby(&store, data_dir, &opts, None).await?,
            };

            if format.eq_ignore_ascii_case("json") {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.dry_run {
                println!(
                    "[dry-run] Would promote '{}' from {} (epoch {}) to primary (epoch {}), fencing '{}'",
                    report.cluster_id,
                    report.previous_role,
                    report.previous_epoch,
                    report.new_epoch,
                    report.fenced_primary_id.as_deref().unwrap_or("<unknown>")
                );
            } else {
                println!(
                    "Failover complete: cluster='{}' role={} epoch={}->{} local_rev={}->{} live_keys={} stream_updated={}",
                    report.cluster_id,
                    report.new_role,
                    report.previous_epoch,
                    report.new_epoch,
                    report.local_revision_before,
                    report.local_revision_after,
                    report.live_keys,
                    report.stream_updated
                );
            }
        }
        DrCmd::Failback {
            primary,
            dry_run,
            switchback,
            encrypt_key_file,
            cipher,
            s3_endpoint,
            s3_region,
            s3_credentials_file,
            s3_path_style,
            s3_ca_file,
            format,
        } => {
            let target = DrStreamTarget::parse(&primary)?;
            let s3 = build_optional_s3_client(
                &target,
                s3_endpoint,
                s3_region,
                s3_credentials_file.as_deref(),
                s3_path_style,
                s3_ca_file.as_deref(),
            )?;
            let key = match encrypt_key_file {
                Some(p) => Some(BackupEncryptionKey::from_file(&p)?),
                None => None,
            };
            let parsed_cipher = BackupCipher::parse(&cipher)?;
            let opts = FailbackOptions {
                dry_run,
                switchback,
                decrypt_key: key.clone(),
                encrypt_key: key,
                cipher: parsed_cipher,
            };
            let report = failback_rejoin(&store, data_dir, &opts, (&target, s3.as_ref())).await?;
            if format.eq_ignore_ascii_case("json") {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.dry_run {
                println!(
                    "[dry-run] Would failback '{}' from {} (epoch {}) against active primary '{}' -> final role={} epoch={}",
                    report.cluster_id,
                    report.previous_role,
                    report.previous_epoch,
                    report.active_primary_id,
                    report.final_role,
                    report.final_epoch
                );
            } else {
                println!(
                    "Failback complete: cluster='{}' role={} epoch={}->{} segments={} puts={} deletes={} switchback={}",
                    report.cluster_id,
                    report.final_role,
                    report.previous_epoch,
                    report.final_epoch,
                    report.segments_replayed,
                    report.entries_applied,
                    report.entries_deleted,
                    report.switched_back_to_primary
                );
            }
        }
        DrCmd::Fence {
            reason,
            epoch,
            format,
        } => {
            let state = fence_cluster(&store, data_dir, epoch, reason)?;
            if format.eq_ignore_ascii_case("json") {
                println!("{}", serde_json::to_string_pretty(&state)?);
            } else {
                println!(
                    "Cluster fenced: cluster={} role={} epoch={} reason={}",
                    state.cluster_id,
                    state.role,
                    state.epoch,
                    state.fenced_reason.as_deref().unwrap_or("")
                );
            }
        }
    }

    Ok(())
}
