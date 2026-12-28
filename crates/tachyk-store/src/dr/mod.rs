//! Multi-Cluster Disaster Recovery (DR) Federation for `tachyk`.
//!
//! Architecture grounded in real-world active-passive DR patterns (CockroachDB Physical Cluster
//! Replication, Litestream continuous WAL/S3 streaming, Karmada cluster failover, and monotonic
//! fencing epochs):
//! - **Cluster Roles & Monotonic Fencing Epochs**: Each cluster tracks `Primary`, `Standby`, or
//!   `Fenced` role alongside a monotonically increasing `epoch` token persisted in both the
//!   MVCC store (`_tachyk/dr/state`) and `<data-dir>/dr-state.json`. Any replication batch or
//!   publish carrying `epoch < local.epoch` is rejected to prevent split-brain divergence.
//! - **Incremental & Snapshot State Replication**: Supports both direct store/API replication and
//!   S3-compatible (or local directory) object streams reusing `tachyk-store::backup` SigV4 and
//!   client-side AEAD (`AES-256-GCM` / `ChaCha20-Poly1305`), with per-batch CRC32 + SHA-256
//!   integrity verification before any state mutation.
//! - **Controlled Failover & Failback**: Atomic standby promotion with `--dry-run` / `--force`,
//!   old-primary fencing, monotonic local revisions, and zero-data-loss failback/resync with
//!   optional planned switchback.
//! - **Observability**: Built-in Prometheus metrics for role, epoch, RPO lag, revision lag,
//!   replication throughput, failovers, failbacks, and split-brain fence rejections.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use crc32fast::Hasher as Crc32Hasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

use crate::backup::{
    BackupCipher, BackupEncryptionKey, BackupError, S3Client, S3Location, decrypt_backup_payload,
    encrypt_backup_payload, is_encrypted_backup,
};
use crate::{Store, StoreError};

/// MVCC store key holding the cluster's local DR federation state.
pub const DR_STATE_KEY: &[u8] = b"_tachyk/dr/state";

/// Prefix reserved for internal DR metadata (never replicated across clusters).
pub const DR_INTERNAL_PREFIX: &[u8] = b"_tachyk/dr/";

/// Local mirror file inside the cluster data directory for fast DR state inspection.
pub const DR_STATE_FILENAME: &str = "dr-state.json";

/// Manifest filename inside a shared S3 or local-directory DR replication stream.
pub const DR_MANIFEST_FILENAME: &str = "dr-manifest.json";

/// Current schema version for DR replication batches and manifests.
pub const DR_SCHEMA_VERSION: u32 = 1;

/// Default staleness threshold (seconds) used when evaluating standby RPO health.
pub const DEFAULT_RPO_STALE_THRESHOLD_SECS: u64 = 60;

/// Errors returned by DR federation operations.
#[derive(Debug, Error)]
pub enum DrError {
    #[error("DR federation is not initialized for this cluster; run `tachyk dr init` first")]
    NotInitialized,
    #[error("invalid DR role '{0}' (expected: primary, standby, fenced)")]
    InvalidRole(String),
    #[error("invalid DR stream target '{0}'")]
    InvalidTarget(String),
    #[error(
        "split-brain fence: rejected stale epoch {incoming} (current cluster epoch is {current})"
    )]
    StaleEpoch { incoming: u64, current: u64 },
    #[error("cluster is fenced at epoch {epoch}: {reason}")]
    ClusterFenced { epoch: u64, reason: String },
    #[error("federation ID mismatch: expected '{expected}', got '{actual}'")]
    FederationMismatch { expected: String, actual: String },
    #[error(
        "primary cluster '{primary_id}' is still reachable (last heartbeat {last_heartbeat_age_secs}s ago); pass --force to override"
    )]
    PrimaryStillReachable {
        primary_id: String,
        last_heartbeat_age_secs: u64,
    },
    #[error("operation requires role {expected}, but cluster is currently {actual}")]
    WrongRole { expected: String, actual: String },
    #[error("replication batch integrity verification failed: {0}")]
    IntegrityMismatch(String),
    #[error("replication batch is encrypted; provide --encrypt-key-file to decrypt")]
    EncryptionKeyRequired,
    #[error("S3 client is required for s3:// replication targets")]
    S3ClientRequired,
    #[error("DR stream manifest not found at target")]
    ManifestNotFound,
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("backup/S3/crypto error: {0}")]
    Backup(#[from] BackupError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Role of a cluster in a Multi-Cluster DR Federation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DrRole {
    Primary,
    Standby,
    Fenced,
}

impl DrRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Standby => "standby",
            Self::Fenced => "fenced",
        }
    }

    fn metric_code(self) -> u64 {
        match self {
            Self::Primary => 1,
            Self::Standby => 2,
            Self::Fenced => 3,
        }
    }
}

impl fmt::Display for DrRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DrRole {
    type Err = DrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "primary" => Ok(Self::Primary),
            "standby" => Ok(Self::Standby),
            "fenced" => Ok(Self::Fenced),
            other => Err(DrError::InvalidRole(other.to_string())),
        }
    }
}

/// Persisted DR federation state for a single cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrState {
    pub version: u32,
    pub cluster_id: String,
    pub federation_id: String,
    pub role: DrRole,
    pub epoch: u64,
    pub peer_cluster_id: Option<String>,
    pub peer_endpoint: Option<String>,
    pub last_replicated_revision: u64,
    pub last_primary_revision: u64,
    pub last_sync_unix_secs: u64,
    pub last_primary_heartbeat_unix_secs: u64,
    pub fenced_reason: Option<String>,
    pub updated_at_unix_secs: u64,
}

/// A single replicated key-value entry in a replication batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedEntry {
    pub key_b64: String,
    pub value_b64: String,
    pub source_revision: u64,
}

/// Integrity-verified incremental or full-snapshot replication batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationBatch {
    pub version: u32,
    pub federation_id: String,
    pub source_cluster_id: String,
    pub epoch: u64,
    pub from_revision: u64,
    pub to_revision: u64,
    pub created_at_unix_secs: u64,
    pub full_snapshot: bool,
    pub entries: Vec<ReplicatedEntry>,
    pub deleted_keys_b64: Vec<String>,
    pub payload_crc32: u32,
    pub payload_sha256: String,
}

impl ReplicationBatch {
    /// Computes deterministic CRC32 and SHA-256 digests over entries and deletions.
    pub fn compute_integrity(
        entries: &[ReplicatedEntry],
        deleted_keys_b64: &[String],
    ) -> (u32, String) {
        let mut crc = Crc32Hasher::new();
        let mut sha = Sha256::new();

        for entry in entries {
            let line = format!(
                "P:{}:{}:{}\n",
                entry.key_b64, entry.value_b64, entry.source_revision
            );
            crc.update(line.as_bytes());
            sha.update(line.as_bytes());
        }
        for key in deleted_keys_b64 {
            let line = format!("D:{key}\n");
            crc.update(line.as_bytes());
            sha.update(line.as_bytes());
        }

        let digest = sha.finalize();
        (crc.finalize(), hex_encode(&digest))
    }

    /// Verifies that the embedded CRC32 and SHA-256 match the batch payload.
    pub fn verify_integrity(&self) -> Result<(), DrError> {
        let (crc, sha) = Self::compute_integrity(&self.entries, &self.deleted_keys_b64);
        if crc != self.payload_crc32 {
            return Err(DrError::IntegrityMismatch(format!(
                "CRC32 mismatch: expected {:#010x}, computed {:#010x}",
                self.payload_crc32, crc
            )));
        }
        if sha != self.payload_sha256 {
            return Err(DrError::IntegrityMismatch(format!(
                "SHA-256 mismatch: expected {}, computed {}",
                self.payload_sha256, sha
            )));
        }
        Ok(())
    }

    /// Encodes the batch as JSON, optionally wrapping it in an AEAD-encrypted `TKBK0001` container.
    pub fn encode(
        &self,
        key: Option<&BackupEncryptionKey>,
        cipher: BackupCipher,
    ) -> Result<Vec<u8>, DrError> {
        self.verify_integrity()?;
        let json = serde_json::to_vec(self).map_err(|e| DrError::Serialization(e.to_string()))?;
        match key {
            Some(k) => Ok(encrypt_backup_payload(&json, k, cipher)?),
            None => Ok(json),
        }
    }

    /// Decodes a raw or AEAD-encrypted replication batch and verifies its integrity.
    pub fn decode(
        bytes: &[u8],
        key: Option<&BackupEncryptionKey>,
    ) -> Result<(Self, bool), DrError> {
        let (plaintext, encrypted) = if is_encrypted_backup(bytes) {
            let k = key.ok_or(DrError::EncryptionKeyRequired)?;
            let (pt, _hdr) = decrypt_backup_payload(bytes, k)?;
            (pt, true)
        } else {
            (bytes.to_vec(), false)
        };
        let batch: Self = serde_json::from_slice(&plaintext)
            .map_err(|e| DrError::Serialization(e.to_string()))?;
        batch.verify_integrity()?;
        Ok((batch, encrypted))
    }
}

/// Record of a cluster fenced during failover or incident response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FencedClusterRecord {
    pub cluster_id: String,
    pub fenced_at_epoch: u64,
    pub reason: String,
    pub fenced_at_unix_secs: u64,
}

/// Metadata for a single replication segment published to a shared stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrSegmentMeta {
    pub object_name: String,
    pub epoch: u64,
    pub from_revision: u64,
    pub to_revision: u64,
    pub full_snapshot: bool,
    pub entry_count: usize,
    pub deleted_count: usize,
    pub payload_crc32: u32,
    pub payload_sha256: String,
    pub encrypted: bool,
    pub created_at_unix_secs: u64,
}

/// Shared replication stream manifest stored in S3 or a local directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrManifest {
    pub version: u32,
    pub federation_id: String,
    pub primary_cluster_id: String,
    pub epoch: u64,
    pub latest_revision: u64,
    pub updated_at_unix_secs: u64,
    pub fenced_clusters: Vec<FencedClusterRecord>,
    pub segments: Vec<DrSegmentMeta>,
}

/// Parsed object-store or local-directory replication stream target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrStreamTarget {
    LocalDir(PathBuf),
    S3(S3Location),
}

impl DrStreamTarget {
    pub fn parse(raw: &str) -> Result<Self, DrError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DrError::InvalidTarget("empty replication target".into()));
        }
        if trimmed.starts_with("s3://") {
            let loc = S3Location::parse(trimmed)?;
            Ok(Self::S3(loc))
        } else {
            Ok(Self::LocalDir(PathBuf::from(trimmed)))
        }
    }

    pub fn display_uri(&self) -> String {
        match self {
            Self::LocalDir(p) => p.display().to_string(),
            Self::S3(loc) => loc.to_uri(),
        }
    }

    fn object_key(&self, filename: &str) -> String {
        match self {
            Self::LocalDir(_) => filename.to_string(),
            Self::S3(loc) => {
                let prefix = loc.key.trim_matches('/');
                if prefix.is_empty() {
                    filename.to_string()
                } else {
                    format!("{prefix}/{filename}")
                }
            }
        }
    }
}

/// Result of applying a single replication batch to a standby cluster.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicationApplyReport {
    pub federation_id: String,
    pub source_cluster_id: String,
    pub epoch: u64,
    pub from_revision: u64,
    pub to_revision: u64,
    pub full_snapshot: bool,
    pub applied_puts: usize,
    pub applied_deletes: usize,
    pub local_revision_before: u64,
    pub local_revision_after: u64,
    pub payload_sha256: String,
}

/// Result of publishing a batch from primary to a replication stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishReport {
    pub target: String,
    pub object_name: String,
    pub epoch: u64,
    pub from_revision: u64,
    pub to_revision: u64,
    pub full_snapshot: bool,
    pub entry_count: usize,
    pub deleted_count: usize,
    pub encrypted: bool,
    pub bytes_written: usize,
    pub payload_sha256: String,
}

/// Result of pulling and applying pending batches from a replication stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullReport {
    pub source: String,
    pub epoch: u64,
    pub segments_applied: usize,
    pub total_puts: usize,
    pub total_deletes: usize,
    pub last_replicated_revision: u64,
    pub local_revision_after: u64,
}

/// Health and RPO lag status report for `tachyk dr status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrStatusReport {
    pub cluster_id: String,
    pub federation_id: String,
    pub role: DrRole,
    pub epoch: u64,
    pub peer_cluster_id: Option<String>,
    pub peer_endpoint: Option<String>,
    pub local_revision: u64,
    pub last_replicated_revision: u64,
    pub primary_revision: u64,
    pub revision_lag: u64,
    pub rpo_lag_seconds: u64,
    pub primary_reachable: Option<bool>,
    pub last_sync_unix_secs: u64,
    pub fenced_reason: Option<String>,
    pub healthy: bool,
}

/// Options controlling `failover_standby`.
#[derive(Debug, Clone)]
pub struct FailoverOptions {
    pub dry_run: bool,
    pub force: bool,
    pub primary_reachable: Option<bool>,
    pub stale_threshold_secs: u64,
    pub reason: String,
}

impl Default for FailoverOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            force: false,
            primary_reachable: None,
            stale_threshold_secs: DEFAULT_RPO_STALE_THRESHOLD_SECS,
            reason: "controlled DR failover".to_string(),
        }
    }
}

/// Summary returned by `failover_standby`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverReport {
    pub applied: bool,
    pub dry_run: bool,
    pub cluster_id: String,
    pub federation_id: String,
    pub previous_role: DrRole,
    pub new_role: DrRole,
    pub previous_epoch: u64,
    pub new_epoch: u64,
    pub fenced_primary_id: Option<String>,
    pub local_revision_before: u64,
    pub local_revision_after: u64,
    pub live_keys: usize,
    pub stream_updated: bool,
}

/// Options controlling `failback_rejoin`.
#[derive(Debug, Clone, Default)]
pub struct FailbackOptions {
    pub dry_run: bool,
    pub switchback: bool,
    pub decrypt_key: Option<BackupEncryptionKey>,
    pub encrypt_key: Option<BackupEncryptionKey>,
    pub cipher: BackupCipher,
}

/// Summary returned by `failback_rejoin`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailbackReport {
    pub applied: bool,
    pub dry_run: bool,
    pub cluster_id: String,
    pub federation_id: String,
    pub previous_role: DrRole,
    pub final_role: DrRole,
    pub previous_epoch: u64,
    pub final_epoch: u64,
    pub active_primary_id: String,
    pub segments_replayed: usize,
    pub entries_applied: usize,
    pub entries_deleted: usize,
    pub local_revision_after: u64,
    pub switched_back_to_primary: bool,
}

/// Snapshot of global Prometheus DR federation metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DrMetricsSnapshot {
    pub role_code: u64,
    pub epoch: u64,
    pub rpo_lag_seconds: u64,
    pub revision_lag: u64,
    pub replications_success: u64,
    pub replications_error: u64,
    pub replicated_entries_total: u64,
    pub failovers_success: u64,
    pub failovers_error: u64,
    pub failbacks_success: u64,
    pub failbacks_error: u64,
    pub fenced_rejections_total: u64,
}

static DR_ROLE_CODE: AtomicU64 = AtomicU64::new(0);
static DR_EPOCH: AtomicU64 = AtomicU64::new(0);
static DR_RPO_LAG_SECS: AtomicU64 = AtomicU64::new(0);
static DR_REVISION_LAG: AtomicU64 = AtomicU64::new(0);
static DR_REPLICATIONS_SUCCESS: AtomicU64 = AtomicU64::new(0);
static DR_REPLICATIONS_ERROR: AtomicU64 = AtomicU64::new(0);
static DR_REPLICATED_ENTRIES: AtomicU64 = AtomicU64::new(0);
static DR_FAILOVERS_SUCCESS: AtomicU64 = AtomicU64::new(0);
static DR_FAILOVERS_ERROR: AtomicU64 = AtomicU64::new(0);
static DR_FAILBACKS_SUCCESS: AtomicU64 = AtomicU64::new(0);
static DR_FAILBACKS_ERROR: AtomicU64 = AtomicU64::new(0);
static DR_FENCED_REJECTIONS: AtomicU64 = AtomicU64::new(0);

/// Returns a point-in-time snapshot of DR federation Prometheus metrics.
pub fn dr_metrics_snapshot() -> DrMetricsSnapshot {
    DrMetricsSnapshot {
        role_code: DR_ROLE_CODE.load(Ordering::Relaxed),
        epoch: DR_EPOCH.load(Ordering::Relaxed),
        rpo_lag_seconds: DR_RPO_LAG_SECS.load(Ordering::Relaxed),
        revision_lag: DR_REVISION_LAG.load(Ordering::Relaxed),
        replications_success: DR_REPLICATIONS_SUCCESS.load(Ordering::Relaxed),
        replications_error: DR_REPLICATIONS_ERROR.load(Ordering::Relaxed),
        replicated_entries_total: DR_REPLICATED_ENTRIES.load(Ordering::Relaxed),
        failovers_success: DR_FAILOVERS_SUCCESS.load(Ordering::Relaxed),
        failovers_error: DR_FAILOVERS_ERROR.load(Ordering::Relaxed),
        failbacks_success: DR_FAILBACKS_SUCCESS.load(Ordering::Relaxed),
        failbacks_error: DR_FAILBACKS_ERROR.load(Ordering::Relaxed),
        fenced_rejections_total: DR_FENCED_REJECTIONS.load(Ordering::Relaxed),
    }
}

/// Renders Prometheus exposition format metrics for Multi-Cluster DR Federation.
pub fn render_prometheus_metrics(m: DrMetricsSnapshot) -> String {
    let mut out = String::new();
    out.push_str(
        "# HELP tachyk_dr_role Current DR federation role (1=active for label, 0 otherwise).
",
    );
    out.push_str(
        "# TYPE tachyk_dr_role gauge
",
    );
    let _ = writeln!(
        out,
        "tachyk_dr_role{{role=\"primary\"}} {}",
        u8::from(m.role_code == 1)
    );
    let _ = writeln!(
        out,
        "tachyk_dr_role{{role=\"standby\"}} {}",
        u8::from(m.role_code == 2)
    );
    let _ = writeln!(
        out,
        "tachyk_dr_role{{role=\"fenced\"}} {}",
        u8::from(m.role_code == 3)
    );

    out.push_str(
        "# HELP tachyk_dr_epoch Current monotonic DR fencing epoch.
",
    );
    out.push_str(
        "# TYPE tachyk_dr_epoch gauge
",
    );
    let _ = writeln!(out, "tachyk_dr_epoch {}", m.epoch);

    out.push_str(
        "# HELP tachyk_dr_rpo_lag_seconds Estimated Recovery Point Objective (RPO) lag in seconds.
",
    );
    out.push_str(
        "# TYPE tachyk_dr_rpo_lag_seconds gauge
",
    );
    let _ = writeln!(out, "tachyk_dr_rpo_lag_seconds {}", m.rpo_lag_seconds);

    out.push_str(
        "# HELP tachyk_dr_revision_lag MVCC revision lag between primary and standby.
",
    );
    out.push_str(
        "# TYPE tachyk_dr_revision_lag gauge
",
    );
    let _ = writeln!(out, "tachyk_dr_revision_lag {}", m.revision_lag);

    out.push_str(
        "# HELP tachyk_dr_replications_total Cumulative DR replication batch operations by outcome.
",
    );
    out.push_str(
        "# TYPE tachyk_dr_replications_total counter
",
    );
    let _ = writeln!(
        out,
        "tachyk_dr_replications_total{{result=\"success\"}} {}",
        m.replications_success
    );
    let _ = writeln!(
        out,
        "tachyk_dr_replications_total{{result=\"error\"}} {}",
        m.replications_error
    );

    out.push_str("# HELP tachyk_dr_replicated_entries_total Cumulative key-value entries replicated across DR clusters.
");
    out.push_str(
        "# TYPE tachyk_dr_replicated_entries_total counter
",
    );
    let _ = writeln!(
        out,
        "tachyk_dr_replicated_entries_total {}",
        m.replicated_entries_total
    );

    out.push_str(
        "# HELP tachyk_dr_failovers_total Cumulative DR failover operations by outcome.
",
    );
    out.push_str(
        "# TYPE tachyk_dr_failovers_total counter
",
    );
    let _ = writeln!(
        out,
        "tachyk_dr_failovers_total{{result=\"success\"}} {}",
        m.failovers_success
    );
    let _ = writeln!(
        out,
        "tachyk_dr_failovers_total{{result=\"error\"}} {}",
        m.failovers_error
    );

    out.push_str(
        "# HELP tachyk_dr_failbacks_total Cumulative DR failback operations by outcome.
",
    );
    out.push_str(
        "# TYPE tachyk_dr_failbacks_total counter
",
    );
    let _ = writeln!(
        out,
        "tachyk_dr_failbacks_total{{result=\"success\"}} {}",
        m.failbacks_success
    );
    let _ = writeln!(
        out,
        "tachyk_dr_failbacks_total{{result=\"error\"}} {}",
        m.failbacks_error
    );

    out.push_str("# HELP tachyk_dr_fenced_rejections_total Cumulative split-brain stale-epoch operations rejected by fencing.
");
    out.push_str(
        "# TYPE tachyk_dr_fenced_rejections_total counter
",
    );
    let _ = writeln!(
        out,
        "tachyk_dr_fenced_rejections_total {}",
        m.fenced_rejections_total
    );
    out
}

fn update_metrics_from_state(state: &DrState, now_secs: u64) {
    DR_ROLE_CODE.store(state.role.metric_code(), Ordering::Relaxed);
    DR_EPOCH.store(state.epoch, Ordering::Relaxed);
    let rev_lag = state
        .last_primary_revision
        .saturating_sub(state.last_replicated_revision);
    DR_REVISION_LAG.store(rev_lag, Ordering::Relaxed);
    let rpo_lag = if state.role == DrRole::Primary || state.last_sync_unix_secs == 0 {
        0
    } else {
        now_secs.saturating_sub(state.last_sync_unix_secs)
    };
    DR_RPO_LAG_SECS.store(rpo_lag, Ordering::Relaxed);
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Initializes (or updates) DR federation state for a cluster.
pub fn init_dr_state(
    store: &Store,
    data_dir: &Path,
    cluster_id: impl Into<String>,
    federation_id: impl Into<String>,
    role: DrRole,
    epoch: u64,
    peer_endpoint: Option<String>,
) -> Result<DrState, DrError> {
    let now = now_unix_secs();
    let local_rev = store.current_revision();
    let effective_epoch = epoch.max(1);
    let state = DrState {
        version: DR_SCHEMA_VERSION,
        cluster_id: cluster_id.into(),
        federation_id: federation_id.into(),
        role,
        epoch: effective_epoch,
        peer_cluster_id: None,
        peer_endpoint,
        last_replicated_revision: if role == DrRole::Primary {
            local_rev
        } else {
            0
        },
        last_primary_revision: if role == DrRole::Primary {
            local_rev
        } else {
            0
        },
        last_sync_unix_secs: if role == DrRole::Primary { now } else { 0 },
        last_primary_heartbeat_unix_secs: if role == DrRole::Primary { now } else { 0 },
        fenced_reason: if role == DrRole::Fenced {
            Some("initialized in fenced state".into())
        } else {
            None
        },
        updated_at_unix_secs: now,
    };
    save_dr_state(store, data_dir, &state)?;
    Ok(state)
}

/// Loads DR federation state from the MVCC store, falling back to `<data-dir>/dr-state.json`.
pub fn load_dr_state(store: &Store, data_dir: &Path) -> Result<Option<DrState>, DrError> {
    if let Some(entry) = store.get_raw(DR_STATE_KEY) {
        let state: DrState = serde_json::from_slice(&entry.value)
            .map_err(|e| DrError::Serialization(e.to_string()))?;
        return Ok(Some(state));
    }
    let path = data_dir.join(DR_STATE_FILENAME);
    if path.exists() {
        let bytes = fs::read(&path)?;
        let state: DrState =
            serde_json::from_slice(&bytes).map_err(|e| DrError::Serialization(e.to_string()))?;
        return Ok(Some(state));
    }
    Ok(None)
}

/// Persists DR federation state to both the MVCC store and `<data-dir>/dr-state.json` atomically.
pub fn save_dr_state(store: &Store, data_dir: &Path, state: &DrState) -> Result<(), DrError> {
    let json =
        serde_json::to_vec_pretty(state).map_err(|e| DrError::Serialization(e.to_string()))?;
    let receipt = store.put(Bytes::from_static(DR_STATE_KEY), Bytes::from(json.clone()))?;
    store.wait_durable_blocking(receipt.revision)?;

    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(DR_STATE_FILENAME);
    let tmp = data_dir.join(format!("{DR_STATE_FILENAME}.tmp.{}", std::process::id()));
    fs::write(&tmp, &json)?;
    fs::rename(&tmp, &path)?;

    update_metrics_from_state(state, now_unix_secs());
    Ok(())
}

/// Explicitly fences a cluster, preventing it from acting as Primary or publishing batches.
pub fn fence_cluster(
    store: &Store,
    data_dir: &Path,
    new_epoch: Option<u64>,
    reason: impl Into<String>,
) -> Result<DrState, DrError> {
    let mut state = load_dr_state(store, data_dir)?.ok_or(DrError::NotInitialized)?;
    let now = now_unix_secs();
    if let Some(ep) = new_epoch {
        if ep < state.epoch {
            DR_FENCED_REJECTIONS.fetch_add(1, Ordering::Relaxed);
            return Err(DrError::StaleEpoch {
                incoming: ep,
                current: state.epoch,
            });
        }
        state.epoch = ep;
    }
    state.role = DrRole::Fenced;
    state.fenced_reason = Some(reason.into());
    state.updated_at_unix_secs = now;
    save_dr_state(store, data_dir, &state)?;
    Ok(state)
}

/// Builds an integrity-verified replication batch from a Primary cluster's store.
///
/// When `full_snapshot` is `true` or `since_revision == 0`, all non-DR keys are included.
/// Otherwise only entries modified after `since_revision` are included, along with any keys
/// present in `previous_keys` that have since been deleted.
pub fn build_replication_batch(
    store: &Store,
    state: &DrState,
    since_revision: u64,
    full_snapshot: bool,
    previous_keys: Option<&BTreeSet<Vec<u8>>>,
) -> Result<ReplicationBatch, DrError> {
    match state.role {
        DrRole::Primary => {}
        DrRole::Fenced => {
            DR_FENCED_REJECTIONS.fetch_add(1, Ordering::Relaxed);
            return Err(DrError::ClusterFenced {
                epoch: state.epoch,
                reason: state
                    .fenced_reason
                    .clone()
                    .unwrap_or_else(|| "cluster is fenced".into()),
            });
        }
        DrRole::Standby => {
            return Err(DrError::WrongRole {
                expected: "primary".into(),
                actual: "standby".into(),
            });
        }
    }

    let is_full = full_snapshot || since_revision == 0;
    let raw_entries = store.list_prefix_raw(b"");
    let mut live_map: BTreeMap<Vec<u8>, (Vec<u8>, u64)> = BTreeMap::new();
    let mut max_user_rev = since_revision;

    for e in raw_entries {
        if e.key.starts_with(DR_INTERNAL_PREFIX) {
            continue;
        }
        if e.mod_revision > max_user_rev {
            max_user_rev = e.mod_revision;
        }
        live_map.insert(e.key.to_vec(), (e.value.to_vec(), e.mod_revision));
    }

    let mut entries = Vec::new();
    for (k, (v, rev)) in &live_map {
        if is_full || *rev > since_revision {
            entries.push(ReplicatedEntry {
                key_b64: B64.encode(k),
                value_b64: B64.encode(v),
                source_revision: *rev,
            });
        }
    }

    let mut deleted_keys_b64 = Vec::new();
    if let Some(prev) = previous_keys {
        for old_key in prev {
            if !old_key.starts_with(DR_INTERNAL_PREFIX) && !live_map.contains_key(old_key) {
                deleted_keys_b64.push(B64.encode(old_key));
            }
        }
    }

    let to_revision = store.current_revision().max(max_user_rev);
    let (payload_crc32, payload_sha256) =
        ReplicationBatch::compute_integrity(&entries, &deleted_keys_b64);

    Ok(ReplicationBatch {
        version: DR_SCHEMA_VERSION,
        federation_id: state.federation_id.clone(),
        source_cluster_id: state.cluster_id.clone(),
        epoch: state.epoch,
        from_revision: if is_full { 0 } else { since_revision },
        to_revision,
        created_at_unix_secs: now_unix_secs(),
        full_snapshot: is_full,
        entries,
        deleted_keys_b64,
        payload_crc32,
        payload_sha256,
    })
}

/// Applies an integrity-verified replication batch to a Standby cluster, enforcing
/// split-brain fencing epochs and monotonic local MVCC revisions.
pub fn apply_replication_batch(
    store: &Store,
    data_dir: &Path,
    batch: &ReplicationBatch,
) -> Result<ReplicationApplyReport, DrError> {
    let mut state = load_dr_state(store, data_dir)?.ok_or(DrError::NotInitialized)?;

    if batch.federation_id != state.federation_id {
        DR_REPLICATIONS_ERROR.fetch_add(1, Ordering::Relaxed);
        return Err(DrError::FederationMismatch {
            expected: state.federation_id,
            actual: batch.federation_id.clone(),
        });
    }

    // Split-brain fencing check: strictly reject any batch from an older epoch.
    if batch.epoch < state.epoch {
        DR_FENCED_REJECTIONS.fetch_add(1, Ordering::Relaxed);
        DR_REPLICATIONS_ERROR.fetch_add(1, Ordering::Relaxed);
        return Err(DrError::StaleEpoch {
            incoming: batch.epoch,
            current: state.epoch,
        });
    }

    // If a Primary receives a batch from a strictly higher epoch, another cluster was
    // promoted during a partition — auto-fence this former primary immediately.
    if state.role == DrRole::Primary {
        if batch.epoch > state.epoch {
            let reason = format!(
                "superseded by primary '{}' at epoch {}",
                batch.source_cluster_id, batch.epoch
            );
            let _ = fence_cluster(store, data_dir, Some(batch.epoch), reason.clone());
            DR_FENCED_REJECTIONS.fetch_add(1, Ordering::Relaxed);
            return Err(DrError::ClusterFenced {
                epoch: batch.epoch,
                reason,
            });
        }
        DR_REPLICATIONS_ERROR.fetch_add(1, Ordering::Relaxed);
        return Err(DrError::WrongRole {
            expected: "standby".into(),
            actual: "primary".into(),
        });
    }

    if state.role == DrRole::Fenced {
        DR_FENCED_REJECTIONS.fetch_add(1, Ordering::Relaxed);
        return Err(DrError::ClusterFenced {
            epoch: state.epoch,
            reason: state
                .fenced_reason
                .clone()
                .unwrap_or_else(|| "cluster is fenced; run failback to rejoin as standby".into()),
        });
    }

    // Verify CRC32 + SHA-256 BEFORE mutating any local state.
    if let Err(e) = batch.verify_integrity() {
        DR_REPLICATIONS_ERROR.fetch_add(1, Ordering::Relaxed);
        return Err(e);
    }

    let local_rev_before = store.current_revision();
    let mut applied_puts = 0usize;
    let mut applied_deletes = 0usize;
    let mut incoming_keys: BTreeSet<Vec<u8>> = BTreeSet::new();

    for entry in &batch.entries {
        let key = B64
            .decode(entry.key_b64.as_bytes())
            .map_err(|e| DrError::IntegrityMismatch(format!("invalid base64 key: {e}")))?;
        if key.starts_with(DR_INTERNAL_PREFIX) {
            continue;
        }
        let val = B64
            .decode(entry.value_b64.as_bytes())
            .map_err(|e| DrError::IntegrityMismatch(format!("invalid base64 value: {e}")))?;
        if batch.full_snapshot {
            incoming_keys.insert(key.clone());
        }
        store.put(Bytes::from(key), Bytes::from(val))?;
        applied_puts += 1;
    }

    for del_b64 in &batch.deleted_keys_b64 {
        let key = B64
            .decode(del_b64.as_bytes())
            .map_err(|e| DrError::IntegrityMismatch(format!("invalid base64 deleted key: {e}")))?;
        if key.starts_with(DR_INTERNAL_PREFIX) {
            continue;
        }
        if store.delete(&key)?.is_some() {
            applied_deletes += 1;
        }
    }

    if batch.full_snapshot {
        let existing = store.list_prefix_raw(b"");
        for e in existing {
            if e.key.starts_with(DR_INTERNAL_PREFIX) {
                continue;
            }
            if !incoming_keys.contains(e.key.as_ref()) && store.delete(e.key.as_ref())?.is_some() {
                applied_deletes += 1;
            }
        }
    }

    let now = now_unix_secs();
    state.epoch = batch.epoch;
    state.peer_cluster_id = Some(batch.source_cluster_id.clone());
    state.last_replicated_revision = batch.to_revision;
    state.last_primary_revision = batch.to_revision;
    state.last_sync_unix_secs = now;
    state.last_primary_heartbeat_unix_secs = batch.created_at_unix_secs;
    state.updated_at_unix_secs = now;

    save_dr_state(store, data_dir, &state)?;
    let local_rev_after = store.flush()?;

    DR_REPLICATIONS_SUCCESS.fetch_add(1, Ordering::Relaxed);
    DR_REPLICATED_ENTRIES.fetch_add((applied_puts + applied_deletes) as u64, Ordering::Relaxed);

    Ok(ReplicationApplyReport {
        federation_id: batch.federation_id.clone(),
        source_cluster_id: batch.source_cluster_id.clone(),
        epoch: batch.epoch,
        from_revision: batch.from_revision,
        to_revision: batch.to_revision,
        full_snapshot: batch.full_snapshot,
        applied_puts,
        applied_deletes,
        local_revision_before: local_rev_before,
        local_revision_after: local_rev_after,
        payload_sha256: batch.payload_sha256.clone(),
    })
}

async fn read_stream_object(
    target: &DrStreamTarget,
    s3: Option<&S3Client>,
    filename: &str,
) -> Result<Option<Vec<u8>>, DrError> {
    match target {
        DrStreamTarget::LocalDir(dir) => {
            let p = dir.join(filename);
            if !p.exists() {
                return Ok(None);
            }
            Ok(Some(fs::read(p)?))
        }
        DrStreamTarget::S3(loc) => {
            let client = s3.ok_or(DrError::S3ClientRequired)?;
            let key = target.object_key(filename);
            match client.get_object(&loc.bucket, &key).await {
                Ok(bytes) => Ok(Some(bytes)),
                Err(BackupError::S3(ref msg))
                    if msg.contains("404") || msg.contains("NoSuchKey") =>
                {
                    Ok(None)
                }
                Err(e) => Err(DrError::Backup(e)),
            }
        }
    }
}

async fn write_stream_object(
    target: &DrStreamTarget,
    s3: Option<&S3Client>,
    filename: &str,
    bytes: Vec<u8>,
    content_type: &str,
) -> Result<(), DrError> {
    match target {
        DrStreamTarget::LocalDir(dir) => {
            fs::create_dir_all(dir)?;
            let p = dir.join(filename);
            let tmp = dir.join(format!("{filename}.tmp.{}", std::process::id()));
            fs::write(&tmp, &bytes)?;
            fs::rename(&tmp, &p)?;
            Ok(())
        }
        DrStreamTarget::S3(loc) => {
            let client = s3.ok_or(DrError::S3ClientRequired)?;
            let key = target.object_key(filename);
            client
                .put_object(&loc.bucket, &key, bytes, content_type)
                .await?;
            Ok(())
        }
    }
}

/// Reads the DR replication manifest from an S3 or local-directory stream, if present.
pub async fn read_stream_manifest(
    target: &DrStreamTarget,
    s3: Option<&S3Client>,
) -> Result<Option<DrManifest>, DrError> {
    let Some(bytes) = read_stream_object(target, s3, DR_MANIFEST_FILENAME).await? else {
        return Ok(None);
    };
    let manifest: DrManifest =
        serde_json::from_slice(&bytes).map_err(|e| DrError::Serialization(e.to_string()))?;
    Ok(Some(manifest))
}

/// Writes the DR replication manifest atomically to an S3 or local-directory stream.
pub async fn write_stream_manifest(
    target: &DrStreamTarget,
    s3: Option<&S3Client>,
    manifest: &DrManifest,
) -> Result<(), DrError> {
    let json =
        serde_json::to_vec_pretty(manifest).map_err(|e| DrError::Serialization(e.to_string()))?;
    write_stream_object(target, s3, DR_MANIFEST_FILENAME, json, "application/json").await
}

/// Publishes a verified (and optionally AEAD-encrypted) replication batch from a Primary cluster
/// to an S3 or local-directory replication stream.
#[allow(clippy::too_many_arguments)]
pub async fn publish_batch_to_stream(
    store: &Store,
    data_dir: &Path,
    target: &DrStreamTarget,
    s3: Option<&S3Client>,
    encrypt_key: Option<&BackupEncryptionKey>,
    cipher: BackupCipher,
    force_full_snapshot: bool,
    previous_keys: Option<&BTreeSet<Vec<u8>>>,
) -> Result<PublishReport, DrError> {
    let mut state = load_dr_state(store, data_dir)?.ok_or(DrError::NotInitialized)?;
    let existing_manifest = read_stream_manifest(target, s3).await?;

    // Split-brain fence check against shared stream manifest:
    // if a standby already promoted at a higher epoch, auto-fence this stale primary!
    if let Some(ref m) = existing_manifest {
        if m.federation_id != state.federation_id {
            return Err(DrError::FederationMismatch {
                expected: state.federation_id,
                actual: m.federation_id.clone(),
            });
        }
        if m.epoch > state.epoch {
            let reason = format!(
                "stream manifest advanced to epoch {} by primary '{}'",
                m.epoch, m.primary_cluster_id
            );
            let _ = fence_cluster(store, data_dir, Some(m.epoch), reason);
            DR_FENCED_REJECTIONS.fetch_add(1, Ordering::Relaxed);
            return Err(DrError::StaleEpoch {
                incoming: state.epoch,
                current: m.epoch,
            });
        }
    }

    let since_rev = if force_full_snapshot || existing_manifest.is_none() {
        0
    } else {
        state.last_replicated_revision
    };
    let batch = build_replication_batch(
        store,
        &state,
        since_rev,
        force_full_snapshot || existing_manifest.is_none(),
        previous_keys,
    )?;

    let encoded = batch.encode(encrypt_key, cipher)?;
    let object_name = format!(
        "seg-e{:06}-r{:012}-{:012}.tkdr",
        batch.epoch, batch.from_revision, batch.to_revision
    );
    let content_type = if encrypt_key.is_some() {
        "application/octet-stream"
    } else {
        "application/json"
    };
    write_stream_object(target, s3, &object_name, encoded.clone(), content_type).await?;

    let mut manifest = existing_manifest.unwrap_or_else(|| DrManifest {
        version: DR_SCHEMA_VERSION,
        federation_id: state.federation_id.clone(),
        primary_cluster_id: state.cluster_id.clone(),
        epoch: state.epoch,
        latest_revision: batch.to_revision,
        updated_at_unix_secs: batch.created_at_unix_secs,
        fenced_clusters: Vec::new(),
        segments: Vec::new(),
    });
    manifest.primary_cluster_id = state.cluster_id.clone();
    manifest.epoch = state.epoch;
    manifest.latest_revision = batch.to_revision;
    manifest.updated_at_unix_secs = batch.created_at_unix_secs;
    manifest.segments.push(DrSegmentMeta {
        object_name: object_name.clone(),
        epoch: batch.epoch,
        from_revision: batch.from_revision,
        to_revision: batch.to_revision,
        full_snapshot: batch.full_snapshot,
        entry_count: batch.entries.len(),
        deleted_count: batch.deleted_keys_b64.len(),
        payload_crc32: batch.payload_crc32,
        payload_sha256: batch.payload_sha256.clone(),
        encrypted: encrypt_key.is_some(),
        created_at_unix_secs: batch.created_at_unix_secs,
    });
    write_stream_manifest(target, s3, &manifest).await?;

    let now = now_unix_secs();
    state.last_replicated_revision = batch.to_revision;
    state.last_primary_revision = batch.to_revision;
    state.last_sync_unix_secs = now;
    state.last_primary_heartbeat_unix_secs = now;
    state.updated_at_unix_secs = now;
    save_dr_state(store, data_dir, &state)?;

    DR_REPLICATIONS_SUCCESS.fetch_add(1, Ordering::Relaxed);
    DR_REPLICATED_ENTRIES.fetch_add(
        (batch.entries.len() + batch.deleted_keys_b64.len()) as u64,
        Ordering::Relaxed,
    );

    Ok(PublishReport {
        target: target.display_uri(),
        object_name,
        epoch: batch.epoch,
        from_revision: batch.from_revision,
        to_revision: batch.to_revision,
        full_snapshot: batch.full_snapshot,
        entry_count: batch.entries.len(),
        deleted_count: batch.deleted_keys_b64.len(),
        encrypted: encrypt_key.is_some(),
        bytes_written: encoded.len(),
        payload_sha256: batch.payload_sha256,
    })
}

/// Pulls and applies all pending replication segments from an S3 or local-directory stream
/// onto a Standby cluster.
pub async fn pull_batches_from_stream(
    store: &Store,
    data_dir: &Path,
    target: &DrStreamTarget,
    s3: Option<&S3Client>,
    decrypt_key: Option<&BackupEncryptionKey>,
) -> Result<PullReport, DrError> {
    let state = load_dr_state(store, data_dir)?.ok_or(DrError::NotInitialized)?;
    let manifest = read_stream_manifest(target, s3)
        .await?
        .ok_or(DrError::ManifestNotFound)?;

    if manifest.federation_id != state.federation_id {
        return Err(DrError::FederationMismatch {
            expected: state.federation_id,
            actual: manifest.federation_id,
        });
    }
    if manifest.epoch < state.epoch {
        DR_FENCED_REJECTIONS.fetch_add(1, Ordering::Relaxed);
        return Err(DrError::StaleEpoch {
            incoming: manifest.epoch,
            current: state.epoch,
        });
    }

    let mut applied_segments = 0usize;
    let mut total_puts = 0usize;
    let mut total_deletes = 0usize;
    let mut last_replicated = state.last_replicated_revision;
    let mut current_epoch = state.epoch;

    // Select segments strictly newer than what we already applied (or from a newer epoch).
    // If a newer full_snapshot exists after our last_replicated_revision, jump straight to it
    // so bootstrapping or failback is fast and exact.
    let pending: Vec<&DrSegmentMeta> = manifest
        .segments
        .iter()
        .filter(|seg| {
            seg.epoch >= current_epoch
                && (seg.epoch > current_epoch || seg.to_revision > last_replicated)
        })
        .collect();

    let start_idx = pending.iter().rposition(|s| s.full_snapshot).unwrap_or(0);

    for seg in pending.into_iter().skip(start_idx) {
        let raw = read_stream_object(target, s3, &seg.object_name)
            .await?
            .ok_or_else(|| {
                DrError::IntegrityMismatch(format!("missing segment '{}'", seg.object_name))
            })?;
        let (batch, _encrypted) = ReplicationBatch::decode(&raw, decrypt_key)?;
        if batch.payload_sha256 != seg.payload_sha256 || batch.payload_crc32 != seg.payload_crc32 {
            return Err(DrError::IntegrityMismatch(format!(
                "segment '{}' digest mismatch against manifest",
                seg.object_name
            )));
        }
        let rep = apply_replication_batch(store, data_dir, &batch)?;
        applied_segments += 1;
        total_puts += rep.applied_puts;
        total_deletes += rep.applied_deletes;
        last_replicated = rep.to_revision;
        current_epoch = rep.epoch;
    }

    Ok(PullReport {
        source: target.display_uri(),
        epoch: current_epoch,
        segments_applied: applied_segments,
        total_puts,
        total_deletes,
        last_replicated_revision: last_replicated,
        local_revision_after: store.current_revision(),
    })
}

/// Evaluates cluster DR health, RPO lag, and revision lag for `tachyk dr status`.
pub fn evaluate_dr_status(
    store: &Store,
    data_dir: &Path,
    manifest_hint: Option<&DrManifest>,
    primary_reachable: Option<bool>,
    primary_rev_hint: Option<u64>,
    stale_threshold_secs: u64,
) -> Result<DrStatusReport, DrError> {
    let state = load_dr_state(store, data_dir)?.ok_or(DrError::NotInitialized)?;
    let now = now_unix_secs();
    let local_revision = store.current_revision();

    let primary_revision = primary_rev_hint
        .or_else(|| manifest_hint.map(|m| m.latest_revision))
        .unwrap_or_else(|| {
            if state.role == DrRole::Primary {
                local_revision
            } else {
                state.last_primary_revision
            }
        });

    let revision_lag = if state.role == DrRole::Primary {
        0
    } else {
        primary_revision.saturating_sub(state.last_replicated_revision)
    };

    let rpo_lag_seconds = if state.role == DrRole::Primary {
        0
    } else if state.last_sync_unix_secs == 0 {
        u64::MAX
    } else {
        now.saturating_sub(state.last_sync_unix_secs)
    };

    let healthy = match state.role {
        DrRole::Primary => manifest_hint.is_none_or(|m| m.epoch <= state.epoch),
        DrRole::Standby => {
            state.last_sync_unix_secs > 0
                && rpo_lag_seconds <= stale_threshold_secs
                && primary_reachable != Some(false)
        }
        DrRole::Fenced => false,
    };

    DR_ROLE_CODE.store(state.role.metric_code(), Ordering::Relaxed);
    DR_EPOCH.store(state.epoch, Ordering::Relaxed);
    DR_REVISION_LAG.store(revision_lag, Ordering::Relaxed);
    DR_RPO_LAG_SECS.store(
        if rpo_lag_seconds == u64::MAX {
            0
        } else {
            rpo_lag_seconds
        },
        Ordering::Relaxed,
    );

    Ok(DrStatusReport {
        cluster_id: state.cluster_id,
        federation_id: state.federation_id,
        role: state.role,
        epoch: state.epoch,
        peer_cluster_id: state
            .peer_cluster_id
            .or_else(|| manifest_hint.map(|m| m.primary_cluster_id.clone())),
        peer_endpoint: state.peer_endpoint,
        local_revision,
        last_replicated_revision: state.last_replicated_revision,
        primary_revision,
        revision_lag,
        rpo_lag_seconds: if rpo_lag_seconds == u64::MAX {
            0
        } else {
            rpo_lag_seconds
        },
        primary_reachable,
        last_sync_unix_secs: state.last_sync_unix_secs,
        fenced_reason: state.fenced_reason,
        healthy,
    })
}

/// Promotes a Standby cluster to Primary with monotonic fencing epoch advancement.
///
/// - Refuses if already Primary.
/// - Refuses if Fenced unless `opts.force` is true.
/// - Refuses if `opts.primary_reachable == Some(true)` and `!opts.force`.
/// - In `opts.dry_run` mode, performs all validations and returns the promotion plan without
///   mutating local state or the shared replication stream.
pub async fn failover_standby(
    store: &Store,
    data_dir: &Path,
    opts: &FailoverOptions,
    stream_target: Option<(&DrStreamTarget, Option<&S3Client>)>,
) -> Result<FailoverReport, DrError> {
    let mut state = load_dr_state(store, data_dir)?.ok_or(DrError::NotInitialized)?;
    let now = now_unix_secs();

    match state.role {
        DrRole::Standby => {}
        DrRole::Fenced if opts.force => {}
        DrRole::Fenced => {
            DR_FAILOVERS_ERROR.fetch_add(1, Ordering::Relaxed);
            return Err(DrError::ClusterFenced {
                epoch: state.epoch,
                reason: state
                    .fenced_reason
                    .clone()
                    .unwrap_or_else(|| "cluster is fenced; pass --force to override".into()),
            });
        }
        DrRole::Primary => {
            DR_FAILOVERS_ERROR.fetch_add(1, Ordering::Relaxed);
            return Err(DrError::WrongRole {
                expected: "standby".into(),
                actual: "primary".into(),
            });
        }
    }

    let existing_manifest = if let Some((target, s3)) = stream_target {
        read_stream_manifest(target, s3).await?
    } else {
        None
    };

    if opts.primary_reachable == Some(true) && !opts.force {
        let primary_id = state
            .peer_cluster_id
            .clone()
            .or_else(|| {
                existing_manifest
                    .as_ref()
                    .map(|m| m.primary_cluster_id.clone())
            })
            .unwrap_or_else(|| "unknown-primary".into());
        let age = now.saturating_sub(state.last_primary_heartbeat_unix_secs);
        DR_FAILOVERS_ERROR.fetch_add(1, Ordering::Relaxed);
        return Err(DrError::PrimaryStillReachable {
            primary_id,
            last_heartbeat_age_secs: age,
        });
    }

    let base_epoch = existing_manifest
        .as_ref()
        .map_or(state.epoch, |m| m.epoch.max(state.epoch));
    let new_epoch = base_epoch + 1;
    let previous_role = state.role;
    let previous_epoch = state.epoch;
    let local_rev_before = store.current_revision();
    let fenced_primary_id = state.peer_cluster_id.clone().or_else(|| {
        existing_manifest
            .as_ref()
            .map(|m| m.primary_cluster_id.clone())
    });

    let live_keys = store
        .list_prefix_raw(b"")
        .into_iter()
        .filter(|e| !e.key.starts_with(DR_INTERNAL_PREFIX))
        .count();

    if opts.dry_run {
        return Ok(FailoverReport {
            applied: false,
            dry_run: true,
            cluster_id: state.cluster_id,
            federation_id: state.federation_id,
            previous_role,
            new_role: DrRole::Primary,
            previous_epoch,
            new_epoch,
            fenced_primary_id,
            local_revision_before: local_rev_before,
            local_revision_after: local_rev_before,
            live_keys,
            stream_updated: false,
        });
    }

    state.role = DrRole::Primary;
    state.epoch = new_epoch;
    state.fenced_reason = None;
    state.last_sync_unix_secs = now;
    state.last_primary_heartbeat_unix_secs = now;
    state.updated_at_unix_secs = now;

    // Saving DR state writes to the MVCC store, advancing local revision monotonically.
    save_dr_state(store, data_dir, &state)?;
    let local_rev_after = store.flush()?;
    let _ = store.snapshot()?;

    // Update shared stream manifest with the new epoch and fence record for the old primary.
    let mut stream_updated = false;
    if let Some((target, s3)) = stream_target {
        let mut manifest = existing_manifest.unwrap_or_else(|| DrManifest {
            version: DR_SCHEMA_VERSION,
            federation_id: state.federation_id.clone(),
            primary_cluster_id: state.cluster_id.clone(),
            epoch: new_epoch,
            latest_revision: local_rev_after,
            updated_at_unix_secs: now,
            fenced_clusters: Vec::new(),
            segments: Vec::new(),
        });
        if let Some(ref old_primary) = fenced_primary_id
            && old_primary != &state.cluster_id
        {
            manifest.fenced_clusters.push(FencedClusterRecord {
                cluster_id: old_primary.clone(),
                fenced_at_epoch: new_epoch,
                reason: opts.reason.clone(),
                fenced_at_unix_secs: now,
            });
        }
        manifest.primary_cluster_id = state.cluster_id.clone();
        manifest.epoch = new_epoch;
        manifest.latest_revision = local_rev_after;
        manifest.updated_at_unix_secs = now;
        write_stream_manifest(target, s3, &manifest).await?;
        stream_updated = true;
    }

    DR_FAILOVERS_SUCCESS.fetch_add(1, Ordering::Relaxed);

    Ok(FailoverReport {
        applied: true,
        dry_run: false,
        cluster_id: state.cluster_id,
        federation_id: state.federation_id,
        previous_role,
        new_role: DrRole::Primary,
        previous_epoch,
        new_epoch,
        fenced_primary_id,
        local_revision_before: local_rev_before,
        local_revision_after: local_rev_after,
        live_keys,
        stream_updated,
    })
}

/// Rejoins a recovered former primary (or fenced cluster) as a Standby under the active primary's
/// epoch, replays all state written after failover from the shared replication stream, and
/// optionally performs a clean planned switchback to restore Primary role at `epoch + 1`.
pub async fn failback_rejoin(
    store: &Store,
    data_dir: &Path,
    opts: &FailbackOptions,
    stream_target: (&DrStreamTarget, Option<&S3Client>),
) -> Result<FailbackReport, DrError> {
    let mut state = load_dr_state(store, data_dir)?.ok_or(DrError::NotInitialized)?;
    let (target, s3) = stream_target;
    let manifest = read_stream_manifest(target, s3)
        .await?
        .ok_or(DrError::ManifestNotFound)?;

    if manifest.federation_id != state.federation_id {
        DR_FAILBACKS_ERROR.fetch_add(1, Ordering::Relaxed);
        return Err(DrError::FederationMismatch {
            expected: state.federation_id,
            actual: manifest.federation_id,
        });
    }

    if manifest.primary_cluster_id == state.cluster_id && state.role == DrRole::Primary {
        DR_FAILBACKS_ERROR.fetch_add(1, Ordering::Relaxed);
        return Err(DrError::WrongRole {
            expected: "fenced or standby".into(),
            actual: "already active primary".into(),
        });
    }

    let previous_role = state.role;
    let previous_epoch = state.epoch;
    let active_primary_id = manifest.primary_cluster_id.clone();

    if opts.dry_run {
        let planned_final_role = if opts.switchback {
            DrRole::Primary
        } else {
            DrRole::Standby
        };
        let planned_final_epoch = if opts.switchback {
            manifest.epoch + 1
        } else {
            manifest.epoch
        };
        return Ok(FailbackReport {
            applied: false,
            dry_run: true,
            cluster_id: state.cluster_id,
            federation_id: state.federation_id,
            previous_role,
            final_role: planned_final_role,
            previous_epoch,
            final_epoch: planned_final_epoch,
            active_primary_id,
            segments_replayed: manifest.segments.len(),
            entries_applied: 0,
            entries_deleted: 0,
            local_revision_after: store.current_revision(),
            switched_back_to_primary: false,
        });
    }

    // Step 1: Demote/rejoin as Standby at the active primary's epoch, resetting
    // last_replicated_revision so the full post-failover state is cleanly converged.
    let now = now_unix_secs();
    state.role = DrRole::Standby;
    state.epoch = manifest.epoch;
    state.peer_cluster_id = Some(active_primary_id.clone());
    state.last_replicated_revision = 0;
    state.fenced_reason = None;
    state.updated_at_unix_secs = now;
    save_dr_state(store, data_dir, &state)?;

    // Step 2: Pull & apply all segments from the active primary's stream.
    let pull = pull_batches_from_stream(store, data_dir, target, s3, opts.decrypt_key.as_ref())
        .await
        .inspect_err(|_| {
            DR_FAILBACKS_ERROR.fetch_add(1, Ordering::Relaxed);
        })?;

    let mut final_role = DrRole::Standby;
    let mut final_epoch = pull.epoch;
    let mut switched_back = false;

    // Step 3: Optional planned switchback back to Primary at epoch + 1.
    if opts.switchback {
        let fo = failover_standby(
            store,
            data_dir,
            &FailoverOptions {
                dry_run: false,
                force: true,
                primary_reachable: Some(true),
                stale_threshold_secs: DEFAULT_RPO_STALE_THRESHOLD_SECS,
                reason: "planned DR failback switchback".into(),
            },
            Some((target, s3)),
        )
        .await
        .inspect_err(|_| {
            DR_FAILBACKS_ERROR.fetch_add(1, Ordering::Relaxed);
        })?;
        final_role = fo.new_role;
        final_epoch = fo.new_epoch;
        switched_back = true;

        // Publish a fresh baseline snapshot under the new epoch so the former standby can follow.
        let _ = publish_batch_to_stream(
            store,
            data_dir,
            target,
            s3,
            opts.encrypt_key.as_ref(),
            opts.cipher,
            true,
            None,
        )
        .await?;
    }

    DR_FAILBACKS_SUCCESS.fetch_add(1, Ordering::Relaxed);

    Ok(FailbackReport {
        applied: true,
        dry_run: false,
        cluster_id: state.cluster_id,
        federation_id: state.federation_id,
        previous_role,
        final_role,
        previous_epoch,
        final_epoch,
        active_primary_id,
        segments_replayed: pull.segments_applied,
        entries_applied: pull.total_puts,
        entries_deleted: pull.total_deletes,
        local_revision_after: store.current_revision(),
        switched_back_to_primary: switched_back,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreConfig;
    use tempfile::tempdir;

    #[test]
    fn replication_batch_integrity_and_aead_roundtrip() {
        let entries = vec![ReplicatedEntry {
            key_b64: B64.encode(b"/registry/pods/default/web-1"),
            value_b64: B64.encode(br#"{"kind":"Pod"}"#),
            source_revision: 42,
        }];
        let deleted = vec![B64.encode(b"/registry/pods/default/old-pod")];
        let (crc, sha) = ReplicationBatch::compute_integrity(&entries, &deleted);
        let batch = ReplicationBatch {
            version: DR_SCHEMA_VERSION,
            federation_id: "fed-prod".into(),
            source_cluster_id: "eu-central-1".into(),
            epoch: 3,
            from_revision: 10,
            to_revision: 42,
            created_at_unix_secs: 1_767_000_000,
            full_snapshot: false,
            entries,
            deleted_keys_b64: deleted,
            payload_crc32: crc,
            payload_sha256: sha,
        };

        let key = BackupEncryptionKey::generate("dr-key-1").expect("key");
        let enc = batch
            .encode(Some(&key), BackupCipher::ChaCha20Poly1305)
            .expect("encode");
        assert!(is_encrypted_backup(&enc));

        // Missing key must fail cleanly.
        assert!(matches!(
            ReplicationBatch::decode(&enc, None),
            Err(DrError::EncryptionKeyRequired)
        ));

        let (dec, was_enc) = ReplicationBatch::decode(&enc, Some(&key)).expect("decode");
        assert!(was_enc);
        assert_eq!(dec, batch);

        // Tampered batch fails integrity check.
        let mut tampered = batch.clone();
        tampered.entries[0].value_b64 = B64.encode(br#"{"kind":"Evil"}"#);
        assert!(matches!(
            tampered.verify_integrity(),
            Err(DrError::IntegrityMismatch(_))
        ));
    }

    #[test]
    fn split_brain_fencing_rejects_stale_epoch_and_auto_fences_superseded_primary() {
        let dir_a = tempdir().expect("dir_a");
        let dir_b = tempdir().expect("dir_b");
        let store_a = Store::open(dir_a.path(), StoreConfig::default()).expect("store_a");
        let store_b = Store::open(dir_b.path(), StoreConfig::default()).expect("store_b");

        let state_a = init_dr_state(
            &store_a,
            dir_a.path(),
            "cluster-a",
            "fed-1",
            DrRole::Primary,
            1,
            None,
        )
        .expect("init a");
        init_dr_state(
            &store_b,
            dir_b.path(),
            "cluster-b",
            "fed-1",
            DrRole::Standby,
            2,
            None,
        )
        .expect("init b");

        store_a
            .put(Bytes::from_static(b"/k/1"), Bytes::from_static(b"v1"))
            .expect("put");
        let stale_batch =
            build_replication_batch(&store_a, &state_a, 0, true, None).expect("batch");

        // Standby at epoch 2 rejects batch from stale primary at epoch 1.
        let err = apply_replication_batch(&store_b, dir_b.path(), &stale_batch)
            .expect_err("must reject stale epoch");
        assert!(matches!(
            err,
            DrError::StaleEpoch {
                incoming: 1,
                current: 2
            }
        ));
        assert!(store_b.get(b"/k/1").is_none());

        // If a higher-epoch batch reaches old primary A, A auto-fences itself.
        let mut higher_batch = stale_batch;
        higher_batch.epoch = 3;
        higher_batch.source_cluster_id = "cluster-b".into();
        let fence_err = apply_replication_batch(&store_a, dir_a.path(), &higher_batch)
            .expect_err("must auto-fence superseded primary");
        assert!(matches!(fence_err, DrError::ClusterFenced { epoch: 3, .. }));
        let reloaded_a = load_dr_state(&store_a, dir_a.path())
            .expect("load")
            .expect("state");
        assert_eq!(reloaded_a.role, DrRole::Fenced);
        assert_eq!(reloaded_a.epoch, 3);
    }

    #[tokio::test]
    async fn full_lifecycle_replicate_failover_and_failback_with_switchback() {
        let dir_primary = tempdir().expect("primary");
        let dir_standby = tempdir().expect("standby");
        let dir_stream = tempdir().expect("stream");

        let store_p = Store::open(dir_primary.path(), StoreConfig::default()).expect("p");
        let store_s = Store::open(dir_standby.path(), StoreConfig::default()).expect("s");
        let target = DrStreamTarget::LocalDir(dir_stream.path().to_path_buf());
        let key = BackupEncryptionKey::generate("fed-key").expect("key");

        init_dr_state(
            &store_p,
            dir_primary.path(),
            "eu-west",
            "prod-fed",
            DrRole::Primary,
            1,
            Some(target.display_uri()),
        )
        .expect("init p");
        init_dr_state(
            &store_s,
            dir_standby.path(),
            "eu-central",
            "prod-fed",
            DrRole::Standby,
            1,
            Some(target.display_uri()),
        )
        .expect("init s");

        // Write initial state on primary and replicate encrypted batch.
        store_p
            .put(
                Bytes::from_static(b"/registry/configmaps/default/app"),
                Bytes::from_static(b"v1"),
            )
            .expect("put1");
        store_p
            .put(
                Bytes::from_static(b"/registry/configmaps/default/temp"),
                Bytes::from_static(b"to-delete"),
            )
            .expect("put2");

        let pub1 = publish_batch_to_stream(
            &store_p,
            dir_primary.path(),
            &target,
            None,
            Some(&key),
            BackupCipher::Aes256Gcm,
            true,
            None,
        )
        .await
        .expect("pub1");
        assert!(pub1.encrypted);
        assert_eq!(pub1.entry_count, 2);

        let pull1 =
            pull_batches_from_stream(&store_s, dir_standby.path(), &target, None, Some(&key))
                .await
                .expect("pull1");
        assert_eq!(pull1.segments_applied, 1);
        assert_eq!(
            store_s
                .get(b"/registry/configmaps/default/app")
                .expect("app")
                .value
                .as_ref(),
            b"v1"
        );

        // Incremental update + deletion on primary.
        let prev_keys: BTreeSet<Vec<u8>> = store_p
            .list_prefix_raw(b"")
            .into_iter()
            .map(|e| e.key.to_vec())
            .collect();
        store_p
            .put(
                Bytes::from_static(b"/registry/configmaps/default/app"),
                Bytes::from_static(b"v2"),
            )
            .expect("put v2");
        store_p
            .delete(b"/registry/configmaps/default/temp")
            .expect("del temp");

        let pub2 = publish_batch_to_stream(
            &store_p,
            dir_primary.path(),
            &target,
            None,
            Some(&key),
            BackupCipher::Aes256Gcm,
            false,
            Some(&prev_keys),
        )
        .await
        .expect("pub2");
        assert!(!pub2.full_snapshot);
        assert_eq!(pub2.deleted_count, 1);

        let pull2 =
            pull_batches_from_stream(&store_s, dir_standby.path(), &target, None, Some(&key))
                .await
                .expect("pull2");
        assert_eq!(pull2.segments_applied, 1);
        assert_eq!(
            store_s
                .get(b"/registry/configmaps/default/app")
                .expect("app v2")
                .value
                .as_ref(),
            b"v2"
        );
        assert!(store_s.get(b"/registry/configmaps/default/temp").is_none());

        // Dry-run failover must not mutate role or epoch.
        let dry = failover_standby(
            &store_s,
            dir_standby.path(),
            &FailoverOptions {
                dry_run: true,
                force: false,
                primary_reachable: Some(false),
                ..Default::default()
            },
            Some((&target, None)),
        )
        .await
        .expect("dry failover");
        assert!(!dry.applied);
        assert_eq!(dry.new_epoch, 2);
        assert_eq!(
            load_dr_state(&store_s, dir_standby.path())
                .unwrap()
                .unwrap()
                .role,
            DrRole::Standby
        );

        // Failover when primary is reachable without --force must fail.
        let blocked = failover_standby(
            &store_s,
            dir_standby.path(),
            &FailoverOptions {
                dry_run: false,
                force: false,
                primary_reachable: Some(true),
                ..Default::default()
            },
            Some((&target, None)),
        )
        .await
        .expect_err("must block reachable primary without --force");
        assert!(matches!(blocked, DrError::PrimaryStillReachable { .. }));

        // Execute real failover (primary unreachable).
        let fo = failover_standby(
            &store_s,
            dir_standby.path(),
            &FailoverOptions {
                dry_run: false,
                force: false,
                primary_reachable: Some(false),
                reason: "eu-west outage".into(),
                ..Default::default()
            },
            Some((&target, None)),
        )
        .await
        .expect("real failover");
        assert!(fo.applied);
        assert_eq!(fo.new_role, DrRole::Primary);
        assert_eq!(fo.new_epoch, 2);
        assert!(fo.local_revision_after > fo.local_revision_before);

        // Old primary tries to publish at stale epoch 1 -> rejected & auto-fenced!
        let stale_pub = publish_batch_to_stream(
            &store_p,
            dir_primary.path(),
            &target,
            None,
            Some(&key),
            BackupCipher::Aes256Gcm,
            false,
            None,
        )
        .await
        .expect_err("stale primary must be fenced");
        assert!(matches!(
            stale_pub,
            DrError::StaleEpoch {
                incoming: 1,
                current: 2
            }
        ));
        assert_eq!(
            load_dr_state(&store_p, dir_primary.path())
                .unwrap()
                .unwrap()
                .role,
            DrRole::Fenced
        );

        // Promoted standby (new primary) writes new post-failover data and publishes.
        store_s
            .put(
                Bytes::from_static(b"/registry/configmaps/default/post-failover"),
                Bytes::from_static(b"created-on-standby"),
            )
            .expect("put post-failover");
        publish_batch_to_stream(
            &store_s,
            dir_standby.path(),
            &target,
            None,
            Some(&key),
            BackupCipher::Aes256Gcm,
            true,
            None,
        )
        .await
        .expect("pub from new primary");

        // Recovered old primary runs failback with --switchback -> receives post-failover data
        // and cleanly returns to Primary at epoch 3!
        let fb = failback_rejoin(
            &store_p,
            dir_primary.path(),
            &FailbackOptions {
                dry_run: false,
                switchback: true,
                decrypt_key: Some(key.clone()),
                encrypt_key: Some(key),
                cipher: BackupCipher::Aes256Gcm,
            },
            (&target, None),
        )
        .await
        .expect("failback");
        assert!(fb.applied);
        assert!(fb.switched_back_to_primary);
        assert_eq!(fb.final_role, DrRole::Primary);
        assert_eq!(fb.final_epoch, 3);
        assert_eq!(
            store_p
                .get(b"/registry/configmaps/default/post-failover")
                .expect("post-failover key must survive failback")
                .value
                .as_ref(),
            b"created-on-standby"
        );

        let prom = render_prometheus_metrics(dr_metrics_snapshot());
        assert!(prom.contains("tachyk_dr_epoch "));
        assert!(prom.contains("tachyk_dr_failovers_total{result=\"success\"}"));
        assert!(prom.contains("tachyk_dr_failbacks_total{result=\"success\"}"));
        assert!(prom.contains("tachyk_dr_fenced_rejections_total "));
    }
}
