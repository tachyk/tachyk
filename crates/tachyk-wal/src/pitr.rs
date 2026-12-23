//! S3-compatible backup and Point-in-Time Recovery (PITR) for `tachyk-wal`.
//!
//! Features:
//! - Snapshot + incremental WAL segment archival with CRC32 verification
//! - Pure-Rust HTTP AWS Signature Version 4 (`SigV4`) signer for S3-compatible object stores
//! - Local filesystem (`file://`) backend for offline/air-gapped backups and testing
//! - `restore_to_revision` and `restore_to_timestamp` (RFC 3339) with end-to-end integrity checks

use crate::format::{
    FormatError, WalRecord, decode_snapshot, decode_wal_frames, encode_wal_frame, encode_wal_header,
};
use crate::{SNAPSHOT_FILENAME, WAL_FILENAME};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

const MANIFEST_KEY: &str = "manifest.json";
const MANIFEST_VERSION: u32 = 1;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum PitrError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("WAL format error: {0}")]
    Format(#[from] FormatError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("invalid backup URI '{0}'")]
    InvalidUri(String),
    #[error("invalid RFC3339 timestamp '{0}'")]
    InvalidTimestamp(String),
    #[error("CRC32 mismatch for '{key}': expected {expected:#010x}, got {actual:#010x}")]
    CrcMismatch {
        key: String,
        expected: u32,
        actual: u32,
    },
    #[error("no backup manifest found at destination")]
    NoManifest,
    #[error("missing object '{0}' in backup archive")]
    MissingObject(String),
}

/// Metadata for an archived full snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchivedSnapshotMeta {
    pub revision: u64,
    pub timestamp_unix_secs: u64,
    pub crc32: u32,
    pub bytes: u64,
    pub object_key: String,
}

/// Metadata for an archived incremental WAL segment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchivedSegmentMeta {
    pub min_revision: u64,
    pub max_revision: u64,
    pub timestamp_unix_secs: u64,
    pub crc32: u32,
    pub bytes: u64,
    pub object_key: String,
}

/// Backup catalog stored as `manifest.json` in the target bucket or directory.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BackupManifest {
    pub version: u32,
    pub snapshots: Vec<ArchivedSnapshotMeta>,
    pub segments: Vec<ArchivedSegmentMeta>,
}

/// Result returned after a backup archival pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSummary {
    pub archived_snapshot_rev: Option<u64>,
    pub archived_wal_records: usize,
    pub max_archived_rev: u64,
}

/// Result returned after a PITR restore pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreSummary {
    pub restored_snapshot_rev: u64,
    pub replayed_wal_records: usize,
    pub restored_max_rev: u64,
}

/// Object storage abstraction implemented by `LocalFsBackend` and `S3Backend`.
pub trait ObjectBackend: Send + Sync {
    fn put_object<'a>(
        &'a self,
        key: &'a str,
        data: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), PitrError>>;
    fn get_object<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, PitrError>>;
}

/// Local filesystem backend (`file:///path/to/backup`).
#[derive(Debug, Clone)]
pub struct LocalFsBackend {
    root: PathBuf,
}

impl LocalFsBackend {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn full_path(&self, key: &str) -> PathBuf {
        self.root.join(key)
    }
}

impl ObjectBackend for LocalFsBackend {
    fn put_object<'a>(
        &'a self,
        key: &'a str,
        data: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), PitrError>> {
        Box::pin(async move {
            let path = self.full_path(key);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = path.with_extension("tmp");
            fs::write(&tmp, &data)?;
            fs::rename(&tmp, &path)?;
            Ok(())
        })
    }

    fn get_object<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, PitrError>> {
        Box::pin(async move {
            let path = self.full_path(key);
            if !path.exists() {
                return Ok(None);
            }
            Ok(Some(fs::read(path)?))
        })
    }
}

/// Configuration for an S3-compatible object store.
#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
}

impl S3Config {
    /// Builds an `S3Config` from an `s3://bucket[/prefix]` URI and standard AWS/S3 env vars.
    pub fn from_uri_and_env(uri: &str) -> Result<Self, PitrError> {
        let rest = uri
            .strip_prefix("s3://")
            .ok_or_else(|| PitrError::InvalidUri(uri.to_string()))?;
        let (bucket, prefix) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx + 1..].trim_matches('/').to_string()),
            None => (rest, String::new()),
        };
        if bucket.is_empty() {
            return Err(PitrError::InvalidUri(uri.to_string()));
        }
        let region = std::env::var("AWS_REGION")
            .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|_| "us-east-1".to_string());
        let endpoint = std::env::var("S3_ENDPOINT_URL")
            .or_else(|_| std::env::var("AWS_ENDPOINT_URL"))
            .unwrap_or_else(|_| format!("https://s3.{region}.amazonaws.com"));
        let access_key = std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default();
        let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default();
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            bucket: bucket.to_string(),
            prefix,
            region,
            access_key,
            secret_key,
        })
    }

    fn full_key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.trim_start_matches('/').to_string()
        } else {
            format!("{}/{}", self.prefix, key.trim_start_matches('/'))
        }
    }
}

/// Pure-HTTP S3-compatible backend using AWS Signature Version 4.
#[derive(Debug, Clone)]
pub struct S3Backend {
    cfg: S3Config,
    client: reqwest::Client,
}

impl S3Backend {
    pub fn new(cfg: S3Config) -> Self {
        Self {
            cfg,
            client: reqwest::Client::new(),
        }
    }

    fn object_url(&self, full_key: &str) -> (String, String, String) {
        let endpoint = &self.cfg.endpoint;
        let host = endpoint
            .strip_prefix("https://")
            .or_else(|| endpoint.strip_prefix("http://"))
            .unwrap_or(endpoint)
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        let canonical_uri = format!("/{}/{}", self.cfg.bucket, full_key.trim_start_matches('/'));
        let url = format!("{endpoint}{canonical_uri}");
        (url, host, canonical_uri)
    }
}

impl ObjectBackend for S3Backend {
    fn put_object<'a>(
        &'a self,
        key: &'a str,
        data: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), PitrError>> {
        Box::pin(async move {
            let full_key = self.cfg.full_key(key);
            let (url, host, canonical_uri) = self.object_url(&full_key);
            let amz_date = format_amz_date(unix_now_secs());
            let sig = sign_sigv4(
                "PUT",
                &host,
                &canonical_uri,
                "",
                &self.cfg.region,
                &self.cfg.access_key,
                &self.cfg.secret_key,
                &data,
                &amz_date,
            );
            let resp = self
                .client
                .put(&url)
                .header("host", &sig.host)
                .header("x-amz-date", &sig.amz_date)
                .header("x-amz-content-sha256", &sig.payload_hash)
                .header("authorization", &sig.authorization)
                .body(data)
                .send()
                .await
                .map_err(|e| PitrError::Http(e.to_string()))?;
            if !resp.status().is_success() {
                return Err(PitrError::Http(format!(
                    "S3 PUT {url} failed with HTTP {}",
                    resp.status()
                )));
            }
            Ok(())
        })
    }

    fn get_object<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, PitrError>> {
        Box::pin(async move {
            let full_key = self.cfg.full_key(key);
            let (url, host, canonical_uri) = self.object_url(&full_key);
            let amz_date = format_amz_date(unix_now_secs());
            let sig = sign_sigv4(
                "GET",
                &host,
                &canonical_uri,
                "",
                &self.cfg.region,
                &self.cfg.access_key,
                &self.cfg.secret_key,
                &[],
                &amz_date,
            );
            let resp = self
                .client
                .get(&url)
                .header("host", &sig.host)
                .header("x-amz-date", &sig.amz_date)
                .header("x-amz-content-sha256", &sig.payload_hash)
                .header("authorization", &sig.authorization)
                .send()
                .await
                .map_err(|e| PitrError::Http(e.to_string()))?;
            if resp.status().as_u16() == 404 {
                return Ok(None);
            }
            if !resp.status().is_success() {
                return Err(PitrError::Http(format!(
                    "S3 GET {url} failed with HTTP {}",
                    resp.status()
                )));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| PitrError::Http(e.to_string()))?;
            Ok(Some(bytes.to_vec()))
        })
    }
}

/// Opens either a `LocalFsBackend` (`file://...` or filesystem path) or `S3Backend` (`s3://...`).
pub fn open_backend_from_uri(uri: &str) -> Result<Box<dyn ObjectBackend>, PitrError> {
    if uri.starts_with("s3://") {
        let cfg = S3Config::from_uri_and_env(uri)?;
        Ok(Box::new(S3Backend::new(cfg)))
    } else if let Some(path) = uri.strip_prefix("file://") {
        if path.is_empty() {
            return Err(PitrError::InvalidUri(uri.to_string()));
        }
        Ok(Box::new(LocalFsBackend::new(PathBuf::from(path))))
    } else {
        Ok(Box::new(LocalFsBackend::new(PathBuf::from(uri))))
    }
}

/// Archives the current `snapshot.bin` (if newer) and incremental WAL records from `data_dir`.
pub async fn archive_data_dir(
    data_dir: &Path,
    backend: &dyn ObjectBackend,
) -> Result<BackupSummary, PitrError> {
    archive_data_dir_at(data_dir, backend, unix_now_secs()).await
}

/// Same as `archive_data_dir` with an explicit Unix timestamp (useful for deterministic PITR tests).
pub async fn archive_data_dir_at(
    data_dir: &Path,
    backend: &dyn ObjectBackend,
    now_secs: u64,
) -> Result<BackupSummary, PitrError> {
    let mut manifest = match backend.get_object(MANIFEST_KEY).await? {
        Some(raw) => serde_json::from_slice::<BackupManifest>(&raw)?,
        None => BackupManifest {
            version: MANIFEST_VERSION,
            snapshots: Vec::new(),
            segments: Vec::new(),
        },
    };
    manifest.version = MANIFEST_VERSION;

    let last_snap_rev = manifest
        .snapshots
        .iter()
        .map(|s| s.revision)
        .max()
        .unwrap_or(0);
    let last_seg_rev = manifest
        .segments
        .iter()
        .map(|s| s.max_revision)
        .max()
        .unwrap_or(0);
    let mut max_archived_rev = last_snap_rev.max(last_seg_rev);
    let mut archived_snapshot_rev = None;

    // 1. Archive snapshot.bin if present and newer than previously archived snapshots.
    let snap_path = data_dir.join(SNAPSHOT_FILENAME);
    if snap_path.exists() {
        let snap_bytes = fs::read(&snap_path)?;
        let decoded = decode_snapshot(snap_bytes.as_slice())?;
        if decoded.snapshot_rev > last_snap_rev {
            let crc = crc32fast::hash(&snap_bytes);
            let key = format!("snapshots/snap-{:012}-{now_secs}.bin", decoded.snapshot_rev);
            let len = snap_bytes.len() as u64;
            backend.put_object(&key, snap_bytes).await?;
            manifest.snapshots.push(ArchivedSnapshotMeta {
                revision: decoded.snapshot_rev,
                timestamp_unix_secs: now_secs,
                crc32: crc,
                bytes: len,
                object_key: key,
            });
            archived_snapshot_rev = Some(decoded.snapshot_rev);
            max_archived_rev = max_archived_rev.max(decoded.snapshot_rev);
        }
    }

    // 2. Archive incremental WAL records newer than max_archived_rev.
    let wal_path = data_dir.join(WAL_FILENAME);
    let mut archived_wal_records = 0usize;
    if wal_path.exists() {
        let wal_bytes = fs::read(&wal_path)?;
        let (records, _, _) = decode_wal_frames(&wal_bytes)?;
        let incremental: Vec<&WalRecord> = records
            .iter()
            .filter(|r| r.revision > max_archived_rev)
            .collect();
        if !incremental.is_empty() {
            let min_rev = incremental.iter().map(|r| r.revision).min().unwrap_or(0);
            let max_rev = incremental.iter().map(|r| r.revision).max().unwrap_or(0);
            let mut seg_buf = Vec::new();
            seg_buf.extend_from_slice(&encode_wal_header());
            for rec in &incremental {
                encode_wal_frame(rec, &mut seg_buf)?;
            }
            let crc = crc32fast::hash(&seg_buf);
            let key = format!("segments/wal-{min_rev:012}-{max_rev:012}-{now_secs}.log");
            let len = seg_buf.len() as u64;
            backend.put_object(&key, seg_buf).await?;
            manifest.segments.push(ArchivedSegmentMeta {
                min_revision: min_rev,
                max_revision: max_rev,
                timestamp_unix_secs: now_secs,
                crc32: crc,
                bytes: len,
                object_key: key,
            });
            archived_wal_records = incremental.len();
            max_archived_rev = max_archived_rev.max(max_rev);
        }
    }

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    backend.put_object(MANIFEST_KEY, manifest_bytes).await?;

    Ok(BackupSummary {
        archived_snapshot_rev,
        archived_wal_records,
        max_archived_rev,
    })
}

/// Restores a clean `snapshot.bin` + `wal.log` into `target_dir` up to `target_rev` (inclusive),
/// verifying CRC32 checksums on every snapshot and WAL segment.
pub async fn restore_to_revision(
    backend: &dyn ObjectBackend,
    target_dir: &Path,
    target_rev: u64,
) -> Result<RestoreSummary, PitrError> {
    let manifest_bytes = backend
        .get_object(MANIFEST_KEY)
        .await?
        .ok_or(PitrError::NoManifest)?;
    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes)?;
    restore_filtered(backend, target_dir, &manifest, target_rev, u64::MAX).await
}

/// Restores a clean `snapshot.bin` + `wal.log` into `target_dir` as of `target_rfc3339`,
/// verifying CRC32 checksums on every snapshot and WAL segment.
pub async fn restore_to_timestamp(
    backend: &dyn ObjectBackend,
    target_dir: &Path,
    target_rfc3339: &str,
) -> Result<RestoreSummary, PitrError> {
    let target_unix = parse_rfc3339_unix_secs(target_rfc3339)?;
    let manifest_bytes = backend
        .get_object(MANIFEST_KEY)
        .await?
        .ok_or(PitrError::NoManifest)?;
    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes)?;
    restore_filtered(backend, target_dir, &manifest, u64::MAX, target_unix).await
}

async fn restore_filtered(
    backend: &dyn ObjectBackend,
    target_dir: &Path,
    manifest: &BackupManifest,
    max_rev: u64,
    max_ts: u64,
) -> Result<RestoreSummary, PitrError> {
    fs::create_dir_all(target_dir)?;

    let chosen_snap = manifest
        .snapshots
        .iter()
        .filter(|s| s.revision <= max_rev && s.timestamp_unix_secs <= max_ts)
        .max_by_key(|s| s.revision);

    let mut snap_rev = 0u64;
    let snap_dest = target_dir.join(SNAPSHOT_FILENAME);
    if let Some(snap_meta) = chosen_snap {
        let bytes = backend
            .get_object(&snap_meta.object_key)
            .await?
            .ok_or_else(|| PitrError::MissingObject(snap_meta.object_key.clone()))?;
        let actual_crc = crc32fast::hash(&bytes);
        if actual_crc != snap_meta.crc32 {
            return Err(PitrError::CrcMismatch {
                key: snap_meta.object_key.clone(),
                expected: snap_meta.crc32,
                actual: actual_crc,
            });
        }
        let decoded = decode_snapshot(bytes.as_slice())?;
        snap_rev = decoded.snapshot_rev;
        fs::write(&snap_dest, &bytes)?;
    } else if snap_dest.exists() {
        let _ = fs::remove_file(&snap_dest);
    }

    // Collect and sort eligible WAL segments
    let mut segs: Vec<&ArchivedSegmentMeta> = manifest
        .segments
        .iter()
        .filter(|s| {
            s.max_revision > snap_rev
                && s.min_revision <= max_rev
                && s.timestamp_unix_secs <= max_ts
        })
        .collect();
    segs.sort_by_key(|s| (s.min_revision, s.max_revision));

    let mut wal_out = Vec::new();
    wal_out.extend_from_slice(&encode_wal_header());
    let mut replayed = 0usize;
    let mut highest_rev = snap_rev;

    for seg in segs {
        let bytes = backend
            .get_object(&seg.object_key)
            .await?
            .ok_or_else(|| PitrError::MissingObject(seg.object_key.clone()))?;
        let actual_crc = crc32fast::hash(&bytes);
        if actual_crc != seg.crc32 {
            return Err(PitrError::CrcMismatch {
                key: seg.object_key.clone(),
                expected: seg.crc32,
                actual: actual_crc,
            });
        }
        let (records, _, _) = decode_wal_frames(&bytes)?;
        for rec in records {
            if rec.revision > highest_rev && rec.revision <= max_rev {
                encode_wal_frame(&rec, &mut wal_out)?;
                highest_rev = rec.revision;
                replayed += 1;
            }
        }
    }

    fs::write(target_dir.join(WAL_FILENAME), &wal_out)?;

    Ok(RestoreSummary {
        restored_snapshot_rev: snap_rev,
        replayed_wal_records: replayed,
        restored_max_rev: highest_rev,
    })
}

// ---------------------------------------------------------------------------
// Pure-Rust AWS SigV4 Signer & Time Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    pub host: String,
    pub amz_date: String,
    pub payload_hash: String,
    pub authorization: String,
}

/// Computes AWS Signature Version 4 headers for an S3 HTTP request.
#[allow(clippy::too_many_arguments)]
pub fn sign_sigv4(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    payload: &[u8],
    amz_date: &str,
) -> SignedHeaders {
    let date_stamp = &amz_date[..8.min(amz_date.len())];
    let payload_hash = hex_lower(&sha256_bytes(payload));
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        hex_lower(&sha256_bytes(canonical_request.as_bytes()))
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    SignedHeaders {
        host: host.to_string(),
        amz_date: amz_date.to_string(),
        payload_hash,
        authorization,
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = sha256_bytes(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Formats a Unix timestamp in seconds as AWS `YYYYMMDDTHHMMSSZ`.
pub fn format_amz_date(unix_secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = unix_secs_to_ymdhms(unix_secs);
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

/// Parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ` or `+HH:MM` / `-HH:MM`) into Unix seconds.
pub fn parse_rfc3339_unix_secs(s: &str) -> Result<u64, PitrError> {
    let trimmed = s.trim();
    if trimmed.len() < 20 {
        return Err(PitrError::InvalidTimestamp(s.to_string()));
    }
    let y: i64 = trimmed[0..4]
        .parse()
        .map_err(|_| PitrError::InvalidTimestamp(s.to_string()))?;
    let m: i64 = trimmed[5..7]
        .parse()
        .map_err(|_| PitrError::InvalidTimestamp(s.to_string()))?;
    let d: i64 = trimmed[8..10]
        .parse()
        .map_err(|_| PitrError::InvalidTimestamp(s.to_string()))?;
    let hh: i64 = trimmed[11..13]
        .parse()
        .map_err(|_| PitrError::InvalidTimestamp(s.to_string()))?;
    let mm: i64 = trimmed[14..16]
        .parse()
        .map_err(|_| PitrError::InvalidTimestamp(s.to_string()))?;
    let ss: i64 = trimmed[17..19]
        .parse()
        .map_err(|_| PitrError::InvalidTimestamp(s.to_string()))?;

    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return Err(PitrError::InvalidTimestamp(s.to_string()));
    }

    // Skip optional fractional seconds
    let rest = &trimmed[19..];
    let tz = if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        &after_dot[digits..]
    } else {
        rest
    };

    let tz_offset_secs: i64 = if tz == "Z" || tz == "z" {
        0
    } else if tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) {
        let sign = if tz.starts_with('+') { 1 } else { -1 };
        let th: i64 = tz[1..3]
            .parse()
            .map_err(|_| PitrError::InvalidTimestamp(s.to_string()))?;
        let tm: i64 = tz[4..6]
            .parse()
            .map_err(|_| PitrError::InvalidTimestamp(s.to_string()))?;
        sign * (th * 3600 + tm * 60)
    } else {
        return Err(PitrError::InvalidTimestamp(s.to_string()));
    };

    let days = days_from_civil(y, m, d);
    let secs = days * 86400 + hh * 3600 + mm * 60 + ss - tz_offset_secs;
    u64::try_from(secs).map_err(|_| PitrError::InvalidTimestamp(s.to_string()))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn unix_secs_to_ymdhms(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (mp + if mp < 10 { 3 } else { -9 }) as u32;
    let y = y + i64::from(m <= 2);
    (y, m, d, hh, mm, ss)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Wal, WalConfig, WalSnapshotEntry};
    use bytes::Bytes;

    #[test]
    fn sigv4_produces_deterministic_authorization_header() {
        let sig = sign_sigv4(
            "PUT",
            "s3.us-east-1.amazonaws.com",
            "/my-bucket/manifest.json",
            "",
            "us-east-1",
            "AKIAEXAMPLE",
            "secret-example",
            b"hello-pitr",
            "20261223T150000Z",
        );
        assert!(sig.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261223/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        assert_eq!(sig.payload_hash.len(), 64);
    }

    #[test]
    fn rfc3339_roundtrips_with_utc_and_offset() {
        let ts = parse_rfc3339_unix_secs("2026-12-23T15:30:00Z").unwrap();
        assert_eq!(format_amz_date(ts), "20261223T153000Z");
        let ts_berlin = parse_rfc3339_unix_secs("2026-12-23T16:30:00+01:00").unwrap();
        assert_eq!(ts, ts_berlin);
    }

    #[tokio::test]
    async fn backup_and_pitr_restore_by_revision_and_timestamp() {
        let src_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let backend = LocalFsBackend::new(backup_dir.path());

        let (wal, _) = Wal::open(src_dir.path(), WalConfig::default()).unwrap();
        // Write revisions 1 and 2 and snapshot at rev 2
        wal.append_put(1, Bytes::from_static(b"k1"), Bytes::from_static(b"v1"))
            .unwrap();
        let tok2 = wal
            .append_put(2, Bytes::from_static(b"k2"), Bytes::from_static(b"v2"))
            .unwrap();
        wal.wait_durable(tok2.revision).await.unwrap();
        wal.write_snapshot(
            2,
            vec![
                WalSnapshotEntry {
                    key: Bytes::from_static(b"k1"),
                    value: Bytes::from_static(b"v1"),
                    create_revision: 1,
                    mod_revision: 1,
                    version: 1,
                },
                WalSnapshotEntry {
                    key: Bytes::from_static(b"k2"),
                    value: Bytes::from_static(b"v2"),
                    create_revision: 2,
                    mod_revision: 2,
                    version: 1,
                },
            ],
        )
        .unwrap();

        // Backup pass 1 at t=1700000100 (captures snapshot rev 2)
        let b1 = archive_data_dir_at(src_dir.path(), &backend, 1_700_000_100)
            .await
            .unwrap();
        assert_eq!(b1.archived_snapshot_rev, Some(2));
        assert_eq!(b1.max_archived_rev, 2);

        // Append revisions 3 and 4
        wal.append_put(3, Bytes::from_static(b"k3"), Bytes::from_static(b"v3"))
            .unwrap();
        let tok4 = wal
            .append_put(4, Bytes::from_static(b"k4"), Bytes::from_static(b"v4"))
            .unwrap();
        wal.wait_durable(tok4.revision).await.unwrap();

        // Backup pass 2 at t=1700000200 (captures incremental WAL revs 3..=4)
        let b2 = archive_data_dir_at(src_dir.path(), &backend, 1_700_000_200)
            .await
            .unwrap();
        assert_eq!(b2.archived_snapshot_rev, None);
        assert_eq!(b2.archived_wal_records, 2);
        assert_eq!(b2.max_archived_rev, 4);

        // Restore to revision 3 (should include snapshot rev 2 + WAL rev 3, excluding rev 4)
        let restore_rev3 = tempfile::tempdir().unwrap();
        let r3 = restore_to_revision(&backend, restore_rev3.path(), 3)
            .await
            .unwrap();
        assert_eq!(r3.restored_snapshot_rev, 2);
        assert_eq!(r3.replayed_wal_records, 1);
        assert_eq!(r3.restored_max_rev, 3);

        let (_wal_r3, rec3) = Wal::open(restore_rev3.path(), WalConfig::default()).unwrap();
        assert_eq!(rec3.stats.recovered_max_rev, 3);
        assert_eq!(rec3.wal_records.len(), 1);
        assert_eq!(rec3.wal_records[0].key, Bytes::from_static(b"k3"));

        // Restore by timestamp to t=1700000150 (before backup pass 2 -> rev 2 only)
        let restore_ts = tempfile::tempdir().unwrap();
        let rts = restore_to_timestamp(&backend, restore_ts.path(), "2023-11-14T22:15:50Z")
            .await
            .unwrap();
        assert_eq!(rts.restored_snapshot_rev, 2);
        assert_eq!(rts.replayed_wal_records, 0);
        assert_eq!(rts.restored_max_rev, 2);
    }
}
