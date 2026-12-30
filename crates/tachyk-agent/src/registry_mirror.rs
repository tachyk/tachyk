//! Built-in OCI Distribution Spec v2 pull-through cache / registry mirror server
//! and air-gapped OCI Image Layout bundle export/import.
//!
//! Features:
//! - Pure-Rust OCI Distribution v2 HTTP server (`GET/HEAD /v2/»,
//!   `/v2/<name>/manifests/<reference>», `/v2/<name>/blobs/<digest>», `/v2/_catalog»)
//! - Content-addressed SHA-256 disk storage with strict digest verification
//! - Single-flight deduplication for concurrent pulls of the same blob or manifest
//! - Configurable disk quota with LRU eviction
//! - Mirror rewrite rules (`<host>=<upstream>») and `?ns=<host>» routing
//! - Air-gapped `--offline» mode serving exclusively from local cache
//! - Upstream `WWW-Authenticate: Bearer» token exchange
//! - Prometheus exposition metrics (`GET /metrics» and shared global counters)
//! - Standard OCI Image Layout v1.0.0 tar bundle export and SHA-256-verified import

use crate::oci_image::ImageRef;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tar::{Archive, Builder as TarBuilder, Header as TarHeader};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Default maximum disk cache size: 10 GiB.
pub const DEFAULT_MAX_CACHE_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Standard OCI Image Layout version string.
pub const OCI_IMAGE_LAYOUT_VERSION: &str = "1.0.0";

const ACCEPT_MANIFEST_HEADER: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

const DEFAULT_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

// Global lock-free Prometheus counters so tachyk-compat /metrics also exposes mirror stats.
static GLOBAL_HITS_TOTAL: AtomicU64 = AtomicU64::new(0);
static GLOBAL_MISSES_TOTAL: AtomicU64 = AtomicU64::new(0);
static GLOBAL_BYTES_SERVED_TOTAL: AtomicU64 = AtomicU64::new(0);
static GLOBAL_CACHE_BYTES: AtomicU64 = AtomicU64::new(0);

/// Snapshot of Prometheus metrics for the built-in OCI registry mirror.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegistryMirrorMetricsSnapshot {
    pub hits_total: u64,
    pub misses_total: u64,
    pub bytes_served_total: u64,
    pub cache_bytes: u64,
}

/// Returns the process-wide OCI registry mirror metrics snapshot.
pub fn registry_mirror_metrics() -> RegistryMirrorMetricsSnapshot {
    RegistryMirrorMetricsSnapshot {
        hits_total: GLOBAL_HITS_TOTAL.load(Ordering::Relaxed),
        misses_total: GLOBAL_MISSES_TOTAL.load(Ordering::Relaxed),
        bytes_served_total: GLOBAL_BYTES_SERVED_TOTAL.load(Ordering::Relaxed),
        cache_bytes: GLOBAL_CACHE_BYTES.load(Ordering::Relaxed),
    }
}

/// Renders the four canonical Prometheus registry mirror metrics in text exposition format.
pub fn render_prometheus_metrics(snap: RegistryMirrorMetricsSnapshot) -> String {
    let mut out = String::with_capacity(512);
    out.push_str(
        "# HELP tachyk_registry_mirror_hits_total Cumulative OCI registry mirror cache hits.\n",
    );
    out.push_str("# TYPE tachyk_registry_mirror_hits_total counter\n");
    let _ = writeln!(out, "tachyk_registry_mirror_hits_total {}", snap.hits_total);
    out.push_str(
        "# HELP tachyk_registry_mirror_misses_total Cumulative OCI registry mirror cache misses.\n",
    );
    out.push_str("# TYPE tachyk_registry_mirror_misses_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_registry_mirror_misses_total {}",
        snap.misses_total
    );
    out.push_str("# HELP tachyk_registry_mirror_bytes_served_total Cumulative bytes served by the OCI registry mirror.\n");
    out.push_str("# TYPE tachyk_registry_mirror_bytes_served_total counter\n");
    let _ = writeln!(
        out,
        "tachyk_registry_mirror_bytes_served_total {}",
        snap.bytes_served_total
    );
    out.push_str("# HELP tachyk_registry_mirror_cache_bytes Current size in bytes of blobs stored in the OCI registry mirror cache.\n");
    out.push_str("# TYPE tachyk_registry_mirror_cache_bytes gauge\n");
    let _ = writeln!(
        out,
        "tachyk_registry_mirror_cache_bytes {}",
        snap.cache_bytes
    );
    out
}

#[derive(Debug, Default)]
struct ServerMetrics {
    hits_total: AtomicU64,
    misses_total: AtomicU64,
    bytes_served_total: AtomicU64,
    cache_bytes: AtomicU64,
}

impl ServerMetrics {
    fn record_hit(&self) {
        self.hits_total.fetch_add(1, Ordering::Relaxed);
        GLOBAL_HITS_TOTAL.fetch_add(1, Ordering::Relaxed);
    }

    fn record_miss(&self) {
        self.misses_total.fetch_add(1, Ordering::Relaxed);
        GLOBAL_MISSES_TOTAL.fetch_add(1, Ordering::Relaxed);
    }

    fn record_bytes_served(&self, bytes: u64) {
        self.bytes_served_total.fetch_add(bytes, Ordering::Relaxed);
        GLOBAL_BYTES_SERVED_TOTAL.fetch_add(bytes, Ordering::Relaxed);
    }

    fn set_cache_bytes(&self, bytes: u64) {
        self.cache_bytes.store(bytes, Ordering::Relaxed);
        GLOBAL_CACHE_BYTES.store(bytes, Ordering::Relaxed);
    }

    fn snapshot(&self) -> RegistryMirrorMetricsSnapshot {
        RegistryMirrorMetricsSnapshot {
            hits_total: self.hits_total.load(Ordering::Relaxed),
            misses_total: self.misses_total.load(Ordering::Relaxed),
            bytes_served_total: self.bytes_served_total.load(Ordering::Relaxed),
            cache_bytes: self.cache_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Errors returned by the OCI registry mirror server and air-gap bundle tools.
#[derive(Debug, Error)]
pub enum RegistryMirrorError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("HTTP client error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid mirror specification '{0}': expected <host>=<http(s)://upstream>")]
    InvalidMirrorSpec(String),
    #[error("invalid image reference: {0}")]
    InvalidRef(String),
    #[error("invalid SHA-256 digest: {0}")]
    InvalidDigest(String),
    #[error("digest verification failed: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("upstream registry returned status {0}: {1}")]
    UpstreamStatus(u16, String),
    #[error("offline mode: object not found in local cache ({0})")]
    OfflineMiss(String),
    #[error("invalid OCI bundle: {0}")]
    InvalidBundle(String),
    #[error("unsafe tar entry path rejected: {0}")]
    UnsafePath(String),
}

/// Configuration for the built-in OCI registry pull-through cache / mirror server.
#[derive(Debug, Clone)]
pub struct RegistryMirrorConfig {
    /// TCP bind address for the OCI Distribution v2 HTTP server.
    pub bind: SocketAddr,
    /// Directory holding content-addressed blobs and manifest metadata.
    pub cache_dir: PathBuf,
    /// Maximum on-disk blob cache size in bytes (0 disables LRU eviction).
    pub max_cache_bytes: u64,
    /// Host-to-upstream rewrite rules (e.g. `docker.io -> https://registry-1.docker.io»).
    pub mirrors: BTreeMap<String, String>,
    /// Air-gap offline mode: serve strictly from local cache with zero outbound network calls.
    pub offline: bool,
}

impl Default for RegistryMirrorConfig {
    fn default() -> Self {
        let mut mirrors = BTreeMap::new();
        mirrors.insert(
            "docker.io".to_string(),
            "https://registry-1.docker.io".to_string(),
        );
        mirrors.insert(
            "registry-1.docker.io".to_string(),
            "https://registry-1.docker.io".to_string(),
        );
        mirrors.insert("ghcr.io".to_string(), "https://ghcr.io".to_string());
        mirrors.insert("quay.io".to_string(), "https://quay.io".to_string());
        mirrors.insert(
            "registry.k8s.io".to_string(),
            "https://registry.k8s.io".to_string(),
        );
        mirrors.insert("gcr.io".to_string(), "https://gcr.io".to_string());
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 5000)),
            cache_dir: std::env::temp_dir().join("tachyk-registry-cache"),
            max_cache_bytes: DEFAULT_MAX_CACHE_BYTES,
            mirrors,
            offline: false,
        }
    }
}

/// Parses a single `<host>=<upstream>» mirror rewrite rule.
pub fn parse_mirror_spec(spec: &str) -> Result<(String, String), RegistryMirrorError> {
    let Some((host_raw, upstream_raw)) = spec.split_once('=') else {
        return Err(RegistryMirrorError::InvalidMirrorSpec(spec.to_string()));
    };
    let host = host_raw.trim().to_ascii_lowercase();
    let upstream = upstream_raw.trim().trim_end_matches('/').to_string();
    if host.is_empty()
        || (!upstream.starts_with("http://") && !upstream.starts_with("https://"))
        || upstream.len() <= "https://".len()
    {
        return Err(RegistryMirrorError::InvalidMirrorSpec(spec.to_string()));
    }
    Ok((host, upstream))
}

/// Computes the lowercase hex SHA-256 digest of `data».
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Validates that `digest» has the exact `sha256:<64 lowercase hex>» form and returns the hex part.
pub fn parse_sha256_digest(digest: &str) -> Result<&str, RegistryMirrorError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(RegistryMirrorError::InvalidDigest(digest.to_string()));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(RegistryMirrorError::InvalidDigest(digest.to_string()));
    }
    Ok(hex)
}

/// Verifies that `data» hashes to `expected» (`sha256:<hex>»), returning the hex part on success.
pub fn verify_sha256_digest(expected: &str, data: &[u8]) -> Result<String, RegistryMirrorError> {
    let expected_hex = parse_sha256_digest(expected)?;
    let actual_hex = sha256_hex(data);
    if actual_hex != expected_hex {
        return Err(RegistryMirrorError::DigestMismatch {
            expected: expected.to_string(),
            actual: format!("sha256:{actual_hex}"),
        });
    }
    Ok(actual_hex)
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn validate_repository_name(repo: &str) -> bool {
    !repo.is_empty()
        && !repo.starts_with('/')
        && !repo.ends_with('/')
        && !repo.contains("..")
        && !repo.contains('\\')
        && !repo.contains('\0')
}

fn validate_reference(reference: &str) -> bool {
    !reference.is_empty()
        && !reference.contains('/')
        && !reference.contains("..")
        && !reference.contains('\\')
        && !reference.contains('\0')
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestMeta {
    repository: String,
    reference: String,
    digest: String,
    media_type: String,
    updated_at_ms: u64,
}

#[derive(Debug, Clone)]
struct CachedManifest {
    bytes: Bytes,
    digest: String,
    media_type: String,
}

#[derive(Debug, Clone)]
struct LruEntry {
    size: u64,
    last_used: u64,
}

#[derive(Debug, Default)]
struct LruState {
    entries: HashMap<String, LruEntry>,
    total_bytes: u64,
    seq: u64,
}

impl LruState {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }
}

/// Content-addressed SHA-256 disk cache with LRU eviction and manifest tag metadata.
pub struct OciDiskCache {
    root: PathBuf,
    blobs_dir: PathBuf,
    manifests_dir: PathBuf,
    max_cache_bytes: u64,
    lru: Mutex<LruState>,
    metrics: Arc<ServerMetrics>,
}

impl OciDiskCache {
    /// Opens or initializes an OCI disk cache at `root».
    pub fn open(root: PathBuf, max_cache_bytes: u64) -> Result<Self, RegistryMirrorError> {
        Self::open_with_metrics(root, max_cache_bytes, Arc::new(ServerMetrics::default()))
    }

    fn open_with_metrics(
        root: PathBuf,
        max_cache_bytes: u64,
        metrics: Arc<ServerMetrics>,
    ) -> Result<Self, RegistryMirrorError> {
        let blobs_dir = root.join("blobs").join("sha256");
        let manifests_dir = root.join("manifests");
        fs::create_dir_all(&blobs_dir)?;
        fs::create_dir_all(&manifests_dir)?;

        let layout_path = root.join("oci-layout");
        if !layout_path.exists() {
            let layout = serde_json::json!({ "imageLayoutVersion": OCI_IMAGE_LAYOUT_VERSION });
            fs::write(&layout_path, serde_json::to_vec(&layout)?)?;
        }

        let mut lru = LruState::default();
        let mut initial_files: Vec<(String, u64, u64)> = Vec::new();
        if let Ok(read_dir) = fs::read_dir(&blobs_dir) {
            for entry in read_dir.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.len() == 64
                    && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    && let Ok(meta) = entry.metadata()
                    && meta.is_file()
                {
                    let mtime_ms = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    initial_files.push((name, meta.len(), mtime_ms));
                }
            }
        }
        initial_files.sort_by_key(|(_, _, mtime)| *mtime);
        for (hex, size, _) in initial_files {
            let seq = lru.next_seq();
            lru.total_bytes = lru.total_bytes.saturating_add(size);
            lru.entries.insert(
                hex,
                LruEntry {
                    size,
                    last_used: seq,
                },
            );
        }
        metrics.set_cache_bytes(lru.total_bytes);

        Ok(Self {
            root,
            blobs_dir,
            manifests_dir,
            max_cache_bytes,
            lru: Mutex::new(lru),
            metrics,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn current_cache_bytes(&self) -> u64 {
        self.lru.lock().total_bytes
    }

    fn blob_path(&self, hex: &str) -> PathBuf {
        self.blobs_dir.join(hex)
    }

    fn manifest_meta_path(&self, repository: &str, reference: &str) -> PathBuf {
        let key = sha256_hex(format!("{repository}\0{reference}").as_bytes());
        self.manifests_dir.join(format!("{key}.json"))
    }

    /// Reads a cached blob by `sha256:<hex>» digest and updates its LRU recency.
    pub fn get_blob(&self, digest: &str) -> Result<Option<Bytes>, RegistryMirrorError> {
        let hex = parse_sha256_digest(digest)?;
        let path = self.blob_path(hex);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(RegistryMirrorError::Io(e)),
        };
        let mut lru = self.lru.lock();
        let seq = lru.next_seq();
        if let Some(entry) = lru.entries.get_mut(hex) {
            entry.last_used = seq;
        } else {
            let size = bytes.len() as u64;
            lru.total_bytes = lru.total_bytes.saturating_add(size);
            lru.entries.insert(
                hex.to_string(),
                LruEntry {
                    size,
                    last_used: seq,
                },
            );
            self.metrics.set_cache_bytes(lru.total_bytes);
        }
        Ok(Some(Bytes::from(bytes)))
    }

    /// Checks whether a blob exists on disk and returns its size in bytes.
    pub fn head_blob(&self, digest: &str) -> Result<Option<u64>, RegistryMirrorError> {
        let hex = parse_sha256_digest(digest)?;
        let path = self.blob_path(hex);
        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let mut lru = self.lru.lock();
                let seq = lru.next_seq();
                if let Some(entry) = lru.entries.get_mut(hex) {
                    entry.last_used = seq;
                }
                Ok(Some(meta.len()))
            }
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(RegistryMirrorError::Io(e)),
        }
    }

    /// Strictly verifies `data» against `expected_digest» (if provided) or computes its SHA-256,
    /// writes it atomically into content-addressed storage, and runs LRU eviction if over quota.
    pub fn put_blob(
        &self,
        expected_digest: Option<&str>,
        data: &[u8],
    ) -> Result<String, RegistryMirrorError> {
        let hex = match expected_digest {
            Some(exp) => verify_sha256_digest(exp, data)?,
            None => sha256_hex(data),
        };
        let path = self.blob_path(&hex);
        if !path.exists() {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = self
                .blobs_dir
                .join(format!("{hex}.tmp-{}-{seq}", std::process::id()));
            {
                let mut f = File::create(&tmp)?;
                f.write_all(data)?;
                f.flush()?;
            }
            if let Err(err) = fs::rename(&tmp, &path) {
                let _ = fs::remove_file(&tmp);
                if !path.exists() {
                    return Err(RegistryMirrorError::Io(err));
                }
            }
        }

        let size = data.len() as u64;
        let mut to_remove = Vec::new();
        let total_after = {
            let mut lru = self.lru.lock();
            let seq = lru.next_seq();
            if let Some(existing) = lru.entries.get_mut(&hex) {
                existing.last_used = seq;
            } else {
                lru.total_bytes = lru.total_bytes.saturating_add(size);
                lru.entries.insert(
                    hex.clone(),
                    LruEntry {
                        size,
                        last_used: seq,
                    },
                );
            }

            if self.max_cache_bytes > 0 && lru.total_bytes > self.max_cache_bytes {
                let mut candidates: Vec<(String, u64, u64)> = lru
                    .entries
                    .iter()
                    .filter(|(k, _)| k.as_str() != hex.as_str())
                    .map(|(k, v)| (k.clone(), v.last_used, v.size))
                    .collect();
                candidates.sort_by_key(|(_, last_used, _)| *last_used);
                for (victim_hex, _, victim_size) in candidates {
                    if lru.total_bytes <= self.max_cache_bytes {
                        break;
                    }
                    lru.entries.remove(&victim_hex);
                    lru.total_bytes = lru.total_bytes.saturating_sub(victim_size);
                    to_remove.push(victim_hex);
                }
            }
            lru.total_bytes
        };

        for victim in to_remove {
            let _ = fs::remove_file(self.blob_path(&victim));
        }
        self.metrics.set_cache_bytes(total_after);
        Ok(format!("sha256:{hex}"))
    }

    /// Reads a cached manifest for `(repository, reference)», verifying its backing blob still exists.
    fn get_manifest(
        &self,
        repository: &str,
        reference: &str,
    ) -> Result<Option<CachedManifest>, RegistryMirrorError> {
        let meta_path = self.manifest_meta_path(repository, reference);
        if let Ok(raw) = fs::read(&meta_path)
            && let Ok(meta) = serde_json::from_slice::<ManifestMeta>(&raw)
            && let Some(bytes) = self.get_blob(&meta.digest)?
        {
            return Ok(Some(CachedManifest {
                bytes,
                digest: meta.digest,
                media_type: meta.media_type,
            }));
        }

        // If reference is itself a sha256 digest and we have that blob, serve it directly.
        if reference.starts_with("sha256:")
            && let Some(bytes) = self.get_blob(reference)?
        {
            let media_type = detect_manifest_media_type(&bytes);
            return Ok(Some(CachedManifest {
                bytes,
                digest: reference.to_string(),
                media_type,
            }));
        }

        Ok(None)
    }

    /// Stores a manifest blob and its `(repository, reference)» metadata mapping.
    fn put_manifest(
        &self,
        repository: &str,
        reference: &str,
        expected_digest: Option<&str>,
        media_type: &str,
        data: &[u8],
    ) -> Result<CachedManifest, RegistryMirrorError> {
        let digest = self.put_blob(expected_digest, data)?;
        let meta = ManifestMeta {
            repository: repository.to_string(),
            reference: reference.to_string(),
            digest: digest.clone(),
            media_type: media_type.to_string(),
            updated_at_ms: now_epoch_ms(),
        };
        let encoded = serde_json::to_vec(&meta)?;
        let meta_path = self.manifest_meta_path(repository, reference);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .manifests_dir
            .join(format!("meta.tmp-{}-{seq}", std::process::id()));
        fs::write(&tmp, &encoded)?;
        let _ = fs::rename(&tmp, &meta_path);

        // Also index by digest so digest-based manifest pulls hit the cache too.
        if reference != digest {
            let digest_meta = ManifestMeta {
                repository: repository.to_string(),
                reference: digest.clone(),
                digest: digest.clone(),
                media_type: media_type.to_string(),
                updated_at_ms: meta.updated_at_ms,
            };
            if let Ok(enc) = serde_json::to_vec(&digest_meta) {
                let dp = self.manifest_meta_path(repository, &digest);
                let _ = fs::write(&dp, enc);
            }
        }

        Ok(CachedManifest {
            bytes: Bytes::copy_from_slice(data),
            digest,
            media_type: media_type.to_string(),
        })
    }

    /// Lists all repositories currently indexed in the local cache (`GET /v2/_catalog»).
    pub fn list_catalog(&self) -> Result<Vec<String>, RegistryMirrorError> {
        let mut repos = BTreeSet::new();
        if let Ok(entries) = fs::read_dir(&self.manifests_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(raw) = fs::read(&path)
                    && let Ok(meta) = serde_json::from_slice::<ManifestMeta>(&raw)
                    && self.head_blob(&meta.digest)?.is_some()
                {
                    repos.insert(meta.repository);
                }
            }
        }
        Ok(repos.into_iter().collect())
    }
}

fn detect_manifest_media_type(bytes: &[u8]) -> String {
    #[derive(Deserialize)]
    struct MediaTypeProbe {
        #[serde(rename = "mediaType")]
        media_type: Option<String>,
        manifests: Option<serde_json::Value>,
    }
    if let Ok(probe) = serde_json::from_slice::<MediaTypeProbe>(bytes) {
        if let Some(mt) = probe.media_type {
            return mt;
        }
        if probe.manifests.is_some() {
            return OCI_INDEX_MEDIA_TYPE.to_string();
        }
    }
    DEFAULT_MANIFEST_MEDIA_TYPE.to_string()
}

type SingleFlightValue<T> = Option<Result<T, String>>;

/// Single-flight deduplicator ensuring concurrent fetches for the same key share one upstream call.
struct SingleFlight<T: Clone> {
    inflight: Mutex<HashMap<String, watch::Receiver<SingleFlightValue<T>>>>,
}

impl<T: Clone> Default for SingleFlight<T> {
    fn default() -> Self {
        Self {
            inflight: Mutex::new(HashMap::new()),
        }
    }
}

enum SingleFlightRole<T> {
    Leader(watch::Sender<SingleFlightValue<T>>),
    Follower(watch::Receiver<SingleFlightValue<T>>),
}

impl<T: Clone> SingleFlight<T> {
    fn acquire(&self, key: &str) -> SingleFlightRole<T> {
        let mut map = self.inflight.lock();
        if let Some(rx) = map.get(key) {
            SingleFlightRole::Follower(rx.clone())
        } else {
            let (tx, rx) = watch::channel(None);
            map.insert(key.to_string(), rx);
            SingleFlightRole::Leader(tx)
        }
    }

    async fn run<F, Fut>(&self, key: String, f: F) -> Result<T, String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T, String>>,
    {
        loop {
            match self.acquire(&key) {
                SingleFlightRole::Leader(tx) => {
                    let result = f().await;
                    let _ = tx.send(Some(result.clone()));
                    self.inflight.lock().remove(&key);
                    return result;
                }
                SingleFlightRole::Follower(mut rx) => loop {
                    if let Some(val) = rx.borrow().clone() {
                        return val;
                    }
                    if rx.changed().await.is_err() {
                        // Leader dropped without sending; retry as new leader.
                        break;
                    }
                },
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CachedToken {
    token: String,
    expires_at: Instant,
}

#[derive(Debug, Deserialize)]
struct BearerTokenResponse {
    token: Option<String>,
    access_token: Option<String>,
    expires_in: Option<u64>,
}

fn parse_bearer_challenge(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let rest = header.strip_prefix("Bearer ")?.trim();
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for part in rest.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let val = v.trim().trim_matches('"').to_string();
        match k.trim() {
            "realm" => realm = Some(val),
            "service" => service = Some(val),
            "scope" => scope = Some(val),
            _ => {}
        }
    }
    Some((realm?, service, scope))
}

struct UpstreamClient {
    http: reqwest::Client,
    tokens: Mutex<HashMap<String, CachedToken>>,
}

impl UpstreamClient {
    fn new() -> Result<Self, RegistryMirrorError> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300))
            .build()?;
        Ok(Self {
            http,
            tokens: Mutex::new(HashMap::new()),
        })
    }

    async fn fetch_bearer_token(
        &self,
        www_auth: &str,
    ) -> Result<Option<String>, RegistryMirrorError> {
        let Some((realm, service, scope)) = parse_bearer_challenge(www_auth) else {
            return Ok(None);
        };
        let cache_key = format!(
            "{}|{}|{}",
            realm,
            service.as_deref().unwrap_or(""),
            scope.as_deref().unwrap_or("")
        );
        {
            let tokens = self.tokens.lock();
            if let Some(cached) = tokens.get(&cache_key)
                && cached.expires_at > Instant::now()
            {
                return Ok(Some(cached.token.clone()));
            }
        }

        let mut params = Vec::new();
        if let Some(s) = service {
            params.push(("service", s));
        }
        if let Some(sc) = scope {
            params.push(("scope", sc));
        }
        validate_upstream_url(&realm, true)?;
        let resp = self.http.get(&realm).query(&params).send().await?;
        if !resp.status().is_success() {
            return Err(RegistryMirrorError::UpstreamStatus(
                resp.status().as_u16(),
                resp.text().await.unwrap_or_default(),
            ));
        }
        let tr: BearerTokenResponse = resp.json().await?;
        let Some(token) = tr.token.or(tr.access_token) else {
            return Ok(None);
        };
        let ttl = tr.expires_in.unwrap_or(240).clamp(30, 3600);
        self.tokens.lock().insert(
            cache_key,
            CachedToken {
                token: token.clone(),
                expires_at: Instant::now() + Duration::from_secs(ttl.saturating_sub(10)),
            },
        );
        Ok(Some(token))
    }

    async fn get_with_bearer_auth(
        &self,
        url: &str,
        accept: Option<&str>,
    ) -> Result<reqwest::Response, RegistryMirrorError> {
        validate_upstream_url(url, false)?;
        let build = |tok: Option<&str>| {
            let mut req = self.http.get(url);
            if let Some(a) = accept {
                req = req.header("Accept", a);
            }
            if let Some(t) = tok {
                req = req.bearer_auth(t);
            }
            req
        };

        let resp = build(None).send().await?;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED
            && let Some(www) = resp
                .headers()
                .get("www-authenticate")
                .and_then(|h| h.to_str().ok())
            && let Some(token) = self.fetch_bearer_token(www).await?
        {
            let retry = build(Some(&token)).send().await?;
            if !retry.status().is_success() {
                return Err(RegistryMirrorError::UpstreamStatus(
                    retry.status().as_u16(),
                    retry.text().await.unwrap_or_default(),
                ));
            }
            return Ok(retry);
        }

        if !resp.status().is_success() {
            return Err(RegistryMirrorError::UpstreamStatus(
                resp.status().as_u16(),
                resp.text().await.unwrap_or_default(),
            ));
        }
        Ok(resp)
    }
}

/// Resolves `(upstream_base_url, upstream_repository)» for an incoming OCI request.
pub fn resolve_upstream(
    repository: &str,
    ns_query: Option<&str>,
    mirrors: &BTreeMap<String, String>,
) -> (String, String) {
    if let Some(ns_raw) = ns_query {
        let ns = ns_raw.trim().to_ascii_lowercase();
        if !ns.is_empty() {
            if let Some(u) = mirrors.get(&ns) {
                return (u.clone(), repository.to_string());
            }
            if ns == "registry-1.docker.io"
                && let Some(u) = mirrors.get("docker.io")
            {
                return (u.clone(), repository.to_string());
            }
            if ns == "docker.io"
                && let Some(u) = mirrors.get("registry-1.docker.io")
            {
                return (u.clone(), repository.to_string());
            }
            if let Some(u) = mirrors.get("*").or_else(|| mirrors.get("default")) {
                return (u.clone(), repository.to_string());
            }
            let scheme = if ns.starts_with("localhost") || ns.starts_with("127.0.0.1") {
                "http"
            } else {
                "https"
            };
            return (format!("{scheme}://{ns}"), repository.to_string());
        }
    }

    if let Some((first, rest)) = repository.split_once('/') {
        let host = first.to_ascii_lowercase();
        if let Some(u) = mirrors.get(&host) {
            return (u.clone(), rest.to_string());
        }
        if host == "docker.io"
            && let Some(u) = mirrors.get("registry-1.docker.io")
        {
            return (u.clone(), rest.to_string());
        }
        if host.contains('.') || host.contains(':') || host == "localhost" {
            let scheme = if host.starts_with("localhost") || host.starts_with("127.0.0.1") {
                "http"
            } else {
                "https"
            };
            return (format!("{scheme}://{host}"), rest.to_string());
        }
    }

    let fallback = mirrors
        .get("docker.io")
        .or_else(|| mirrors.get("registry-1.docker.io"))
        .or_else(|| mirrors.get("*"))
        .or_else(|| mirrors.get("default"))
        .cloned()
        .unwrap_or_else(|| "https://registry-1.docker.io".to_string());
    (fallback, repository.to_string())
}

struct MirrorState {
    config: RegistryMirrorConfig,
    cache: OciDiskCache,
    upstream: UpstreamClient,
    metrics: Arc<ServerMetrics>,
    blob_sf: SingleFlight<Bytes>,
    manifest_sf: SingleFlight<CachedManifest>,
}

/// Handle to a running OCI registry mirror server.
pub struct RegistryMirrorHandle {
    pub local_addr: SocketAddr,
    metrics: Arc<ServerMetrics>,
    shutdown_tx: Option<watch::Sender<bool>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RegistryMirrorHandle {
    /// Returns a snapshot of this server's Prometheus metrics.
    pub fn metrics(&self) -> RegistryMirrorMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Signals graceful shutdown and awaits the server task.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// Starts the built-in OCI Distribution v2 registry mirror server in the background.
pub async fn start_registry_mirror(
    config: RegistryMirrorConfig,
) -> Result<RegistryMirrorHandle, RegistryMirrorError> {
    let metrics = Arc::new(ServerMetrics::default());
    let cache = OciDiskCache::open_with_metrics(
        config.cache_dir.clone(),
        config.max_cache_bytes,
        Arc::clone(&metrics),
    )?;
    let upstream = UpstreamClient::new()?;
    let listener = TcpListener::bind(config.bind).await?;
    let local_addr = listener.local_addr()?;

    let state = Arc::new(MirrorState {
        config,
        cache,
        upstream,
        metrics: Arc::clone(&metrics),
        blob_sf: SingleFlight::default(),
        manifest_sf: SingleFlight::default(),
    });

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _peer)) = accept_res else {
                        continue;
                    };
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let state = Arc::clone(&state);
                            async move { Ok::<_, std::convert::Infallible>(handle_request(state, req).await) }
                        });
                        let _ = AutoServerBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    Ok(RegistryMirrorHandle {
        local_addr,
        metrics,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

/// Runs the OCI registry mirror server until Ctrl-C / SIGTERM.
pub async fn run_registry_mirror_until_ctrl_c(
    config: RegistryMirrorConfig,
) -> Result<(), RegistryMirrorError> {
    let handle = start_registry_mirror(config.clone()).await?;
    println!(
        "tachyk OCI registry mirror listening on http://{} (cache={}, max_bytes={}, offline={})",
        handle.local_addr,
        config.cache_dir.display(),
        config.max_cache_bytes,
        config.offline,
    );
    let _ = tokio::signal::ctrl_c().await;
    handle.shutdown().await;
    Ok(())
}

fn oci_error_response(status: StatusCode, code: &str, message: &str) -> Response<Full<Bytes>> {
    let body = serde_json::json!({
        "errors": [{
            "code": code,
            "message": message,
        }]
    });
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header("Docker-Distribution-Api-Version", "registry/2.0")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

fn extract_query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

async fn handle_request(state: Arc<MirrorState>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(ToString::to_string);

    if path == "/healthz" {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"ok\n")))
            .unwrap();
    }

    if path == "/metrics" {
        let body = render_prometheus_metrics(state.metrics.snapshot());
        return Response::builder()
            .status(StatusCode::OK)
            .header(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )
            .body(Full::new(Bytes::from(body)))
            .unwrap();
    }

    if method != Method::GET && method != Method::HEAD {
        return oci_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "only GET and HEAD are supported by the pull-through mirror",
        );
    }

    if path == "/v2" || path == "/v2/" {
        let body = if method == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from_static(b"{}")
        };
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header("Docker-Distribution-Api-Version", "registry/2.0")
            .body(Full::new(body))
            .unwrap();
    }

    if path == "/v2/_catalog" {
        return match state.cache.list_catalog() {
            Ok(repositories) => {
                let body = serde_json::to_vec(&serde_json::json!({ "repositories": repositories }))
                    .unwrap_or_else(|_| b"{\"repositories\":[]}".to_vec());
                let len = body.len();
                let resp_body = if method == Method::HEAD {
                    Bytes::new()
                } else {
                    Bytes::from(body)
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CONTENT_LENGTH, len.to_string())
                    .header("Docker-Distribution-Api-Version", "registry/2.0")
                    .body(Full::new(resp_body))
                    .unwrap()
            }
            Err(err) => oci_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "UNKNOWN",
                &err.to_string(),
            ),
        };
    }

    let Some(v2_rest) = path.strip_prefix("/v2/") else {
        return oci_error_response(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "route not found");
    };

    let ns = extract_query_param(query.as_deref(), "ns");

    if let Some((repo, reference)) = v2_rest.rsplit_once("/manifests/") {
        if !validate_repository_name(repo) || !validate_reference(reference) {
            return oci_error_response(
                StatusCode::BAD_REQUEST,
                "NAME_INVALID",
                "invalid repository name or manifest reference",
            );
        }
        return handle_manifest(state, method, repo, reference, ns).await;
    }

    if let Some((repo, digest)) = v2_rest.rsplit_once("/blobs/") {
        if !validate_repository_name(repo) || parse_sha256_digest(digest).is_err() {
            return oci_error_response(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "invalid repository name or blob digest",
            );
        }
        return handle_blob(state, method, repo, digest, ns).await;
    }

    oci_error_response(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "unknown OCI v2 path")
}

async fn handle_manifest(
    state: Arc<MirrorState>,
    method: Method,
    repo: &str,
    reference: &str,
    ns: Option<&str>,
) -> Response<Full<Bytes>> {
    // 1. Check local cache first.
    match state.cache.get_manifest(repo, reference) {
        Ok(Some(cached)) => {
            state.metrics.record_hit();
            let len = cached.bytes.len();
            let body = if method == Method::HEAD {
                Bytes::new()
            } else {
                state.metrics.record_bytes_served(len as u64);
                cached.bytes
            };
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, cached.media_type)
                .header("Docker-Content-Digest", cached.digest)
                .header("Docker-Distribution-Api-Version", "registry/2.0")
                .header("X-Tachyk-Cache", "HIT")
                .header(header::CONTENT_LENGTH, len.to_string())
                .body(Full::new(body))
                .unwrap();
        }
        Ok(None) => {}
        Err(err) => {
            return oci_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "UNKNOWN",
                &err.to_string(),
            );
        }
    }

    state.metrics.record_miss();

    // 2. Offline mode: never make any outbound network call.
    if state.config.offline {
        return oci_error_response(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            &format!("offline cache miss for {repo}:{reference}"),
        );
    }

    // 3. Single-flight upstream fetch with strict SHA-256 verification.
    let (upstream_base, upstream_repo) = resolve_upstream(repo, ns, &state.config.mirrors);
    let sf_key = format!("manifest:{upstream_base}:{upstream_repo}:{reference}");
    let state_cl = Arc::clone(&state);
    let repo_owned = repo.to_string();
    let ref_owned = reference.to_string();

    let fetched = state
        .manifest_sf
        .run(sf_key, move || async move {
            // Re-check cache in case another leader populated it just before we entered.
            if let Ok(Some(cached)) = state_cl.cache.get_manifest(&repo_owned, &ref_owned) {
                return Ok(cached);
            }
            let url = format!("{upstream_base}/v2/{upstream_repo}/manifests/{ref_owned}");
            let resp = state_cl
                .upstream
                .get_with_bearer_auth(&url, Some(ACCEPT_MANIFEST_HEADER))
                .await
                .map_err(|e| e.to_string())?;
            let content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let header_digest = resp
                .headers()
                .get("docker-content-digest")
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            let body = resp.bytes().await.map_err(|e| e.to_string())?;

            // Strict digest verification against digest reference and/or Docker-Content-Digest.
            if ref_owned.starts_with("sha256:") {
                verify_sha256_digest(&ref_owned, &body).map_err(|e| e.to_string())?;
            }
            if let Some(ref hd) = header_digest {
                verify_sha256_digest(hd, &body).map_err(|e| e.to_string())?;
            }

            let expected = if ref_owned.starts_with("sha256:") {
                Some(ref_owned.as_str())
            } else {
                header_digest.as_deref()
            };
            let media_type = content_type.unwrap_or_else(|| detect_manifest_media_type(&body));

            state_cl
                .cache
                .put_manifest(&repo_owned, &ref_owned, expected, &media_type, &body)
                .map_err(|e| e.to_string())
        })
        .await;

    match fetched {
        Ok(cached) => {
            let len = cached.bytes.len();
            let body = if method == Method::HEAD {
                Bytes::new()
            } else {
                state.metrics.record_bytes_served(len as u64);
                cached.bytes
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, cached.media_type)
                .header("Docker-Content-Digest", cached.digest)
                .header("Docker-Distribution-Api-Version", "registry/2.0")
                .header("X-Tachyk-Cache", "MISS")
                .header(header::CONTENT_LENGTH, len.to_string())
                .body(Full::new(body))
                .unwrap()
        }
        Err(msg) => {
            let status = if msg.contains("digest verification failed") {
                StatusCode::BAD_GATEWAY
            } else if msg.contains("status 404") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_GATEWAY
            };
            oci_error_response(status, "MANIFEST_UNKNOWN", &msg)
        }
    }
}

async fn handle_blob(
    state: Arc<MirrorState>,
    method: Method,
    repo: &str,
    digest: &str,
    ns: Option<&str>,
) -> Response<Full<Bytes>> {
    // 1. Check local cache first.
    if method == Method::HEAD {
        if let Ok(Some(len)) = state.cache.head_blob(digest) {
            state.metrics.record_hit();
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("Docker-Content-Digest", digest)
                .header("Docker-Distribution-Api-Version", "registry/2.0")
                .header("X-Tachyk-Cache", "HIT")
                .header(header::CONTENT_LENGTH, len.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
    } else if let Ok(Some(bytes)) = state.cache.get_blob(digest) {
        state.metrics.record_hit();
        let len = bytes.len();
        state.metrics.record_bytes_served(len as u64);
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("Docker-Content-Digest", digest)
            .header("Docker-Distribution-Api-Version", "registry/2.0")
            .header("X-Tachyk-Cache", "HIT")
            .header(header::CONTENT_LENGTH, len.to_string())
            .body(Full::new(bytes))
            .unwrap();
    }

    state.metrics.record_miss();

    // 2. Offline mode: never make any outbound network call.
    if state.config.offline {
        return oci_error_response(
            StatusCode::NOT_FOUND,
            "BLOB_UNKNOWN",
            &format!("offline cache miss for blob {digest}"),
        );
    }

    // 3. Single-flight upstream fetch with strict SHA-256 verification.
    let (upstream_base, upstream_repo) = resolve_upstream(repo, ns, &state.config.mirrors);
    let sf_key = format!("blob:{digest}");
    let state_cl = Arc::clone(&state);
    let digest_owned = digest.to_string();

    let fetched = state
        .blob_sf
        .run(sf_key, move || async move {
            if let Ok(Some(cached)) = state_cl.cache.get_blob(&digest_owned) {
                return Ok(cached);
            }
            let url = format!("{upstream_base}/v2/{upstream_repo}/blobs/{digest_owned}");
            let resp = state_cl
                .upstream
                .get_with_bearer_auth(&url, None)
                .await
                .map_err(|e| e.to_string())?;
            let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
            // Reject corrupted upstream blobs before writing to cache or serving!
            state_cl
                .cache
                .put_blob(Some(&digest_owned), &bytes)
                .map_err(|e| e.to_string())?;
            Ok(bytes)
        })
        .await;

    match fetched {
        Ok(bytes) => {
            let len = bytes.len();
            let body = if method == Method::HEAD {
                Bytes::new()
            } else {
                state.metrics.record_bytes_served(len as u64);
                bytes
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header("Docker-Content-Digest", digest)
                .header("Docker-Distribution-Api-Version", "registry/2.0")
                .header("X-Tachyk-Cache", "MISS")
                .header(header::CONTENT_LENGTH, len.to_string())
                .body(Full::new(body))
                .unwrap()
        }
        Err(msg) => {
            let status = if msg.contains("digest verification failed") {
                StatusCode::BAD_GATEWAY
            } else if msg.contains("status 404") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_GATEWAY
            };
            oci_error_response(status, "BLOB_UNKNOWN", &msg)
        }
    }
}

// Air-Gapped OCI Image Layout Tar Bundle Export & Import

#[derive(Debug, Serialize, Deserialize)]
struct OciLayoutFile {
    #[serde(rename = "imageLayoutVersion")]
    image_layout_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OciIndexFile {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType", default)]
    media_type: Option<String>,
    manifests: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
struct ManifestGraph {
    manifests: Option<Vec<GraphDescriptor>>,
    config: Option<GraphDescriptor>,
    layers: Option<Vec<GraphDescriptor>>,
}

#[derive(Debug, Deserialize)]
struct GraphDescriptor {
    digest: String,
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
}

/// Summary returned by [`export_images_bundle»].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSummary {
    pub images_exported: usize,
    pub blobs_exported: usize,
    pub total_bytes: u64,
    pub output_path: PathBuf,
}

/// Summary returned by [`import_images_bundle»].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSummary {
    pub images_imported: usize,
    pub blobs_imported: usize,
    pub total_bytes: u64,
    pub repositories: Vec<String>,
}

async fn fetch_or_load_manifest(
    cache: &OciDiskCache,
    upstream: &UpstreamClient,
    parsed: &ImageRef,
    reference: &str,
    mirror_url: Option<&str>,
) -> Result<CachedManifest, RegistryMirrorError> {
    // Check local cache under both plain repo and host-prefixed repo.
    let prefixed_repo = format!("{}/{}", parsed.registry, parsed.repository);
    if let Some(m) = cache.get_manifest(&parsed.repository, reference)? {
        return Ok(m);
    }
    if let Some(m) = cache.get_manifest(&prefixed_repo, reference)? {
        return Ok(m);
    }

    let url = if let Some(mirror) = mirror_url {
        let base = mirror.trim_end_matches('/');
        format!(
            "{base}/v2/{}/manifests/{reference}?ns={}",
            parsed.repository, parsed.registry
        )
    } else {
        let scheme = if parsed.registry.starts_with("localhost")
            || parsed.registry.starts_with("127.0.0.1")
        {
            "http"
        } else {
            "https"
        };
        format!(
            "{scheme}://{}/v2/{}/manifests/{reference}",
            parsed.registry, parsed.repository
        )
    };

    let resp = upstream
        .get_with_bearer_auth(&url, Some(ACCEPT_MANIFEST_HEADER))
        .await?;
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let header_digest = resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let body = resp.bytes().await?;

    if reference.starts_with("sha256:") {
        verify_sha256_digest(reference, &body)?;
    }
    if let Some(ref hd) = header_digest {
        verify_sha256_digest(hd, &body)?;
    }
    let expected = if reference.starts_with("sha256:") {
        Some(reference)
    } else {
        header_digest.as_deref()
    };
    let media_type = content_type.unwrap_or_else(|| detect_manifest_media_type(&body));
    cache.put_manifest(&parsed.repository, reference, expected, &media_type, &body)
}

async fn fetch_or_load_blob(
    cache: &OciDiskCache,
    upstream: &UpstreamClient,
    parsed: &ImageRef,
    digest: &str,
    mirror_url: Option<&str>,
) -> Result<Bytes, RegistryMirrorError> {
    if let Some(bytes) = cache.get_blob(digest)? {
        verify_sha256_digest(digest, &bytes)?;
        return Ok(bytes);
    }

    let url = if let Some(mirror) = mirror_url {
        let base = mirror.trim_end_matches('/');
        format!(
            "{base}/v2/{}/blobs/{digest}?ns={}",
            parsed.repository, parsed.registry
        )
    } else {
        let scheme = if parsed.registry.starts_with("localhost")
            || parsed.registry.starts_with("127.0.0.1")
        {
            "http"
        } else {
            "https"
        };
        format!(
            "{scheme}://{}/v2/{}/blobs/{digest}",
            parsed.registry, parsed.repository
        )
    };

    let resp = upstream.get_with_bearer_auth(&url, None).await?;
    let bytes = resp.bytes().await?;
    cache.put_blob(Some(digest), &bytes)?;
    Ok(bytes)
}

/// Exports one or more OCI image references into a standard OCI Image Layout v1.0.0 tar bundle.
pub async fn export_images_bundle(
    references: &[String],
    output_tar: &Path,
    cache_dir: &Path,
    mirror_url: Option<&str>,
) -> Result<ExportSummary, RegistryMirrorError> {
    if references.is_empty() {
        return Err(RegistryMirrorError::InvalidRef(
            "at least one image reference is required".to_string(),
        ));
    }

    // Unlimited quota during export so blobs are never evicted mid-bundle.
    let cache = OciDiskCache::open(cache_dir.to_path_buf(), 0)?;
    let upstream = UpstreamClient::new()?;
    let mut index_manifests = Vec::new();
    let mut blob_hexes = BTreeSet::new();

    for ref_str in references {
        let parsed =
            ImageRef::parse(ref_str).map_err(|e| RegistryMirrorError::InvalidRef(e.to_string()))?;
        let top = fetch_or_load_manifest(&cache, &upstream, &parsed, &parsed.reference, mirror_url)
            .await?;
        let top_hex = parse_sha256_digest(&top.digest)?.to_string();
        blob_hexes.insert(top_hex);

        let graph: ManifestGraph = serde_json::from_slice(&top.bytes)?;
        if let Some(children) = graph.manifests {
            for child in children {
                let child_manifest =
                    fetch_or_load_manifest(&cache, &upstream, &parsed, &child.digest, mirror_url)
                        .await?;
                let child_hex = parse_sha256_digest(&child_manifest.digest)?.to_string();
                blob_hexes.insert(child_hex);
                let sub_graph: ManifestGraph = serde_json::from_slice(&child_manifest.bytes)?;
                if let Some(cfg) = sub_graph.config {
                    let _ = fetch_or_load_blob(&cache, &upstream, &parsed, &cfg.digest, mirror_url)
                        .await?;
                    blob_hexes.insert(parse_sha256_digest(&cfg.digest)?.to_string());
                }
                if let Some(layers) = sub_graph.layers {
                    for layer in layers {
                        let _ = fetch_or_load_blob(
                            &cache,
                            &upstream,
                            &parsed,
                            &layer.digest,
                            mirror_url,
                        )
                        .await?;
                        blob_hexes.insert(parse_sha256_digest(&layer.digest)?.to_string());
                    }
                }
                let _ = child.media_type;
            }
        } else {
            if let Some(cfg) = graph.config {
                let _ =
                    fetch_or_load_blob(&cache, &upstream, &parsed, &cfg.digest, mirror_url).await?;
                blob_hexes.insert(parse_sha256_digest(&cfg.digest)?.to_string());
            }
            if let Some(layers) = graph.layers {
                for layer in layers {
                    let _ =
                        fetch_or_load_blob(&cache, &upstream, &parsed, &layer.digest, mirror_url)
                            .await?;
                    blob_hexes.insert(parse_sha256_digest(&layer.digest)?.to_string());
                }
            }
        }

        let mut annotations = BTreeMap::new();
        annotations.insert(
            "org.opencontainers.image.ref.name".to_string(),
            ref_str.clone(),
        );
        annotations.insert("io.tachyk.registry".to_string(), parsed.registry.clone());
        annotations.insert(
            "io.tachyk.repository".to_string(),
            parsed.repository.clone(),
        );
        annotations.insert("io.tachyk.reference".to_string(), parsed.reference.clone());

        index_manifests.push(OciDescriptor {
            media_type: top.media_type,
            digest: top.digest,
            size: top.bytes.len() as u64,
            annotations,
        });
    }

    if let Some(parent) = output_tar.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_tar = output_tar.with_extension(format!("tar.tmp-{}-{seq}", std::process::id()));
    let mut total_bytes = 0u64;

    {
        let file = File::create(&tmp_tar)?;
        let mut tar = TarBuilder::new(file);

        let layout_bytes = serde_json::to_vec(&OciLayoutFile {
            image_layout_version: OCI_IMAGE_LAYOUT_VERSION.to_string(),
        })?;
        append_tar_bytes(&mut tar, "oci-layout", &layout_bytes)?;
        total_bytes = total_bytes.saturating_add(layout_bytes.len() as u64);

        let index_bytes = serde_json::to_vec_pretty(&OciIndexFile {
            schema_version: 2,
            media_type: Some(OCI_INDEX_MEDIA_TYPE.to_string()),
            manifests: index_manifests.clone(),
        })?;
        append_tar_bytes(&mut tar, "index.json", &index_bytes)?;
        total_bytes = total_bytes.saturating_add(index_bytes.len() as u64);

        for hex in &blob_hexes {
            let digest = format!("sha256:{hex}");
            let data = cache.get_blob(&digest)?.ok_or_else(|| {
                RegistryMirrorError::InvalidBundle(format!("missing blob {digest} during export"))
            })?;
            append_tar_bytes(&mut tar, &format!("blobs/sha256/{hex}"), &data)?;
            total_bytes = total_bytes.saturating_add(data.len() as u64);
        }

        tar.finish()?;
    }

    fs::rename(&tmp_tar, output_tar)?;

    Ok(ExportSummary {
        images_exported: index_manifests.len(),
        blobs_exported: blob_hexes.len(),
        total_bytes,
        output_path: output_tar.to_path_buf(),
    })
}

fn append_tar_bytes<W: Write>(
    tar: &mut TarBuilder<W>,
    path: &str,
    bytes: &[u8],
) -> Result<(), RegistryMirrorError> {
    let mut header = TarHeader::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, path, bytes)?;
    Ok(())
}

fn validate_tar_rel_path(path: &Path) -> Result<String, RegistryMirrorError> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(os) => {
                let s = os.to_string_lossy();
                if s.contains('\\') || s.contains('\0') {
                    return Err(RegistryMirrorError::UnsafePath(path.display().to_string()));
                }
                parts.push(s.to_string());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RegistryMirrorError::UnsafePath(path.display().to_string()));
            }
        }
    }
    if parts.is_empty() {
        return Err(RegistryMirrorError::UnsafePath(path.display().to_string()));
    }
    Ok(parts.join("/"))
}

/// Imports an OCI Image Layout v1.0.0 tar bundle into `cache_dir», strictly verifying
/// the SHA-256 digest of every blob and manifest before committing them to the cache.
pub fn import_images_bundle(
    input_tar: &Path,
    cache_dir: &Path,
) -> Result<ImportSummary, RegistryMirrorError> {
    let file = File::open(input_tar)?;
    let mut archive = Archive::new(file);

    let mut layout_doc: Option<OciLayoutFile> = None;
    let mut index_doc: Option<OciIndexFile> = None;
    let mut verified_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_bytes = 0u64;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let raw_path = entry.path()?.into_owned();
        let rel = validate_tar_rel_path(&raw_path)?;

        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;

        if rel == "oci-layout" {
            let doc: OciLayoutFile = serde_json::from_slice(&data)?;
            if doc.image_layout_version != OCI_IMAGE_LAYOUT_VERSION {
                return Err(RegistryMirrorError::InvalidBundle(format!(
                    "unsupported imageLayoutVersion '{}'",
                    doc.image_layout_version
                )));
            }
            layout_doc = Some(doc);
        } else if rel == "index.json" {
            let doc: OciIndexFile = serde_json::from_slice(&data)?;
            index_doc = Some(doc);
        } else if let Some(hex) = rel.strip_prefix("blobs/sha256/") {
            let expected_digest = format!("sha256:{hex}");
            // Strict SHA-256 digest verification on every single layer/config/manifest blob!
            verify_sha256_digest(&expected_digest, &data)?;
            total_bytes = total_bytes.saturating_add(data.len() as u64);
            verified_blobs.insert(expected_digest, data);
        }
    }

    if layout_doc.is_none() {
        return Err(RegistryMirrorError::InvalidBundle(
            "missing oci-layout file in bundle".to_string(),
        ));
    }
    let index = index_doc.ok_or_else(|| {
        RegistryMirrorError::InvalidBundle("missing index.json file in bundle".to_string())
    })?;

    // Validate all referenced manifests exist in the verified blob set before committing.
    for desc in &index.manifests {
        let blob = verified_blobs.get(&desc.digest).ok_or_else(|| {
            RegistryMirrorError::InvalidBundle(format!(
                "index.json references missing manifest blob {}",
                desc.digest
            ))
        })?;
        if desc.size > 0 && blob.len() as u64 != desc.size {
            return Err(RegistryMirrorError::InvalidBundle(format!(
                "manifest {} size mismatch: expected {}, got {}",
                desc.digest,
                desc.size,
                blob.len()
            )));
        }
    }

    // Commit verified blobs and manifest mappings into the cache.
    let cache = OciDiskCache::open(cache_dir.to_path_buf(), 0)?;
    for (digest, data) in &verified_blobs {
        cache.put_blob(Some(digest), data)?;
    }

    let mut repos = BTreeSet::new();
    for desc in &index.manifests {
        let manifest_bytes = &verified_blobs[&desc.digest];
        let media_type = if desc.media_type.is_empty() {
            detect_manifest_media_type(manifest_bytes)
        } else {
            desc.media_type.clone()
        };

        let (registry, repo, reference) = if let (Some(r), Some(rf)) = (
            desc.annotations.get("io.tachyk.repository"),
            desc.annotations.get("io.tachyk.reference"),
        ) {
            (
                desc.annotations
                    .get("io.tachyk.registry")
                    .cloned()
                    .unwrap_or_else(|| "registry-1.docker.io".to_string()),
                r.clone(),
                rf.clone(),
            )
        } else if let Some(ref_name) = desc.annotations.get("org.opencontainers.image.ref.name") {
            let parsed = ImageRef::parse(ref_name)
                .map_err(|e| RegistryMirrorError::InvalidBundle(e.to_string()))?;
            (parsed.registry, parsed.repository, parsed.reference)
        } else {
            (
                "registry-1.docker.io".to_string(),
                "library/imported".to_string(),
                desc.digest.clone(),
            )
        };

        cache.put_manifest(
            &repo,
            &reference,
            Some(&desc.digest),
            &media_type,
            manifest_bytes,
        )?;
        repos.insert(repo.clone());

        if registry != "registry-1.docker.io" {
            let prefixed = format!("{registry}/{repo}");
            cache.put_manifest(
                &prefixed,
                &reference,
                Some(&desc.digest),
                &media_type,
                manifest_bytes,
            )?;
        }
    }

    Ok(ImportSummary {
        images_imported: index.manifests.len(),
        blobs_imported: verified_blobs.len(),
        total_bytes,
        repositories: repos.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct MockUpstream {
        addr: SocketAddr,
        hits: Arc<AtomicUsize>,
        shutdown_tx: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
    }

    impl MockUpstream {
        async fn shutdown(self) {
            let _ = self.shutdown_tx.send(true);
            let _ = self.task.await;
        }
    }

    /// Spins up a local mock OCI Distribution v2 registry with optional corruption or Bearer auth.
    async fn start_mock_upstream(
        manifests: HashMap<(String, String), (String, Vec<u8>)>,
        blobs: HashMap<String, Vec<u8>>,
        corrupt_blob_digest: Option<String>,
        require_bearer: bool,
    ) -> MockUpstream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_cl = Arc::clone(&hits);
        let manifests = Arc::new(manifests);
        let blobs = Arc::new(blobs);
        let corrupt = Arc::new(corrupt_blob_digest);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        let hits = Arc::clone(&hits_cl);
                        let manifests = Arc::clone(&manifests);
                        let blobs = Arc::clone(&blobs);
                        let corrupt = Arc::clone(&corrupt);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let hits = Arc::clone(&hits);
                                let manifests = Arc::clone(&manifests);
                                let blobs = Arc::clone(&blobs);
                                let corrupt = Arc::clone(&corrupt);
                                async move {
                                    let path = req.uri().path().to_string();
                                    if path == "/token" {
                                        let body = serde_json::json!({ "token": "test-bearer-token-123" });
                                        return Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .header(header::CONTENT_TYPE, "application/json")
                                                .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
                                                .unwrap(),
                                        );
                                    }

                                    if require_bearer {
                                        let authed = req
                                            .headers()
                                            .get(header::AUTHORIZATION)
                                            .and_then(|v| v.to_str().ok())
                                            == Some("Bearer test-bearer-token-123");
                                        if !authed {
                                            let challenge = format!(
                                                "Bearer realm=\"http://{addr}/token\",service=\"mock\",scope=\"repository:pull\""
                                            );
                                            return Ok(Response::builder()
                                                .status(StatusCode::UNAUTHORIZED)
                                                .header("WWW-Authenticate", challenge)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap());
                                        }
                                    }

                                    hits.fetch_add(1, Ordering::SeqCst);

                                    if let Some(rest) = path.strip_prefix("/v2/") {
                                        if let Some((repo, reference)) = rest.rsplit_once("/manifests/")
                                            && let Some((mt, bytes)) = manifests.get(&(repo.to_string(), reference.to_string()))
                                        {
                                            let digest = format!("sha256:{}", sha256_hex(bytes));
                                            return Ok(Response::builder()
                                                .status(StatusCode::OK)
                                                .header(header::CONTENT_TYPE, mt.as_str())
                                                .header("Docker-Content-Digest", digest)
                                                .body(Full::new(Bytes::from(bytes.clone())))
                                                .unwrap());
                                        }
                                        if let Some((_repo, digest)) = rest.rsplit_once("/blobs/")
                                            && let Some(bytes) = blobs.get(digest)
                                        {
                                            let payload = if corrupt.as_deref() == Some(digest) {
                                                b"CORRUPTED_UPSTREAM_PAYLOAD".to_vec()
                                            } else {
                                                bytes.clone()
                                            };
                                            return Ok(Response::builder()
                                                .status(StatusCode::OK)
                                                .header(header::CONTENT_TYPE, "application/octet-stream")
                                                .header("Docker-Content-Digest", digest)
                                                .body(Full::new(Bytes::from(payload)))
                                                .unwrap());
                                        }
                                    }

                                    Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from_static(b"not found")))
                                        .unwrap())
                                }
                            });
                            let _ = AutoServerBuilder::new(TokioExecutor::new())
                                .serve_connection(io, svc)
                                .await;
                        });
                    }
                }
            }
        });

        MockUpstream {
            addr,
            hits,
            shutdown_tx,
            task,
        }
    }

    fn build_sample_image() -> (String, Vec<u8>, String, Vec<u8>, String, Vec<u8>) {
        // Build a valid minimal tar layer containing /hello.txt
        let mut layer_buf = Vec::new();
        {
            let mut tb = TarBuilder::new(&mut layer_buf);
            let mut hdr = TarHeader::new_gnu();
            let content = b"hello from tachyk mirror\n";
            hdr.set_size(content.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "hello.txt", &content[..]).unwrap();
            tb.finish().unwrap();
        }
        let layer_digest = format!("sha256:{}", sha256_hex(&layer_buf));

        let config_bytes = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "Entrypoint": ["/bin/sh"],
                "Cmd": ["-c", "echo ok"]
            }
        }))
        .unwrap();
        let config_digest = format!("sha256:{}", sha256_hex(&config_bytes));

        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": DEFAULT_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_bytes.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": layer_digest,
                "size": layer_buf.len()
            }]
        }))
        .unwrap();
        let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));

        (
            manifest_digest,
            manifest_bytes,
            config_digest,
            config_bytes,
            layer_digest,
            layer_buf,
        )
    }

    #[tokio::test]
    async fn pull_through_cache_miss_then_hit_after_upstream_shutdown() {
        let (
            manifest_digest,
            manifest_bytes,
            config_digest,
            config_bytes,
            layer_digest,
            layer_bytes,
        ) = build_sample_image();

        let mut manifests = HashMap::new();
        manifests.insert(
            ("library/demo".to_string(), "v1".to_string()),
            (
                DEFAULT_MANIFEST_MEDIA_TYPE.to_string(),
                manifest_bytes.clone(),
            ),
        );
        let mut blobs = HashMap::new();
        blobs.insert(config_digest.clone(), config_bytes.clone());
        blobs.insert(layer_digest.clone(), layer_bytes.clone());

        let upstream = start_mock_upstream(manifests, blobs, None, false).await;
        let tmp = tempfile::tempdir().unwrap();
        let mut mirrors = BTreeMap::new();
        mirrors.insert("docker.io".to_string(), format!("http://{}", upstream.addr));

        let mirror = start_registry_mirror(RegistryMirrorConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            cache_dir: tmp.path().join("cache"),
            max_cache_bytes: 64 * 1024 * 1024,
            mirrors,
            offline: false,
        })
        .await
        .unwrap();

        let client = reqwest::Client::new();
        let base = format!("http://{}", mirror.local_addr);

        // /v2/ ping
        let ping = client.get(format!("{base}/v2/")).send().await.unwrap();
        assert_eq!(ping.status(), reqwest::StatusCode::OK);
        assert_eq!(
            ping.headers()
                .get("docker-distribution-api-version")
                .and_then(|v| v.to_str().ok()),
            Some("registry/2.0")
        );

        // 1st pull: cache MISS, proxied from upstream and verified
        let r1 = client
            .get(format!("{base}/v2/library/demo/manifests/v1"))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), reqwest::StatusCode::OK);
        assert_eq!(
            r1.headers()
                .get("x-tachyk-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
        assert_eq!(
            r1.headers()
                .get("docker-content-digest")
                .and_then(|v| v.to_str().ok()),
            Some(manifest_digest.as_str())
        );
        assert_eq!(
            r1.bytes().await.unwrap().as_ref(),
            manifest_bytes.as_slice()
        );

        let b1 = client
            .get(format!("{base}/v2/library/demo/blobs/{layer_digest}"))
            .send()
            .await
            .unwrap();
        assert_eq!(b1.status(), reqwest::StatusCode::OK);
        assert_eq!(
            b1.headers()
                .get("x-tachyk-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
        assert_eq!(b1.bytes().await.unwrap().as_ref(), layer_bytes.as_slice());
        assert_eq!(upstream.hits.load(Ordering::SeqCst), 2);

        // Shut down upstream completely!
        upstream.shutdown().await;

        // 2nd pull: 100% cache HIT even with upstream dead!
        let r2 = client
            .get(format!("{base}/v2/library/demo/manifests/v1"))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), reqwest::StatusCode::OK);
        assert_eq!(
            r2.headers()
                .get("x-tachyk-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
        assert_eq!(
            r2.bytes().await.unwrap().as_ref(),
            manifest_bytes.as_slice()
        );

        let b2 = client
            .get(format!("{base}/v2/library/demo/blobs/{layer_digest}"))
            .send()
            .await
            .unwrap();
        assert_eq!(b2.status(), reqwest::StatusCode::OK);
        assert_eq!(
            b2.headers()
                .get("x-tachyk-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
        assert_eq!(b2.bytes().await.unwrap().as_ref(), layer_bytes.as_slice());

        // /v2/_catalog lists cached repository
        let cat: serde_json::Value = client
            .get(format!("{base}/v2/_catalog"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cat["repositories"], serde_json::json!(["library/demo"]));

        // /metrics exposes all 4 Prometheus metrics accurately
        let metrics_text = client
            .get(format!("{base}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics_text.contains("tachyk_registry_mirror_hits_total 2"));
        assert!(metrics_text.contains("tachyk_registry_mirror_misses_total 2"));
        assert!(metrics_text.contains("tachyk_registry_mirror_bytes_served_total"));
        assert!(metrics_text.contains("tachyk_registry_mirror_cache_bytes"));
        let snap = mirror.metrics();
        assert_eq!(snap.hits_total, 2);
        assert_eq!(snap.misses_total, 2);
        assert!(snap.cache_bytes >= (manifest_bytes.len() + layer_bytes.len()) as u64);

        mirror.shutdown().await;
    }

    #[tokio::test]
    async fn corrupted_upstream_blob_digest_is_rejected_and_not_cached() {
        let (_, manifest_bytes, config_digest, config_bytes, layer_digest, layer_bytes) =
            build_sample_image();

        let mut manifests = HashMap::new();
        manifests.insert(
            ("library/bad".to_string(), "v1".to_string()),
            (DEFAULT_MANIFEST_MEDIA_TYPE.to_string(), manifest_bytes),
        );
        let mut blobs = HashMap::new();
        blobs.insert(config_digest, config_bytes);
        blobs.insert(layer_digest.clone(), layer_bytes);

        let upstream =
            start_mock_upstream(manifests, blobs, Some(layer_digest.clone()), false).await;
        let tmp = tempfile::tempdir().unwrap();
        let mut mirrors = BTreeMap::new();
        mirrors.insert("docker.io".to_string(), format!("http://{}", upstream.addr));

        let mirror = start_registry_mirror(RegistryMirrorConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            cache_dir: tmp.path().join("cache"),
            max_cache_bytes: 64 * 1024 * 1024,
            mirrors,
            offline: false,
        })
        .await
        .unwrap();

        let client = reqwest::Client::new();
        let resp = client
            .get(format!(
                "http://{}/v2/library/bad/blobs/{layer_digest}",
                mirror.local_addr
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_GATEWAY);
        let body = resp.text().await.unwrap();
        assert!(body.contains("digest verification failed"));

        // Verify nothing was cached for the corrupted digest.
        let hex = parse_sha256_digest(&layer_digest).unwrap();
        assert!(!tmp.path().join("cache/blobs/sha256").join(hex).exists());

        mirror.shutdown().await;
        upstream.shutdown().await;
    }

    #[tokio::test]
    async fn bearer_auth_and_single_flight_deduplication() {
        let (_, manifest_bytes, config_digest, config_bytes, layer_digest, layer_bytes) =
            build_sample_image();

        let mut manifests = HashMap::new();
        manifests.insert(
            ("org/app".to_string(), "latest".to_string()),
            (DEFAULT_MANIFEST_MEDIA_TYPE.to_string(), manifest_bytes),
        );
        let mut blobs = HashMap::new();
        blobs.insert(config_digest, config_bytes);
        blobs.insert(layer_digest.clone(), layer_bytes.clone());

        let upstream = start_mock_upstream(manifests, blobs, None, true).await;
        let tmp = tempfile::tempdir().unwrap();
        let mut mirrors = BTreeMap::new();
        mirrors.insert("ghcr.io".to_string(), format!("http://{}", upstream.addr));

        let mirror = start_registry_mirror(RegistryMirrorConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            cache_dir: tmp.path().join("cache"),
            max_cache_bytes: 64 * 1024 * 1024,
            mirrors,
            offline: false,
        })
        .await
        .unwrap();

        let client = reqwest::Client::new();
        let url = format!(
            "http://{}/v2/ghcr.io/org/app/blobs/{layer_digest}",
            mirror.local_addr
        );
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let c = client.clone();
            let u = url.clone();
            tasks.push(tokio::spawn(async move {
                let r = c.get(&u).send().await.unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::OK);
                r.bytes().await.unwrap()
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap().as_ref(), layer_bytes.as_slice());
        }
        // All 8 concurrent pulls should share at most 1 upstream fetch (single-flight + cache hit).
        assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);

        mirror.shutdown().await;
        upstream.shutdown().await;
    }

    #[tokio::test]
    async fn export_import_airgap_roundtrip_serves_from_offline_mirror() {
        let (
            manifest_digest,
            manifest_bytes,
            config_digest,
            config_bytes,
            layer_digest,
            layer_bytes,
        ) = build_sample_image();

        let mut manifests = HashMap::new();
        manifests.insert(
            ("library/airgap".to_string(), "1.0".to_string()),
            (
                DEFAULT_MANIFEST_MEDIA_TYPE.to_string(),
                manifest_bytes.clone(),
            ),
        );
        let mut blobs = HashMap::new();
        blobs.insert(config_digest.clone(), config_bytes.clone());
        blobs.insert(layer_digest.clone(), layer_bytes.clone());

        let upstream = start_mock_upstream(manifests, blobs, None, false).await;
        let tmp = tempfile::tempdir().unwrap();
        let export_cache = tmp.path().join("export-cache");
        let bundle_path = tmp.path().join("airgap-bundle.tar");

        // Export from mock upstream into OCI Image Layout tar bundle
        let image_ref = format!("{}/library/airgap:1.0", upstream.addr);
        let exp = export_images_bundle(&[image_ref], &bundle_path, &export_cache, None)
            .await
            .unwrap();
        assert_eq!(exp.images_exported, 1);
        assert_eq!(exp.blobs_exported, 3); // manifest + config + layer

        // Shut down upstream so zero network access is possible!
        upstream.shutdown().await;

        // Import into a brand-new offline cache directory
        let offline_cache = tmp.path().join("offline-cache");
        let imp = import_images_bundle(&bundle_path, &offline_cache).unwrap();
        assert_eq!(imp.images_imported, 1);
        assert_eq!(imp.blobs_imported, 3);
        assert_eq!(imp.repositories, vec!["library/airgap".to_string()]);

        // Start a fresh --offline mirror on that cache
        let offline_mirror = start_registry_mirror(RegistryMirrorConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            cache_dir: offline_cache,
            max_cache_bytes: 64 * 1024 * 1024,
            mirrors: BTreeMap::new(),
            offline: true,
        })
        .await
        .unwrap();

        let client = reqwest::Client::new();
        let base = format!("http://{}", offline_mirror.local_addr);

        let m_resp = client
            .get(format!("{base}/v2/library/airgap/manifests/1.0"))
            .send()
            .await
            .unwrap();
        assert_eq!(m_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            m_resp
                .headers()
                .get("docker-content-digest")
                .and_then(|v| v.to_str().ok()),
            Some(manifest_digest.as_str())
        );
        assert_eq!(
            m_resp.bytes().await.unwrap().as_ref(),
            manifest_bytes.as_slice()
        );

        let l_resp = client
            .get(format!("{base}/v2/library/airgap/blobs/{layer_digest}"))
            .send()
            .await
            .unwrap();
        assert_eq!(l_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            l_resp.bytes().await.unwrap().as_ref(),
            layer_bytes.as_slice()
        );

        // Uncached image returns 404 in offline mode without any outbound call
        let miss_resp = client
            .get(format!("{base}/v2/library/missing/manifests/latest"))
            .send()
            .await
            .unwrap();
        assert_eq!(miss_resp.status(), reqwest::StatusCode::NOT_FOUND);

        // Also test agent pull_image_with_mirror against this offline mirror!
        let agent_cache = tmp.path().join("agent-pull-cache");
        let rootfs =
            crate::oci_image::pull_image_with_mirror("airgap:1.0", &agent_cache, Some(&base))
                .await
                .unwrap();
        assert_eq!(
            fs::read_to_string(rootfs.join("hello.txt")).unwrap(),
            "hello from tachyk mirror\n"
        );

        offline_mirror.shutdown().await;
    }

    #[test]
    fn import_rejects_corrupted_bundle_blob_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let bad_tar = tmp.path().join("corrupt.tar");
        {
            let f = File::create(&bad_tar).unwrap();
            let mut tb = TarBuilder::new(f);
            append_tar_bytes(&mut tb, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
            let fake_hex = "a".repeat(64);
            append_tar_bytes(
                &mut tb,
                "index.json",
                format!(
                    r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{fake_hex}","size":7}}]}}"#
                )
                .as_bytes(),
            )
            .unwrap();
            append_tar_bytes(&mut tb, &format!("blobs/sha256/{fake_hex}"), b"tamperd").unwrap();
            tb.finish().unwrap();
        }
        let err = import_images_bundle(&bad_tar, &tmp.path().join("cache")).unwrap_err();
        assert!(matches!(err, RegistryMirrorError::DigestMismatch { .. }));
    }

    #[test]
    fn lru_eviction_enforces_max_cache_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        // Allow 250 bytes total
        let cache = OciDiskCache::open(tmp.path().join("lru"), 250).unwrap();

        let b1 = vec![1u8; 100];
        let b2 = vec![2u8; 100];
        let b3 = vec![3u8; 100];

        let d1 = cache.put_blob(None, &b1).unwrap();
        let d2 = cache.put_blob(None, &b2).unwrap();
        // Touch d1 so d2 becomes least recently used
        assert!(cache.get_blob(&d1).unwrap().is_some());

        // Inserting d3 (100 bytes -> 300 > 250) must evict d2, keeping d1 and d3
        let d3 = cache.put_blob(None, &b3).unwrap();
        assert!(cache.get_blob(&d1).unwrap().is_some());
        assert!(cache.get_blob(&d2).unwrap().is_none());
        assert!(cache.get_blob(&d3).unwrap().is_some());
        assert_eq!(cache.current_cache_bytes(), 200);
    }

    #[test]
    fn parse_mirror_spec_and_resolve_upstream() {
        let (h, u) = parse_mirror_spec("ghcr.io=https://ghcr.io/").unwrap();
        assert_eq!(h, "ghcr.io");
        assert_eq!(u, "https://ghcr.io");
        assert!(parse_mirror_spec("invalid-no-equals").is_err());
        assert!(parse_mirror_spec("docker.io=ftp://bad").is_err());

        let mut mirrors = BTreeMap::new();
        mirrors.insert("docker.io".into(), "http://10.0.0.5:5000".into());
        mirrors.insert("ghcr.io".into(), "http://10.0.0.6:5000".into());

        assert_eq!(
            resolve_upstream("library/alpine", None, &mirrors),
            ("http://10.0.0.5:5000".into(), "library/alpine".into())
        );
        assert_eq!(
            resolve_upstream("ghcr.io/org/app", None, &mirrors),
            ("http://10.0.0.6:5000".into(), "org/app".into())
        );
        assert_eq!(
            resolve_upstream("org/app", Some("ghcr.io"), &mirrors),
            ("http://10.0.0.6:5000".into(), "org/app".into())
        );
    }
}

/// Validates an outbound OCI upstream or Bearer auth `realm` URL against SSRF
/// (IMDS, link-local, unspecified IPs, userinfo injection, and control characters).
pub fn validate_upstream_url(
    url: &str,
    require_https_non_loopback: bool,
) -> Result<(), RegistryMirrorError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(RegistryMirrorError::InvalidMirrorSpec(trimmed.to_string()));
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(RegistryMirrorError::InvalidMirrorSpec(trimmed.to_string()));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(RegistryMirrorError::InvalidMirrorSpec(trimmed.to_string()));
    }
    let host_raw = if let Some(after) = authority.strip_prefix('[') {
        after.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty()
        || host == "metadata.google.internal"
        || host == "metadata.goog"
        || host == "169.254.169.254"
        || host == "169.254.170.2"
        || host == "fd00:ec2::254"
    {
        return Err(RegistryMirrorError::InvalidMirrorSpec(format!(
            "blocked metadata/IMDS host: {host}"
        )));
    }
    let is_loopback = if host == "localhost" {
        true
    } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let blocked = match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                v6.is_unspecified()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_link_local() || v4.is_unspecified())
            }
        };
        if blocked {
            return Err(RegistryMirrorError::InvalidMirrorSpec(format!(
                "blocked link-local or unspecified IP: {ip}"
            )));
        }
        ip.is_loopback()
    } else {
        false
    };
    if require_https_non_loopback && !is_https && !is_loopback {
        return Err(RegistryMirrorError::InvalidMirrorSpec(format!(
            "external bearer realm must use https://: {trimmed}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod mirror_ssrf_tests {
    use super::*;

    #[test]
    fn blocks_imds_link_local_userinfo_and_cleartext_realm() {
        assert!(validate_upstream_url("http://169.254.169.254/latest/meta-data", false).is_err());
        assert!(validate_upstream_url("https://169.254.169.254/v2/", false).is_err());
        assert!(validate_upstream_url("https://metadata.google.internal/v2/", false).is_err());
        assert!(validate_upstream_url("http://[fe80::1]:5000/v2/", false).is_err());
        assert!(validate_upstream_url("https://[fd00:ec2::254]/v2/", false).is_err());
        assert!(validate_upstream_url("https://evil.com@127.0.0.1:5000/v2/", false).is_err());
        assert!(validate_upstream_url("http://auth.example.com/token", true).is_err());
        assert!(validate_upstream_url("https://auth.docker.io/token", true).is_ok());
        assert!(validate_upstream_url("http://127.0.0.1:5000/v2/", true).is_ok());
    }
}
