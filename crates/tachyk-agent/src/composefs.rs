//! `composefs` / `EROFS` content-addressed image store with `fs-verity` verification.
//!
//! Provides:
//! - Content-addressed SHA-256 backing object store (`<cache_dir>/composefs/objects/<aa>/<rest>`)
//!   with atomic deduplication across layers and images.
//! - Linux `fs-verity` kernel probing, enablement (`FS_IOC_ENABLE_VERITY`), measurement
//!   (`FS_IOC_MEASURE_VERITY`), and deterministic userspace Merkle-tree SHA-256 fallback.
//! - Pure-Rust EROFS v1 metadata image builder and validator embedding `trusted.overlay.metacopy`,
//!   `trusted.overlay.redirect`, and `trusted.overlay.verity` extended attributes.
//! - Per-pod `composefs` mount driver (read-only EROFS + `overlayfs` with `metacopy=on,redirect_dir=on`)
//!   with automatic startup probing and seamless fallback to `overlayfs`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// Linux EROFS v1 superblock magic (`fs/erofs/erofs_fs.h`).
pub const EROFS_SUPER_MAGIC_V1: u32 = 0xE0F5_E1E2;
/// Byte offset of the EROFS superblock inside block 0.
pub const EROFS_SUPER_OFFSET: usize = 1024;
/// Standard EROFS block size (4 KiB, `blkszbits = 12`).
pub const EROFS_BLOCK_SIZE: usize = 4096;
/// `log2(EROFS_BLOCK_SIZE)`.
pub const EROFS_BLKSZBITS: u8 = 12;
/// Size of one EROFS inode slot (32 bytes).
const EROFS_ISLOT_BITS: usize = 5;
const EROFS_ISLOT_SIZE: usize = 1 << EROFS_ISLOT_BITS;
/// EROFS xattr name index for the `trusted.` namespace (`EROFS_XATTR_INDEX_TRUSTED`).
const EROFS_XATTR_INDEX_TRUSTED: u8 = 4;
/// EROFS inode data layout: flat plain blocks.
const EROFS_INODE_FLAT_PLAIN: u16 = 0;
/// EROFS inode data layout: flat inline tail after inode + inline xattrs.
const EROFS_INODE_FLAT_INLINE: u16 = 2;
/// EROFS inode compact format flag (32-byte inode).
const EROFS_INODE_LAYOUT_COMPACT: u16 = 0;
/// EROFS inode extended format flag (64-byte inode).
const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;

/// EROFS directory entry file types (`EROFS_FT_*`).
const EROFS_FT_REG_FILE: u8 = 1;
const EROFS_FT_DIR: u8 = 2;
const EROFS_FT_SYMLINK: u8 = 7;

/// Linux `fs-verity` SHA-256 hash algorithm ID (`FS_VERITY_HASH_ALG_SHA256`).
pub const FS_VERITY_HASH_ALG_SHA256: u32 = 1;
/// Default `fs-verity` Merkle block size (4 KiB).
pub const FS_VERITY_BLOCK_SIZE: usize = 4096;

/// Subdirectory under `oci-cache` holding the composefs object store and EROFS images.
pub const COMPOSEFS_DIR_NAME: &str = "composefs";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Global Prometheus telemetry counters
// ---------------------------------------------------------------------------

static OBJECTS_INGESTED_TOTAL: AtomicU64 = AtomicU64::new(0);
static DEDUP_HITS_TOTAL: AtomicU64 = AtomicU64::new(0);
static DEDUP_SAVED_BYTES_TOTAL: AtomicU64 = AtomicU64::new(0);
static FSVERITY_VERIFIED_FILES_TOTAL: AtomicU64 = AtomicU64::new(0);
static FSVERITY_FALLBACK_FILES_TOTAL: AtomicU64 = AtomicU64::new(0);
static COMPOSEFS_MOUNTS_OK_TOTAL: AtomicU64 = AtomicU64::new(0);
static COMPOSEFS_MOUNTS_FALLBACK_TOTAL: AtomicU64 = AtomicU64::new(0);
static OVERLAYFS_MOUNTS_OK_TOTAL: AtomicU64 = AtomicU64::new(0);
static OVERLAYFS_MOUNTS_FALLBACK_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Snapshot of image store telemetry counters for Prometheus rendering and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImageStoreMetricsSnapshot {
    pub objects_ingested_total: u64,
    pub dedup_hits_total: u64,
    pub dedup_saved_bytes_total: u64,
    pub fsverity_verified_files_total: u64,
    pub fsverity_fallback_files_total: u64,
    pub composefs_mounts_ok_total: u64,
    pub composefs_mounts_fallback_total: u64,
    pub overlayfs_mounts_ok_total: u64,
    pub overlayfs_mounts_fallback_total: u64,
}

/// Returns a consistent snapshot of all image store Prometheus counters.
pub fn image_store_metrics_snapshot() -> ImageStoreMetricsSnapshot {
    ImageStoreMetricsSnapshot {
        objects_ingested_total: OBJECTS_INGESTED_TOTAL.load(Ordering::Relaxed),
        dedup_hits_total: DEDUP_HITS_TOTAL.load(Ordering::Relaxed),
        dedup_saved_bytes_total: DEDUP_SAVED_BYTES_TOTAL.load(Ordering::Relaxed),
        fsverity_verified_files_total: FSVERITY_VERIFIED_FILES_TOTAL.load(Ordering::Relaxed),
        fsverity_fallback_files_total: FSVERITY_FALLBACK_FILES_TOTAL.load(Ordering::Relaxed),
        composefs_mounts_ok_total: COMPOSEFS_MOUNTS_OK_TOTAL.load(Ordering::Relaxed),
        composefs_mounts_fallback_total: COMPOSEFS_MOUNTS_FALLBACK_TOTAL.load(Ordering::Relaxed),
        overlayfs_mounts_ok_total: OVERLAYFS_MOUNTS_OK_TOTAL.load(Ordering::Relaxed),
        overlayfs_mounts_fallback_total: OVERLAYFS_MOUNTS_FALLBACK_TOTAL.load(Ordering::Relaxed),
    }
}

/// Records an `overlayfs` mount outcome for Prometheus telemetry.
pub fn record_overlayfs_mount(mounted: bool) {
    if mounted {
        OVERLAYFS_MOUNTS_OK_TOTAL.fetch_add(1, Ordering::Relaxed);
    } else {
        OVERLAYFS_MOUNTS_FALLBACK_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
}

fn record_composefs_mount(mounted: bool) {
    if mounted {
        COMPOSEFS_MOUNTS_OK_TOTAL.fetch_add(1, Ordering::Relaxed);
    } else {
        COMPOSEFS_MOUNTS_FALLBACK_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// ImageStoreMode & Errors
// ---------------------------------------------------------------------------

/// Configured container image rootfs storage driver (`--image-store`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageStoreMode {
    /// Probe kernel capabilities at startup; use `composefs`/`EROFS` when supported and fall back to `overlayfs`.
    #[default]
    Auto,
    /// Use the `composefs`/`EROFS` content-addressed store (with graceful fallback if unprivileged).
    Composefs,
    /// Always use the standard `overlayfs` (`metacopy=on`) rootfs driver.
    Overlayfs,
}

impl ImageStoreMode {
    /// Parses a CLI or environment value (`auto`, `composefs`, or `overlayfs`).
    pub fn parse(input: &str) -> Result<Self, String> {
        match input.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(Self::Auto),
            "composefs" | "erofs" => Ok(Self::Composefs),
            "overlayfs" | "overlay" => Ok(Self::Overlayfs),
            other => Err(format!(
                "invalid image store mode '{other}': expected one of auto, composefs, overlayfs"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Composefs => "composefs",
            Self::Overlayfs => "overlayfs",
        }
    }
}

#[derive(Debug, Error)]
pub enum ComposefsError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid EROFS image: {0}")]
    InvalidErofs(String),
    #[error("manifest integrity mismatch: expected {expected}, got {actual}")]
    ManifestIntegrity { expected: String, actual: String },
    #[error("missing backing object: {0}")]
    MissingObject(String),
    #[error("backing object digest mismatch for {digest}")]
    ObjectCorrupted { digest: String },
    #[error("invalid image key: {0}")]
    InvalidImageKey(String),
}

// ---------------------------------------------------------------------------
// Kernel capability probing
// ---------------------------------------------------------------------------

/// Runtime-probed Linux kernel capabilities for `composefs` / `EROFS` + `fs-verity`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ComposefsCapabilities {
    /// Kernel exposes the `erofs` filesystem driver in `/proc/filesystems`.
    pub erofs_supported: bool,
    /// Kernel exposes the `overlay` filesystem driver in `/proc/filesystems`.
    pub overlayfs_supported: bool,
    /// `overlayfs` supports `metacopy=on`.
    pub overlayfs_metacopy: bool,
    /// `overlayfs` supports `redirect_dir=on`.
    pub overlayfs_redirect_dir: bool,
    /// `overlayfs` supports `verity=on` (Linux 6.6+).
    pub overlayfs_verity: bool,
    /// Target filesystem and kernel support `fs-verity` ioctls.
    pub fsverity_supported: bool,
    /// Whether the kernel has all filesystem drivers required for `composefs` mounts.
    pub composefs_mount_ready: bool,
}

/// Probes whether the running Linux kernel registers the `erofs` filesystem driver.
pub fn probe_erofs_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/filesystems")
            .map(|s| {
                s.lines()
                    .any(|l| l.ends_with("\terofs") || l.trim() == "erofs")
            })
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Probes whether `overlayfs` supports `redirect_dir=on`.
pub fn probe_overlayfs_redirect_dir_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::runtime::probe_overlayfs_supported()
            && Path::new("/sys/module/overlay/parameters/redirect_dir").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Probes whether `overlayfs` supports `verity=on` (Linux 6.6+).
pub fn probe_overlayfs_verity_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::runtime::probe_overlayfs_supported()
            && Path::new("/sys/module/overlay/parameters/verity").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Probes whether the kernel and filesystem hosting `dir` support Linux `fs-verity`.
///
/// Creates a tiny temporary probe file and invokes `FS_IOC_MEASURE_VERITY`:
/// - `ENODATA` proves both the kernel and the underlying filesystem support `fs-verity`
///   (the file simply does not have verity enabled yet).
/// - `ENOTTY`, `EOPNOTSUPP`, or `ENOSYS` indicates `fs-verity` is unsupported.
pub fn probe_fsverity_supported(dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let probe_path = dir.join(format!(
            ".tachyk-fsverity-probe-{}-{seq}",
            std::process::id()
        ));
        if fs::create_dir_all(dir).is_err() {
            return false;
        }
        let Ok(mut f) = File::create(&probe_path) else {
            return false;
        };
        let _ = f.write_all(b"tachyk-fsverity-probe");
        drop(f);

        let supported = match File::open(&probe_path) {
            Ok(ro) => {
                let mut buf = FsVerityDigestBuf::new_sha256();
                let rc = unsafe {
                    libc::ioctl(
                        ro.as_raw_fd(),
                        FS_IOC_MEASURE_VERITY as _,
                        &mut buf as *mut FsVerityDigestBuf,
                    )
                };
                if rc == 0 {
                    true
                } else {
                    let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    // ENODATA means the filesystem implements fs-verity and reports
                    // that this freshly-created file has no verity metadata yet.
                    errno == libc::ENODATA
                }
            }
            Err(_) => false,
        };
        let _ = fs::remove_file(&probe_path);
        supported
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        false
    }
}

/// Probes all kernel capabilities relevant to `composefs` / `EROFS` image storage.
pub fn probe_composefs_capabilities(store_dir: Option<&Path>) -> ComposefsCapabilities {
    let erofs_supported = probe_erofs_supported();
    let overlayfs_supported = crate::runtime::probe_overlayfs_supported();
    let overlayfs_metacopy = crate::runtime::probe_overlayfs_metacopy_supported();
    let overlayfs_redirect_dir = probe_overlayfs_redirect_dir_supported();
    let overlayfs_verity = probe_overlayfs_verity_supported();
    let fsverity_supported = store_dir
        .map(probe_fsverity_supported)
        .unwrap_or_else(|| probe_fsverity_supported(&std::env::temp_dir()));
    let composefs_mount_ready = erofs_supported && overlayfs_supported && overlayfs_metacopy;

    ComposefsCapabilities {
        erofs_supported,
        overlayfs_supported,
        overlayfs_metacopy,
        overlayfs_redirect_dir,
        overlayfs_verity,
        fsverity_supported,
        composefs_mount_ready,
    }
}

// ---------------------------------------------------------------------------
// Linux fs-verity ioctls & pure-Rust Merkle digest computation
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
const FS_IOC_ENABLE_VERITY: libc::c_ulong = 0x4080_6685;
#[cfg(target_os = "linux")]
const FS_IOC_MEASURE_VERITY: libc::c_ulong = 0xC004_6686;

#[cfg(target_os = "linux")]
#[repr(C)]
struct FsVerityEnableArg {
    version: u32,
    hash_algorithm: u32,
    block_size: u32,
    salt_size: u32,
    salt_ptr: u64,
    sig_size: u32,
    reserved1: u32,
    sig_ptr: u64,
    reserved2: [u64; 11],
}

#[cfg(target_os = "linux")]
impl FsVerityEnableArg {
    fn sha256_4k() -> Self {
        Self {
            version: 1,
            hash_algorithm: FS_VERITY_HASH_ALG_SHA256,
            block_size: FS_VERITY_BLOCK_SIZE as u32,
            salt_size: 0,
            salt_ptr: 0,
            sig_size: 0,
            reserved1: 0,
            sig_ptr: 0,
            reserved2: [0; 11],
        }
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct FsVerityDigestBuf {
    digest_algorithm: u16,
    digest_size: u16,
    digest: [u8; 32],
}

#[cfg(target_os = "linux")]
impl FsVerityDigestBuf {
    fn new_sha256() -> Self {
        Self {
            digest_algorithm: 0,
            digest_size: 32,
            digest: [0u8; 32],
        }
    }
}

/// Outcome of attempting to enable `fs-verity` on an immutable backing file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsVerityStatus {
    /// `fs-verity` was freshly enabled and measured by the kernel.
    Enabled([u8; 32]),
    /// `fs-verity` was already active on this backing file.
    AlreadyEnabled([u8; 32]),
    /// Kernel or filesystem does not support `fs-verity` (graceful fallback).
    Unsupported(String),
}

impl FsVerityStatus {
    pub fn is_kernel_verified(&self) -> bool {
        matches!(self, Self::Enabled(_) | Self::AlreadyEnabled(_))
    }

    pub fn kernel_digest(&self) -> Option<[u8; 32]> {
        match self {
            Self::Enabled(d) | Self::AlreadyEnabled(d) => Some(*d),
            Self::Unsupported(_) => None,
        }
    }
}

/// Measures the kernel `fs-verity` SHA-256 digest of `path` if verity is enabled.
pub fn measure_fsverity(path: &Path) -> Option<[u8; 32]> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        let ro = File::open(path).ok()?;
        let mut buf = FsVerityDigestBuf::new_sha256();
        let rc = unsafe {
            libc::ioctl(
                ro.as_raw_fd(),
                FS_IOC_MEASURE_VERITY as _,
                &mut buf as *mut FsVerityDigestBuf,
            )
        };
        if rc == 0
            && buf.digest_algorithm as u32 == FS_VERITY_HASH_ALG_SHA256
            && buf.digest_size == 32
        {
            Some(buf.digest)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

/// Attempts to enable Linux `fs-verity` (SHA-256, 4 KiB blocks) on an immutable file.
///
/// Degrades gracefully to `FsVerityStatus::Unsupported` when running on filesystems
/// or kernels without `fs-verity` support (e.g. tmpfs, unprivileged containers, macOS).
pub fn enable_fsverity(path: &Path) -> FsVerityStatus {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        if let Some(existing) = measure_fsverity(path) {
            return FsVerityStatus::AlreadyEnabled(existing);
        }

        let ro = match File::open(path) {
            Ok(f) => f,
            Err(e) => return FsVerityStatus::Unsupported(format!("open failed: {e}")),
        };
        let arg = FsVerityEnableArg::sha256_4k();
        let rc = unsafe {
            libc::ioctl(
                ro.as_raw_fd(),
                FS_IOC_ENABLE_VERITY as _,
                &arg as *const FsVerityEnableArg,
            )
        };
        if rc == 0 {
            if let Some(digest) = measure_fsverity(path) {
                FsVerityStatus::Enabled(digest)
            } else {
                FsVerityStatus::Unsupported("fs-verity enabled but measurement unavailable".into())
            }
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST)
                && let Some(existing) = measure_fsverity(path)
            {
                return FsVerityStatus::AlreadyEnabled(existing);
            }
            FsVerityStatus::Unsupported(err.to_string())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        FsVerityStatus::Unsupported("fs-verity is only supported on Linux".into())
    }
}

/// Computes the exact Linux `fs-verity` SHA-256 Merkle-tree digest in userspace.
///
/// Matches the Linux kernel's `fs/verity/enable.c` specification for SHA-256 with
/// 4096-byte blocks and empty salt, allowing deterministic digest generation and
/// verification even when the host filesystem lacks kernel `fs-verity`.
pub fn compute_fsverity_digest_userspace(data: &[u8], block_size: usize) -> [u8; 32] {
    let block_size = if block_size.is_power_of_two() && block_size >= 1024 {
        block_size
    } else {
        FS_VERITY_BLOCK_SIZE
    };
    let log_blocksize = block_size.trailing_zeros() as u8;

    let root_hash: [u8; 32] = if data.is_empty() {
        [0u8; 32]
    } else {
        let mut level: Vec<[u8; 32]> = data
            .chunks(block_size)
            .map(|chunk| hash_padded_block(chunk, block_size))
            .collect();

        while level.len() > 1 {
            let mut packed = Vec::with_capacity(level.len() * 32);
            for h in &level {
                packed.extend_from_slice(h);
            }
            level = packed
                .chunks(block_size)
                .map(|chunk| hash_padded_block(chunk, block_size))
                .collect();
        }
        level[0]
    };

    // Build 256-byte Linux struct fsverity_descriptor.
    let mut descriptor = [0u8; 256];
    descriptor[0] = 1; // version
    descriptor[1] = FS_VERITY_HASH_ALG_SHA256 as u8;
    descriptor[2] = log_blocksize;
    descriptor[3] = 0; // salt_size
    descriptor[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    descriptor[16..48].copy_from_slice(&root_hash);

    let mut hasher = Sha256::new();
    hasher.update(descriptor);
    hasher.finalize().into()
}

fn hash_padded_block(chunk: &[u8], block_size: usize) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(chunk);
    if chunk.len() < block_size {
        let zeros = [0u8; 4096];
        let mut rem = block_size - chunk.len();
        while rem > 0 {
            let n = rem.min(zeros.len());
            hasher.update(&zeros[..n]);
            rem -= n;
        }
    }
    hasher.finalize().into()
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = from_hex_nibble(bytes[i * 2])?;
        let lo = from_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Content-addressed backing ObjectStore
// ---------------------------------------------------------------------------

/// Result of ingesting a file into the content-addressed backing store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestResult {
    /// Hex-encoded SHA-256 content digest.
    pub sha256_hex: String,
    /// Relative path inside the object store (`<aa>/<rest>`), used by `trusted.overlay.redirect`.
    pub relative_path: String,
    /// Absolute path to the immutable backing object on disk.
    pub object_path: PathBuf,
    /// File size in bytes.
    pub size_bytes: u64,
    /// `true` when an identical backing object was already present (deduplicated).
    pub deduplicated: bool,
    /// `true` when kernel `fs-verity` is active on the backing object.
    pub fsverity_enabled: bool,
    /// Hex-encoded `fs-verity` SHA-256 digest (kernel-measured when active, else userspace Merkle digest).
    pub fsverity_digest_hex: String,
}

/// Content-addressed SHA-256 backing object store shared across all container images.
///
/// Layout: `<root>/objects/<aa>/<bb...>` where `<aa><bb...>` is the 64-char SHA-256 hex digest.
#[derive(Debug, Clone)]
pub struct ObjectStore {
    root: PathBuf,
    objects_dir: PathBuf,
    images_dir: PathBuf,
}

impl ObjectStore {
    /// Opens or initializes a composefs store under `root` (typically `<cache_dir>/composefs`).
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref().to_path_buf();
        let objects_dir = root.join("objects");
        let images_dir = root.join("images");
        fs::create_dir_all(&objects_dir)?;
        fs::create_dir_all(&images_dir)?;
        Ok(Self {
            root,
            objects_dir,
            images_dir,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn objects_dir(&self) -> &Path {
        &self.objects_dir
    }

    pub fn images_dir(&self) -> &Path {
        &self.images_dir
    }

    /// Computes the two-character fanout relative path (`<aa>/<rest>`) for a SHA-256 hex digest.
    pub fn relative_path_for_digest(sha256_hex: &str) -> Option<String> {
        if sha256_hex.len() != 64 || !sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let lower = sha256_hex.to_ascii_lowercase();
        Some(format!("{}/{}", &lower[..2], &lower[2..]))
    }

    /// Returns the absolute filesystem path for a SHA-256 hex digest.
    pub fn object_path_for_digest(&self, sha256_hex: &str) -> Option<PathBuf> {
        let rel = Self::relative_path_for_digest(sha256_hex)?;
        Some(self.objects_dir.join(rel))
    }

    /// Ingests an existing regular file into the content-addressed store with atomic
    /// deduplication and best-effort `fs-verity` enablement.
    pub fn ingest_file(&self, src_path: &Path) -> Result<IngestResult, ComposefsError> {
        let data = fs::read(src_path)?;
        self.ingest_bytes(&data)
    }

    /// Ingests raw file bytes into the content-addressed store with atomic deduplication
    /// and best-effort `fs-verity` enablement.
    pub fn ingest_bytes(&self, data: &[u8]) -> Result<IngestResult, ComposefsError> {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let sha256_bytes: [u8; 32] = hasher.finalize().into();
        let sha256_hex = encode_hex(&sha256_bytes);
        let relative_path = format!("{}/{}", &sha256_hex[..2], &sha256_hex[2..]);
        let shard_dir = self.objects_dir.join(&sha256_hex[..2]);
        let object_path = shard_dir.join(&sha256_hex[2..]);
        let size_bytes = data.len() as u64;

        let deduplicated = if object_path.exists() {
            DEDUP_HITS_TOTAL.fetch_add(1, Ordering::Relaxed);
            DEDUP_SAVED_BYTES_TOTAL.fetch_add(size_bytes, Ordering::Relaxed);
            true
        } else {
            fs::create_dir_all(&shard_dir)?;
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_path = shard_dir.join(format!(".tmp-{}-{seq}", std::process::id()));
            {
                let mut f = File::create(&tmp_path)?;
                f.write_all(data)?;
                f.sync_all()?;
            }
            make_readonly_best_effort(&tmp_path);

            // Atomic placement: hard_link fails with AlreadyExists if a concurrent worker
            // won the race for the exact same content digest.
            match fs::hard_link(&tmp_path, &object_path) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp_path);
                    OBJECTS_INGESTED_TOTAL.fetch_add(1, Ordering::Relaxed);
                    false
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(&tmp_path);
                    DEDUP_HITS_TOTAL.fetch_add(1, Ordering::Relaxed);
                    DEDUP_SAVED_BYTES_TOTAL.fetch_add(size_bytes, Ordering::Relaxed);
                    true
                }
                Err(_) => {
                    // Fallback for filesystems without hard_link support.
                    match fs::rename(&tmp_path, &object_path) {
                        Ok(()) => {
                            OBJECTS_INGESTED_TOTAL.fetch_add(1, Ordering::Relaxed);
                            false
                        }
                        Err(e) => {
                            let _ = fs::remove_file(&tmp_path);
                            if object_path.exists() {
                                DEDUP_HITS_TOTAL.fetch_add(1, Ordering::Relaxed);
                                DEDUP_SAVED_BYTES_TOTAL.fetch_add(size_bytes, Ordering::Relaxed);
                                true
                            } else {
                                return Err(ComposefsError::Io(e));
                            }
                        }
                    }
                }
            }
        };

        let verity_status = enable_fsverity(&object_path);
        let (fsverity_enabled, fsverity_digest) = match verity_status {
            FsVerityStatus::Enabled(d) | FsVerityStatus::AlreadyEnabled(d) => {
                FSVERITY_VERIFIED_FILES_TOTAL.fetch_add(1, Ordering::Relaxed);
                (true, d)
            }
            FsVerityStatus::Unsupported(_) => {
                FSVERITY_FALLBACK_FILES_TOTAL.fetch_add(1, Ordering::Relaxed);
                (
                    false,
                    compute_fsverity_digest_userspace(data, FS_VERITY_BLOCK_SIZE),
                )
            }
        };

        Ok(IngestResult {
            sha256_hex,
            relative_path,
            object_path,
            size_bytes,
            deduplicated,
            fsverity_enabled,
            fsverity_digest_hex: encode_hex(&fsverity_digest),
        })
    }

    /// Verifies that a stored backing object exists and matches its SHA-256 content digest.
    pub fn verify_object(&self, sha256_hex: &str) -> Result<bool, ComposefsError> {
        let Some(path) = self.object_path_for_digest(sha256_hex) else {
            return Err(ComposefsError::MissingObject(sha256_hex.to_string()));
        };
        if !path.exists() {
            return Err(ComposefsError::MissingObject(sha256_hex.to_string()));
        }
        let mut f = File::open(&path)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = encode_hex(&hasher.finalize());
        Ok(actual.eq_ignore_ascii_case(sha256_hex))
    }

    /// Returns the number of unique backing objects currently stored on disk.
    pub fn object_count(&self) -> io::Result<usize> {
        let mut count = 0usize;
        if !self.objects_dir.exists() {
            return Ok(0);
        }
        for shard in fs::read_dir(&self.objects_dir)? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            for obj in fs::read_dir(shard.path())? {
                let obj = obj?;
                let name = obj.file_name();
                if !name.to_string_lossy().starts_with('.') && obj.file_type()?.is_file() {
                    count += 1;
                }
            }
        }
        Ok(count)
    }
}

#[cfg(unix)]
fn make_readonly_best_effort(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o444));
}

#[cfg(not(unix))]
fn make_readonly_best_effort(_path: &Path) {}

// ---------------------------------------------------------------------------
// Composefs Manifest & Pure-Rust EROFS v1 Image Builder / Validator
// ---------------------------------------------------------------------------

/// Entry kind recorded in a `ComposefsManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ManifestEntryKind {
    Directory,
    RegularFile,
    Symlink,
}

/// Single deterministic filesystem entry inside a `ComposefsManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Relative POSIX path inside the image (empty string for root `/`).
    pub path: String,
    pub kind: ManifestEntryKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fsverity_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_rel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    #[serde(default)]
    pub fsverity_kernel_verified: bool,
}

/// Deterministic metadata manifest describing a built `composefs`/`EROFS` image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposefsManifest {
    pub schema_version: u32,
    pub image_key: String,
    pub entries: Vec<ManifestEntry>,
    pub total_files: usize,
    pub deduplicated_files: usize,
    pub deduplicated_bytes: u64,
    pub fsverity_verified_files: usize,
    pub erofs_sha256: String,
    /// SHA-256 over the canonical JSON of all entries (used for tamper detection).
    pub entries_sha256: String,
}

impl ComposefsManifest {
    /// Recomputes the canonical SHA-256 digest of `self.entries`.
    pub fn compute_entries_digest(entries: &[ManifestEntry]) -> Result<String, ComposefsError> {
        let canonical = serde_json::to_vec(entries)?;
        let mut hasher = Sha256::new();
        hasher.update(&canonical);
        Ok(encode_hex(&hasher.finalize()))
    }

    /// Validates that `entries_sha256` matches `entries`.
    pub fn verify_entries_digest(&self) -> Result<(), ComposefsError> {
        let actual = Self::compute_entries_digest(&self.entries)?;
        if actual != self.entries_sha256 {
            return Err(ComposefsError::ManifestIntegrity {
                expected: self.entries_sha256.clone(),
                actual,
            });
        }
        Ok(())
    }
}

/// Built `composefs` image artifacts on disk.
#[derive(Debug, Clone)]
pub struct ComposefsImage {
    pub image_key: String,
    pub erofs_path: PathBuf,
    pub manifest_path: PathBuf,
    pub objects_dir: PathBuf,
    pub manifest: ComposefsManifest,
    pub erofs_size_bytes: u64,
}

/// Parsed summary returned by `validate_erofs_image`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErofsHeaderInfo {
    pub magic: u32,
    pub block_size: usize,
    pub root_nid: u16,
    pub inode_count: u64,
    pub total_blocks: u32,
    pub meta_blkaddr: u32,
    pub volume_name: String,
    pub root_entries: Vec<String>,
}

/// Validates a binary EROFS v1 image buffer and inspects its superblock and root directory.
pub fn validate_erofs_image(bytes: &[u8]) -> Result<ErofsHeaderInfo, ComposefsError> {
    if bytes.len() < EROFS_BLOCK_SIZE {
        return Err(ComposefsError::InvalidErofs(format!(
            "image smaller than one block ({} bytes)",
            bytes.len()
        )));
    }
    let sb = &bytes[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 128];
    let magic = u32::from_le_bytes(sb[0..4].try_into().unwrap());
    if magic != EROFS_SUPER_MAGIC_V1 {
        return Err(ComposefsError::InvalidErofs(format!(
            "bad superblock magic: 0x{magic:08x} (expected 0x{EROFS_SUPER_MAGIC_V1:08x})"
        )));
    }
    let blkszbits = sb[12];
    if blkszbits != EROFS_BLKSZBITS {
        return Err(ComposefsError::InvalidErofs(format!(
            "unsupported blkszbits={blkszbits} (expected {EROFS_BLKSZBITS})"
        )));
    }
    let block_size = 1usize << blkszbits;
    let root_nid = u16::from_le_bytes(sb[14..16].try_into().unwrap());
    let inode_count = u64::from_le_bytes(sb[16..24].try_into().unwrap());
    let total_blocks = u32::from_le_bytes(sb[36..40].try_into().unwrap());
    let meta_blkaddr = u32::from_le_bytes(sb[40..44].try_into().unwrap());
    let vol_raw = &sb[64..80];
    let vol_end = vol_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(vol_raw.len());
    let volume_name = String::from_utf8_lossy(&vol_raw[..vol_end]).into_owned();

    let expected_len = (total_blocks as usize).saturating_mul(block_size);
    if bytes.len() < expected_len || total_blocks < 2 {
        return Err(ComposefsError::InvalidErofs(format!(
            "truncated image: {} bytes < {} expected ({total_blocks} blocks)",
            bytes.len(),
            expected_len
        )));
    }

    // Parse root directory inode to verify directory structure.
    let root_off = (meta_blkaddr as usize) * block_size + (root_nid as usize) * EROFS_ISLOT_SIZE;
    if root_off + 32 > bytes.len() {
        return Err(ComposefsError::InvalidErofs(
            "root_nid points outside image".into(),
        ));
    }
    let root_mode = u16::from_le_bytes(bytes[root_off + 4..root_off + 6].try_into().unwrap());
    if (root_mode & 0o170000) != 0o040000 {
        return Err(ComposefsError::InvalidErofs(format!(
            "root inode is not a directory (mode=0o{root_mode:o})"
        )));
    }
    let root_size =
        u32::from_le_bytes(bytes[root_off + 8..root_off + 12].try_into().unwrap()) as usize;
    let root_blkaddr =
        u32::from_le_bytes(bytes[root_off + 16..root_off + 20].try_into().unwrap()) as usize;

    let mut root_entries = Vec::new();
    if root_size >= 12 {
        let dir_off = root_blkaddr * block_size;
        let dir_end = (dir_off + root_size).min(bytes.len());
        if dir_off + 12 <= dir_end {
            let block = &bytes[dir_off..dir_end.min(dir_off + block_size)];
            let first_nameoff = u16::from_le_bytes(block[8..10].try_into().unwrap()) as usize;
            if first_nameoff >= 12
                && first_nameoff <= block.len()
                && first_nameoff.is_multiple_of(12)
            {
                let nr_dirents = first_nameoff / 12;
                for i in 0..nr_dirents {
                    let entry_off = i * 12;
                    let nameoff = u16::from_le_bytes(
                        block[entry_off + 8..entry_off + 10].try_into().unwrap(),
                    ) as usize;
                    let next_off = if i + 1 < nr_dirents {
                        u16::from_le_bytes(
                            block[(i + 1) * 12 + 8..(i + 1) * 12 + 10]
                                .try_into()
                                .unwrap(),
                        ) as usize
                    } else {
                        block.len()
                    };
                    if nameoff < next_off && next_off <= block.len() {
                        let raw = &block[nameoff..next_off];
                        let trimmed_end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                        root_entries
                            .push(String::from_utf8_lossy(&raw[..trimmed_end]).into_owned());
                    }
                }
            }
        }
    }

    Ok(ErofsHeaderInfo {
        magic,
        block_size,
        root_nid,
        inode_count,
        total_blocks,
        meta_blkaddr,
        volume_name,
        root_entries,
    })
}

/// Builds a pure-Rust EROFS v1 binary image from a sorted list of `ManifestEntry` items.
///
/// Regular files are emitted as composefs metacopy stubs carrying:
/// - `trusted.overlay.metacopy` (empty value)
/// - `trusted.overlay.redirect` (`/<aa>/<rest>` pointing into `ObjectStore`)
/// - `trusted.overlay.verity` (36-byte Linux `fsverity_digest` struct when present)
pub fn build_erofs_bytes(
    image_key: &str,
    entries: &[ManifestEntry],
    entries_sha256: &str,
) -> Result<Vec<u8>, ComposefsError> {
    // Map each relative path to a deterministic 1-based inode number and child list.
    let mut by_path: BTreeMap<String, ManifestEntry> = BTreeMap::new();
    for e in entries {
        by_path.insert(e.path.clone(), e.clone());
    }
    // Always ensure the root directory ("") exists.
    by_path.entry(String::new()).or_insert(ManifestEntry {
        path: String::new(),
        kind: ManifestEntryKind::Directory,
        mode: 0o755,
        uid: 0,
        gid: 0,
        size: 0,
        sha256: None,
        fsverity_digest: None,
        object_rel_path: None,
        symlink_target: None,
        fsverity_kernel_verified: false,
    });

    // Ensure every ancestor directory of every entry exists.
    let all_paths: Vec<String> = by_path.keys().cloned().collect();
    for p in all_paths {
        let mut cur = p.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            by_path.entry(parent.to_string()).or_insert(ManifestEntry {
                path: parent.to_string(),
                kind: ManifestEntryKind::Directory,
                mode: 0o755,
                uid: 0,
                gid: 0,
                size: 0,
                sha256: None,
                fsverity_digest: None,
                object_rel_path: None,
                symlink_target: None,
                fsverity_kernel_verified: false,
            });
            cur = parent;
        }
    }

    let ordered_paths: Vec<String> = by_path.keys().cloned().collect();
    let mut children: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for p in &ordered_paths {
        if p.is_empty() {
            continue;
        }
        let (parent, name) = match p.rsplit_once('/') {
            Some((par, n)) => (par.to_string(), n.to_string()),
            None => (String::new(), p.clone()),
        };
        children.entry(parent).or_default().push((name, p.clone()));
    }
    for kids in children.values_mut() {
        kids.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    }

    // Pass 1: compute inline xattr payloads and inode slot offsets (NIDs).
    let mut nids: BTreeMap<String, u64> = BTreeMap::new();
    let mut xattr_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut inline_data_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut cur_meta_off: usize = 0;

    for p in &ordered_paths {
        let entry = &by_path[p];
        // Align to 32-byte EROFS inode slot.
        cur_meta_off = align_up(cur_meta_off, EROFS_ISLOT_SIZE);
        let nid = (cur_meta_off / EROFS_ISLOT_SIZE) as u64;
        nids.insert(p.clone(), nid);

        let is_extended = entry.size > u32::MAX as u64;
        let inode_hdr_len = if is_extended { 64 } else { 32 };
        let xattr_blob = build_composefs_xattr_ibody(entry);
        let inline_blob = match entry.kind {
            ManifestEntryKind::Symlink => {
                let target = entry
                    .symlink_target
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes();
                // Use inline storage when symlink target fits cleanly within one block.
                if inode_hdr_len + xattr_blob.len() + target.len() <= EROFS_BLOCK_SIZE {
                    target.to_vec()
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        };

        let total_rec = inode_hdr_len + xattr_blob.len() + inline_blob.len();
        // Ensure an inline record never crosses a 4 KiB block boundary.
        let rem_in_block = EROFS_BLOCK_SIZE - (cur_meta_off % EROFS_BLOCK_SIZE);
        if total_rec > rem_in_block && total_rec <= EROFS_BLOCK_SIZE {
            cur_meta_off = align_up(cur_meta_off, EROFS_BLOCK_SIZE);
            let nid = (cur_meta_off / EROFS_ISLOT_SIZE) as u64;
            nids.insert(p.clone(), nid);
        }

        cur_meta_off += total_rec;
        xattr_blobs.insert(p.clone(), xattr_blob);
        inline_data_blobs.insert(p.clone(), inline_blob);
    }

    let meta_blocks = cur_meta_off.div_ceil(EROFS_BLOCK_SIZE).max(1);
    let meta_blkaddr: u32 = 1;
    let first_data_blkaddr: u32 = meta_blkaddr + meta_blocks as u32;

    // Pass 2: build directory data blocks and large-symlink data blocks.
    let mut data_blocks: Vec<u8> = Vec::new();
    let mut entry_data_loc: BTreeMap<String, (u32, u64)> = BTreeMap::new();

    for p in &ordered_paths {
        let entry = &by_path[p];
        match entry.kind {
            ManifestEntryKind::Directory => {
                let self_nid = nids[p];
                let parent_path = p.rsplit_once('/').map(|(par, _)| par).unwrap_or("");
                let parent_nid = nids[parent_path];

                let mut dir_items: Vec<(String, u64, u8)> = Vec::new();
                dir_items.push((".".to_string(), self_nid, EROFS_FT_DIR));
                dir_items.push(("..".to_string(), parent_nid, EROFS_FT_DIR));
                if let Some(kids) = children.get(p) {
                    for (name, child_path) in kids {
                        let ft = match by_path[child_path].kind {
                            ManifestEntryKind::Directory => EROFS_FT_DIR,
                            ManifestEntryKind::RegularFile => EROFS_FT_REG_FILE,
                            ManifestEntryKind::Symlink => EROFS_FT_SYMLINK,
                        };
                        dir_items.push((name.clone(), nids[child_path], ft));
                    }
                }
                // EROFS requires directory entries sorted lexicographically by name bytes.
                dir_items.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

                let blkaddr = first_data_blkaddr + (data_blocks.len() / EROFS_BLOCK_SIZE) as u32;
                let dir_bytes = pack_erofs_dir_blocks(&dir_items);
                let dir_size = dir_bytes.len() as u64;
                data_blocks.extend_from_slice(&dir_bytes);
                let pad = align_up(data_blocks.len(), EROFS_BLOCK_SIZE) - data_blocks.len();
                data_blocks.resize(data_blocks.len() + pad, 0);
                entry_data_loc.insert(p.clone(), (blkaddr, dir_size));
            }
            ManifestEntryKind::Symlink => {
                if inline_data_blobs[p].is_empty() {
                    let target = entry
                        .symlink_target
                        .as_deref()
                        .unwrap_or_default()
                        .as_bytes();
                    if !target.is_empty() {
                        let blkaddr =
                            first_data_blkaddr + (data_blocks.len() / EROFS_BLOCK_SIZE) as u32;
                        data_blocks.extend_from_slice(target);
                        let pad = align_up(data_blocks.len(), EROFS_BLOCK_SIZE) - data_blocks.len();
                        data_blocks.resize(data_blocks.len() + pad, 0);
                        entry_data_loc.insert(p.clone(), (blkaddr, target.len() as u64));
                    }
                }
            }
            ManifestEntryKind::RegularFile => {
                // Metacopy stub: data lives in the shared content-addressed ObjectStore.
            }
        }
    }

    let data_block_count = data_blocks.len() / EROFS_BLOCK_SIZE;
    let total_blocks = 1 + meta_blocks + data_block_count;
    let mut image = vec![0u8; total_blocks * EROFS_BLOCK_SIZE];

    // Write metadata inodes.
    for (idx, p) in ordered_paths.iter().enumerate() {
        let entry = &by_path[p];
        let nid = nids[p];
        let off = (meta_blkaddr as usize) * EROFS_BLOCK_SIZE + (nid as usize) * EROFS_ISLOT_SIZE;
        let xattr_blob = &xattr_blobs[p];
        let inline_blob = &inline_data_blobs[p];
        let xattr_icount: u16 = if xattr_blob.is_empty() {
            0
        } else {
            (((xattr_blob.len() - 12) / 4) + 1) as u16
        };

        let (file_type_bits, nlink, size, raw_blkaddr, data_layout) = match entry.kind {
            ManifestEntryKind::Directory => {
                let (blk, sz) = entry_data_loc[p];
                let subdir_count = children
                    .get(p)
                    .map(|kids| {
                        kids.iter()
                            .filter(|(_, cp)| by_path[cp].kind == ManifestEntryKind::Directory)
                            .count()
                    })
                    .unwrap_or(0);
                (
                    0o040000u16,
                    (2 + subdir_count) as u32,
                    sz,
                    blk,
                    EROFS_INODE_FLAT_PLAIN,
                )
            }
            ManifestEntryKind::RegularFile => {
                (0o100000u16, 1u32, entry.size, 0u32, EROFS_INODE_FLAT_PLAIN)
            }
            ManifestEntryKind::Symlink => {
                let target_len = entry.symlink_target.as_deref().map_or(0, str::len) as u64;
                if !inline_blob.is_empty() || target_len == 0 {
                    (0o120000u16, 1u32, target_len, 0u32, EROFS_INODE_FLAT_INLINE)
                } else {
                    let (blk, sz) = entry_data_loc[p];
                    (0o120000u16, 1u32, sz, blk, EROFS_INODE_FLAT_PLAIN)
                }
            }
        };

        let mode = file_type_bits | ((entry.mode as u16) & 0o7777);
        let ino = (idx + 1) as u32;
        let is_extended = size > u32::MAX as u64;
        let hdr_len = if is_extended {
            let i_format = EROFS_INODE_LAYOUT_EXTENDED | (data_layout << 1);
            image[off..off + 2].copy_from_slice(&i_format.to_le_bytes());
            image[off + 2..off + 4].copy_from_slice(&xattr_icount.to_le_bytes());
            image[off + 4..off + 6].copy_from_slice(&mode.to_le_bytes());
            image[off + 8..off + 16].copy_from_slice(&size.to_le_bytes());
            image[off + 16..off + 20].copy_from_slice(&raw_blkaddr.to_le_bytes());
            image[off + 20..off + 24].copy_from_slice(&ino.to_le_bytes());
            image[off + 24..off + 28].copy_from_slice(&entry.uid.to_le_bytes());
            image[off + 28..off + 32].copy_from_slice(&entry.gid.to_le_bytes());
            image[off + 44..off + 48].copy_from_slice(&nlink.to_le_bytes());
            64
        } else {
            let i_format = EROFS_INODE_LAYOUT_COMPACT | (data_layout << 1);
            image[off..off + 2].copy_from_slice(&i_format.to_le_bytes());
            image[off + 2..off + 4].copy_from_slice(&xattr_icount.to_le_bytes());
            image[off + 4..off + 6].copy_from_slice(&mode.to_le_bytes());
            image[off + 6..off + 8]
                .copy_from_slice(&(nlink.min(u16::MAX as u32) as u16).to_le_bytes());
            image[off + 8..off + 12].copy_from_slice(&(size as u32).to_le_bytes());
            image[off + 16..off + 20].copy_from_slice(&raw_blkaddr.to_le_bytes());
            image[off + 20..off + 24].copy_from_slice(&ino.to_le_bytes());
            image[off + 24..off + 26].copy_from_slice(&(entry.uid as u16).to_le_bytes());
            image[off + 26..off + 28].copy_from_slice(&(entry.gid as u16).to_le_bytes());
            32
        };

        let xattr_off = off + hdr_len;
        if !xattr_blob.is_empty() {
            image[xattr_off..xattr_off + xattr_blob.len()].copy_from_slice(xattr_blob);
        }
        let inline_off = xattr_off + xattr_blob.len();
        if !inline_blob.is_empty() {
            image[inline_off..inline_off + inline_blob.len()].copy_from_slice(inline_blob);
        }
    }

    // Copy data blocks.
    let data_start = (first_data_blkaddr as usize) * EROFS_BLOCK_SIZE;
    if !data_blocks.is_empty() {
        image[data_start..data_start + data_blocks.len()].copy_from_slice(&data_blocks);
    }

    // Write 128-byte EROFS v1 superblock at offset 1024.
    let root_nid = nids[""] as u16;
    let sb = &mut image[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 128];
    sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC_V1.to_le_bytes());
    sb[4..8].copy_from_slice(&0u32.to_le_bytes()); // checksum
    sb[8..12].copy_from_slice(&0u32.to_le_bytes()); // feature_compat
    sb[12] = EROFS_BLKSZBITS;
    sb[13] = 0; // sb_extslots
    sb[14..16].copy_from_slice(&root_nid.to_le_bytes());
    sb[16..24].copy_from_slice(&(ordered_paths.len() as u64).to_le_bytes());
    sb[24..32].copy_from_slice(&0u64.to_le_bytes()); // build_time (deterministic)
    sb[32..36].copy_from_slice(&0u32.to_le_bytes()); // build_time_nsec
    sb[36..40].copy_from_slice(&(total_blocks as u32).to_le_bytes());
    sb[40..44].copy_from_slice(&meta_blkaddr.to_le_bytes());
    sb[44..48].copy_from_slice(&0u32.to_le_bytes()); // xattr_blkaddr
    if let Some(uuid_full) = decode_hex_32(entries_sha256) {
        sb[48..64].copy_from_slice(&uuid_full[..16]);
    }
    let vol_bytes = image_key.as_bytes();
    let vol_len = vol_bytes.len().min(16);
    sb[64..64 + vol_len].copy_from_slice(&vol_bytes[..vol_len]);

    Ok(image)
}

fn build_composefs_xattr_ibody(entry: &ManifestEntry) -> Vec<u8> {
    if entry.kind != ManifestEntryKind::RegularFile {
        return Vec::new();
    }
    let Some(ref rel) = entry.object_rel_path else {
        return Vec::new();
    };

    // 12-byte erofs_xattr_ibody_header (zeroed: no shared xattrs).
    let mut buf = vec![0u8; 12];
    append_erofs_xattr(
        &mut buf,
        EROFS_XATTR_INDEX_TRUSTED,
        b"overlay.metacopy",
        b"",
    );
    let redirect = format!("/{rel}");
    append_erofs_xattr(
        &mut buf,
        EROFS_XATTR_INDEX_TRUSTED,
        b"overlay.redirect",
        redirect.as_bytes(),
    );
    if let Some(ref digest_hex) = entry.fsverity_digest
        && let Some(digest_bytes) = decode_hex_32(digest_hex)
    {
        // Linux 6.6+ overlayfs trusted.overlay.verity stores struct fsverity_digest (36 bytes).
        let mut verity_val = Vec::with_capacity(36);
        verity_val.extend_from_slice(&(FS_VERITY_HASH_ALG_SHA256 as u16).to_le_bytes());
        verity_val.extend_from_slice(&32u16.to_le_bytes());
        verity_val.extend_from_slice(&digest_bytes);
        append_erofs_xattr(
            &mut buf,
            EROFS_XATTR_INDEX_TRUSTED,
            b"overlay.verity",
            &verity_val,
        );
    }
    buf
}

fn append_erofs_xattr(buf: &mut Vec<u8>, name_index: u8, name: &[u8], value: &[u8]) {
    buf.push(name.len() as u8);
    buf.push(name_index);
    buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
    buf.extend_from_slice(name);
    buf.extend_from_slice(value);
    let padded = align_up(buf.len(), 4);
    buf.resize(padded, 0);
}

fn pack_erofs_dir_blocks(items: &[(String, u64, u8)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < items.len() {
        // Pack as many entries as fit in a single 4 KiB EROFS directory block.
        let mut batch_end = i;
        let mut dirents_bytes = 0usize;
        let mut names_bytes = 0usize;
        while batch_end < items.len() {
            let next_d = dirents_bytes + 12;
            let next_n = names_bytes + items[batch_end].0.len();
            if next_d + next_n > EROFS_BLOCK_SIZE && batch_end > i {
                break;
            }
            dirents_bytes = next_d;
            names_bytes = next_n;
            batch_end += 1;
        }

        let batch = &items[i..batch_end];
        let mut block = Vec::with_capacity(dirents_bytes + names_bytes);
        let mut nameoff = (batch.len() * 12) as u16;
        for (name, nid, ft) in batch {
            block.extend_from_slice(&nid.to_le_bytes());
            block.extend_from_slice(&nameoff.to_le_bytes());
            block.push(*ft);
            block.push(0u8);
            nameoff = nameoff.saturating_add(name.len() as u16);
        }
        for (name, _, _) in batch {
            block.extend_from_slice(name.as_bytes());
        }
        if batch_end < items.len() {
            block.resize(EROFS_BLOCK_SIZE, 0);
        }
        out.extend_from_slice(&block);
        i = batch_end;
    }
    out
}

fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

// ---------------------------------------------------------------------------
// High-level rootfs ingestion -> composefs image
// ---------------------------------------------------------------------------

/// Sanitizes an image key for safe filesystem storage under `composefs/images/`.
pub fn sanitize_image_key(key: &str) -> Result<String, ComposefsError> {
    let cleaned: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || cleaned.contains("..") {
        return Err(ComposefsError::InvalidImageKey(key.to_string()));
    }
    Ok(cleaned)
}

/// Walks an unpacked OCI `rootfs_dir`, ingests all regular files into `store` with
/// SHA-256 deduplication and best-effort `fs-verity`, and atomically writes both
/// `<image_key>.erofs` and `<image_key>.manifest.json`.
pub fn build_composefs_image(
    rootfs_dir: &Path,
    store: &ObjectStore,
    image_key: &str,
) -> Result<ComposefsImage, ComposefsError> {
    let safe_key = sanitize_image_key(image_key)?;
    let mut entries = Vec::new();
    let mut total_files = 0usize;
    let mut deduplicated_files = 0usize;
    let mut deduplicated_bytes = 0u64;
    let mut fsverity_verified_files = 0usize;

    // Collect root directory entry first.
    let root_meta = fs::symlink_metadata(rootfs_dir)?;
    let (root_mode, root_uid, root_gid) = extract_unix_meta(&root_meta);
    entries.push(ManifestEntry {
        path: String::new(),
        kind: ManifestEntryKind::Directory,
        mode: root_mode & 0o7777,
        uid: root_uid,
        gid: root_gid,
        size: 0,
        sha256: None,
        fsverity_digest: None,
        object_rel_path: None,
        symlink_target: None,
        fsverity_kernel_verified: false,
    });

    walk_rootfs_sorted(
        rootfs_dir,
        Path::new(""),
        store,
        &mut entries,
        &mut total_files,
        &mut deduplicated_files,
        &mut deduplicated_bytes,
        &mut fsverity_verified_files,
    )?;

    entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let entries_sha256 = ComposefsManifest::compute_entries_digest(&entries)?;
    let erofs_bytes = build_erofs_bytes(&safe_key, &entries, &entries_sha256)?;
    validate_erofs_image(&erofs_bytes)?;

    let mut erofs_hasher = Sha256::new();
    erofs_hasher.update(&erofs_bytes);
    let erofs_sha256 = encode_hex(&erofs_hasher.finalize());

    let manifest = ComposefsManifest {
        schema_version: 1,
        image_key: safe_key.clone(),
        entries,
        total_files,
        deduplicated_files,
        deduplicated_bytes,
        fsverity_verified_files,
        erofs_sha256,
        entries_sha256,
    };

    let erofs_path = store.images_dir().join(format!("{safe_key}.erofs"));
    let manifest_path = store.images_dir().join(format!("{safe_key}.manifest.json"));

    atomic_write_file(&erofs_path, &erofs_bytes)?;
    let manifest_json = serde_json::to_vec_pretty(&manifest)?;
    atomic_write_file(&manifest_path, &manifest_json)?;

    Ok(ComposefsImage {
        image_key: safe_key,
        erofs_path,
        manifest_path,
        objects_dir: store.objects_dir().to_path_buf(),
        manifest,
        erofs_size_bytes: erofs_bytes.len() as u64,
    })
}

/// Loads an already-built `ComposefsImage` for `image_key` if present on disk.
pub fn load_composefs_image(
    store: &ObjectStore,
    image_key: &str,
) -> Result<Option<ComposefsImage>, ComposefsError> {
    let safe_key = sanitize_image_key(image_key)?;
    let erofs_path = store.images_dir().join(format!("{safe_key}.erofs"));
    let manifest_path = store.images_dir().join(format!("{safe_key}.manifest.json"));
    if !erofs_path.exists() || !manifest_path.exists() {
        return Ok(None);
    }
    let manifest_raw = fs::read(&manifest_path)?;
    let manifest: ComposefsManifest = serde_json::from_slice(&manifest_raw)?;
    let erofs_size_bytes = fs::metadata(&erofs_path)?.len();
    Ok(Some(ComposefsImage {
        image_key: safe_key,
        erofs_path,
        manifest_path,
        objects_dir: store.objects_dir().to_path_buf(),
        manifest,
        erofs_size_bytes,
    }))
}

/// Verifies the EROFS binary integrity, manifest SHA-256, and every referenced backing object.
pub fn verify_composefs_image(
    image: &ComposefsImage,
    store: &ObjectStore,
) -> Result<(), ComposefsError> {
    image.manifest.verify_entries_digest()?;

    let erofs_bytes = fs::read(&image.erofs_path)?;
    validate_erofs_image(&erofs_bytes)?;
    let mut hasher = Sha256::new();
    hasher.update(&erofs_bytes);
    let actual_erofs_sha = encode_hex(&hasher.finalize());
    if actual_erofs_sha != image.manifest.erofs_sha256 {
        return Err(ComposefsError::ManifestIntegrity {
            expected: image.manifest.erofs_sha256.clone(),
            actual: actual_erofs_sha,
        });
    }

    let mut checked: BTreeSet<&str> = BTreeSet::new();
    for entry in &image.manifest.entries {
        if entry.kind == ManifestEntryKind::RegularFile
            && let Some(ref digest) = entry.sha256
            && checked.insert(digest.as_str())
            && !store.verify_object(digest)?
        {
            return Err(ComposefsError::ObjectCorrupted {
                digest: digest.clone(),
            });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_rootfs_sorted(
    rootfs_root: &Path,
    rel: &Path,
    store: &ObjectStore,
    entries: &mut Vec<ManifestEntry>,
    total_files: &mut usize,
    deduplicated_files: &mut usize,
    deduplicated_bytes: &mut u64,
    fsverity_verified_files: &mut usize,
) -> Result<(), ComposefsError> {
    let dir_path = if rel.as_os_str().is_empty() {
        rootfs_root.to_path_buf()
    } else {
        rootfs_root.join(rel)
    };
    let mut children: Vec<_> = fs::read_dir(&dir_path)?.collect::<io::Result<Vec<_>>>()?;
    children.sort_by_key(|e| e.file_name());

    for child in children {
        let name = child.file_name();
        let name_str = name.to_string_lossy();
        // Skip internal unpack marker files; preserve .tachyk_image_config.json.
        if name_str == ".tachyk_unpacked" {
            continue;
        }
        let child_rel = if rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel.join(&name)
        };
        let posix_rel = child_rel.to_string_lossy().replace('\\', "/");
        let full_path = child.path();
        let meta = fs::symlink_metadata(&full_path)?;
        let (mode, uid, gid) = extract_unix_meta(&meta);
        let ft = meta.file_type();

        if ft.is_dir() {
            entries.push(ManifestEntry {
                path: posix_rel,
                kind: ManifestEntryKind::Directory,
                mode: mode & 0o7777,
                uid,
                gid,
                size: 0,
                sha256: None,
                fsverity_digest: None,
                object_rel_path: None,
                symlink_target: None,
                fsverity_kernel_verified: false,
            });
            walk_rootfs_sorted(
                rootfs_root,
                &child_rel,
                store,
                entries,
                total_files,
                deduplicated_files,
                deduplicated_bytes,
                fsverity_verified_files,
            )?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&full_path)?.to_string_lossy().into_owned();
            entries.push(ManifestEntry {
                path: posix_rel,
                kind: ManifestEntryKind::Symlink,
                mode: mode & 0o7777,
                uid,
                gid,
                size: target.len() as u64,
                sha256: None,
                fsverity_digest: None,
                object_rel_path: None,
                symlink_target: Some(target),
                fsverity_kernel_verified: false,
            });
        } else if ft.is_file() {
            let ingested = store.ingest_file(&full_path)?;
            *total_files += 1;
            if ingested.deduplicated {
                *deduplicated_files += 1;
                *deduplicated_bytes = deduplicated_bytes.saturating_add(ingested.size_bytes);
            }
            if ingested.fsverity_enabled {
                *fsverity_verified_files += 1;
            }
            entries.push(ManifestEntry {
                path: posix_rel,
                kind: ManifestEntryKind::RegularFile,
                mode: mode & 0o7777,
                uid,
                gid,
                size: ingested.size_bytes,
                sha256: Some(ingested.sha256_hex),
                fsverity_digest: Some(ingested.fsverity_digest_hex),
                object_rel_path: Some(ingested.relative_path),
                symlink_target: None,
                fsverity_kernel_verified: ingested.fsverity_enabled,
            });
        }
    }
    Ok(())
}

fn atomic_write_file(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dest.with_extension(format!("tmp-{}-{seq}", std::process::id()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dest)
}

#[cfg(unix)]
fn extract_unix_meta(meta: &fs::Metadata) -> (u32, u32, u32) {
    use std::os::unix::fs::MetadataExt;
    (meta.mode(), meta.uid(), meta.gid())
}

#[cfg(not(unix))]
fn extract_unix_meta(_meta: &fs::Metadata) -> (u32, u32, u32) {
    (0o755, 0, 0)
}

// ---------------------------------------------------------------------------
// Composefs Mount Driver with Automatic Fallback to overlayfs
// ---------------------------------------------------------------------------

/// Formats the Linux `composefs` overlay mount options:
/// `lowerdir=<erofs_mount>::<objects_dir>,upperdir=<upper>,workdir=<work>,metacopy=on,redirect_dir=on[,verity=on]`.
pub fn build_composefs_overlay_options(
    erofs_mount: &Path,
    objects_dir: &Path,
    upperdir: &Path,
    workdir: &Path,
    verity: bool,
) -> String {
    let base = format!(
        "lowerdir={}::{},upperdir={},workdir={},metacopy=on,redirect_dir=on",
        erofs_mount.display(),
        objects_dir.display(),
        upperdir.display(),
        workdir.display(),
    );
    if verity {
        format!("{base},verity=on")
    } else {
        base
    }
}

/// Locates or builds the `ComposefsImage` corresponding to an unpacked `lowerdir`
/// inside an `oci-cache` directory, if applicable.
pub fn ensure_composefs_image_for_rootfs(lowerdir: &Path) -> Option<(ObjectStore, ComposefsImage)> {
    let parent = lowerdir.parent()?;
    let image_key = lowerdir.file_name()?.to_str()?;
    // Only auto-index image directories (avoid indexing internal dot-directories).
    if image_key.starts_with('.') || image_key == COMPOSEFS_DIR_NAME {
        return None;
    }
    let store = ObjectStore::open(parent.join(COMPOSEFS_DIR_NAME)).ok()?;
    if let Ok(Some(existing)) = load_composefs_image(&store, image_key) {
        return Some((store, existing));
    }
    let built = build_composefs_image(lowerdir, &store, image_key).ok()?;
    Some((store, built))
}

/// Attempts to mount a per-pod `composefs` rootfs (read-only EROFS metadata image +
/// `overlayfs` data-only backing object store + per-pod writable upperdir).
///
/// Returns `Ok(Some(OverlayRootfs))` if the `composefs` mount succeeded, or `Ok(None)`
/// when the host lacks kernel support or privileges (so the caller falls back cleanly
/// to `prepare_overlay_rootfs`).
pub fn try_prepare_composefs_rootfs(
    lowerdir: &Path,
    pod_workdir: &Path,
    mode: ImageStoreMode,
) -> io::Result<Option<crate::runtime::OverlayRootfs>> {
    if mode == ImageStoreMode::Overlayfs {
        return Ok(None);
    }

    let Some((store, image)) = ensure_composefs_image_for_rootfs(lowerdir) else {
        if mode == ImageStoreMode::Composefs {
            record_composefs_mount(false);
        }
        return Ok(None);
    };

    let caps = probe_composefs_capabilities(Some(store.objects_dir()));
    if !caps.composefs_mount_ready {
        record_composefs_mount(false);
        return Ok(None);
    }

    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;

        let cfs_root = pod_workdir.join("composefs");
        let erofs_ro = cfs_root.join("erofs-ro");
        let upper = cfs_root.join("upper");
        let work = cfs_root.join("work");
        let merged = cfs_root.join("merged");
        fs::create_dir_all(&erofs_ro)?;
        fs::create_dir_all(&upper)?;
        fs::create_dir_all(&work)?;
        fs::create_dir_all(&merged)?;
        for dir in [&cfs_root, &erofs_ro, &upper, &work, &merged] {
            crate::runtime::set_agent_traversable_dir(dir)?;
        }

        // Attempt read-only EROFS mount via loop device or direct erofs mount.
        let erofs_mounted = try_mount_erofs_readonly(&image.erofs_path, &erofs_ro);
        if !erofs_mounted {
            record_composefs_mount(false);
            return Ok(None);
        }

        let mut candidates = Vec::with_capacity(2);
        if caps.overlayfs_verity && caps.fsverity_supported {
            candidates.push(build_composefs_overlay_options(
                &erofs_ro,
                &image.objects_dir,
                &upper,
                &work,
                true,
            ));
        }
        candidates.push(build_composefs_overlay_options(
            &erofs_ro,
            &image.objects_dir,
            &upper,
            &work,
            false,
        ));

        if let (Ok(c_src), Ok(c_tgt), Ok(c_fs)) = (
            CString::new("overlay"),
            CString::new(merged.to_string_lossy().as_bytes()),
            CString::new("overlay"),
        ) {
            for opts in candidates {
                if let Ok(c_opts) = CString::new(opts.as_bytes()) {
                    let rc = unsafe {
                        libc::mount(
                            c_src.as_ptr(),
                            c_tgt.as_ptr(),
                            c_fs.as_ptr(),
                            0,
                            c_opts.as_ptr().cast(),
                        )
                    };
                    if rc == 0 {
                        record_composefs_mount(true);
                        return Ok(Some(crate::runtime::OverlayRootfs {
                            root_path: merged,
                            mounted_overlay: true,
                        }));
                    }
                }
            }
        }

        // Clean up the EROFS mount before falling back to overlayfs.
        unmount_path_detached(&erofs_ro);
        record_composefs_mount(false);
        Ok(None)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pod_workdir, store, image);
        record_composefs_mount(false);
        Ok(None)
    }
}

/// Unmounts any sibling `erofs-ro` mount associated with a `composefs` merged rootfs.
pub fn cleanup_composefs_erofs_mount(merged: &Path) {
    #[cfg(target_os = "linux")]
    {
        if let Some(parent) = merged.parent() {
            let erofs_ro = parent.join("erofs-ro");
            if erofs_ro.exists() {
                unmount_path_detached(&erofs_ro);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = merged;
}

#[cfg(target_os = "linux")]
fn try_mount_erofs_readonly(erofs_file: &Path, mountpoint: &Path) -> bool {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    // Linux loop device ioctls (`linux/loop.h`).
    const LOOP_CTL_GET_FREE: libc::c_ulong = 0x4C82;
    const LOOP_SET_FD: libc::c_ulong = 0x4C00;
    const LOOP_CLR_FD: libc::c_ulong = 0x4C01;
    const LOOP_SET_STATUS64: libc::c_ulong = 0x4C04;
    const LO_FLAGS_READ_ONLY: u32 = 1;
    const LO_FLAGS_AUTOCLEAR: u32 = 4;

    #[repr(C)]
    struct LoopInfo64 {
        lo_device: u64,
        lo_inode: u64,
        lo_rdevice: u64,
        lo_offset: u64,
        lo_sizelimit: u64,
        lo_number: u32,
        lo_encrypt_type: u32,
        lo_encrypt_key_size: u32,
        lo_flags: u32,
        lo_file_name: [u8; 64],
        lo_crypt_name: [u8; 64],
        lo_encrypt_key: [u8; 32],
        lo_init: [u64; 2],
    }

    let Ok(ctrl) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/loop-control")
    else {
        return false;
    };
    let loop_num = unsafe { libc::ioctl(ctrl.as_raw_fd(), LOOP_CTL_GET_FREE as _) };
    if loop_num < 0 {
        return false;
    }
    let loop_dev_path = format!("/dev/loop{loop_num}");
    let Ok(loop_dev) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&loop_dev_path)
    else {
        return false;
    };
    let Ok(backing) = File::open(erofs_file) else {
        return false;
    };
    if unsafe {
        libc::ioctl(
            loop_dev.as_raw_fd(),
            LOOP_SET_FD as _,
            backing.as_raw_fd() as libc::c_ulong,
        )
    } < 0
    {
        return false;
    }

    let mut info: LoopInfo64 = unsafe { std::mem::zeroed() };
    info.lo_flags = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR;
    let _ = unsafe {
        libc::ioctl(
            loop_dev.as_raw_fd(),
            LOOP_SET_STATUS64 as _,
            &info as *const LoopInfo64,
        )
    };

    let mounted = match (
        CString::new(loop_dev_path.as_bytes()),
        CString::new(mountpoint.to_string_lossy().as_bytes()),
        CString::new("erofs"),
    ) {
        (Ok(c_src), Ok(c_tgt), Ok(c_fs)) => {
            let rc = unsafe {
                libc::mount(
                    c_src.as_ptr(),
                    c_tgt.as_ptr(),
                    c_fs.as_ptr(),
                    libc::MS_RDONLY,
                    std::ptr::null(),
                )
            };
            rc == 0
        }
        _ => false,
    };

    if !mounted {
        unsafe {
            let _ = libc::ioctl(loop_dev.as_raw_fd(), LOOP_CLR_FD as _, 0 as libc::c_ulong);
        }
    }
    mounted
}

#[cfg(target_os = "linux")]
fn unmount_path_detached(path: &Path) {
    use std::ffi::CString;
    if let Ok(c_tgt) = CString::new(path.to_string_lossy().as_bytes()) {
        unsafe {
            let _ = libc::umount2(c_tgt.as_ptr(), libc::MNT_DETACH);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn image_store_mode_parsing() {
        assert_eq!(ImageStoreMode::parse("auto").unwrap(), ImageStoreMode::Auto);
        assert_eq!(
            ImageStoreMode::parse("composefs").unwrap(),
            ImageStoreMode::Composefs
        );
        assert_eq!(
            ImageStoreMode::parse("EROFS").unwrap(),
            ImageStoreMode::Composefs
        );
        assert_eq!(
            ImageStoreMode::parse("overlayfs").unwrap(),
            ImageStoreMode::Overlayfs
        );
        assert!(ImageStoreMode::parse("invalid-driver").is_err());
    }

    #[test]
    fn userspace_fsverity_digest_is_deterministic_and_handles_empty_and_multiblock() {
        let empty = compute_fsverity_digest_userspace(b"", FS_VERITY_BLOCK_SIZE);
        let empty2 = compute_fsverity_digest_userspace(b"", FS_VERITY_BLOCK_SIZE);
        assert_eq!(empty, empty2);

        let small = compute_fsverity_digest_userspace(b"hello composefs", FS_VERITY_BLOCK_SIZE);
        assert_ne!(empty, small);

        // Multi-block payload (> 4 KiB) exercises Merkle tree parent hashing.
        let large_a = vec![0xABu8; 4096 * 5 + 17];
        let mut large_b = large_a.clone();
        large_b[4096 * 3 + 7] ^= 0x01;
        let digest_a = compute_fsverity_digest_userspace(&large_a, FS_VERITY_BLOCK_SIZE);
        let digest_b = compute_fsverity_digest_userspace(&large_b, FS_VERITY_BLOCK_SIZE);
        assert_ne!(digest_a, digest_b);
    }

    #[test]
    fn object_store_deduplicates_identical_content_and_verifies_integrity() {
        let tmp = TempDir::new().unwrap();
        let store = ObjectStore::open(tmp.path().join("composefs")).unwrap();

        let payload = b"shared libc binary payload across multiple container images";
        let first = store.ingest_bytes(payload).unwrap();
        assert!(!first.deduplicated);
        assert_eq!(first.size_bytes, payload.len() as u64);
        assert_eq!(first.sha256_hex.len(), 64);
        assert!(first.object_path.exists());
        assert!(store.verify_object(&first.sha256_hex).unwrap());

        let second = store.ingest_bytes(payload).unwrap();
        assert!(second.deduplicated);
        assert_eq!(second.sha256_hex, first.sha256_hex);
        assert_eq!(second.relative_path, first.relative_path);
        assert_eq!(second.fsverity_digest_hex, first.fsverity_digest_hex);
        assert_eq!(store.object_count().unwrap(), 1);
    }

    #[test]
    fn erofs_builder_produces_valid_image_and_detects_tampering() {
        let tmp = TempDir::new().unwrap();
        let rootfs = tmp.path().join("img-a");
        fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        fs::write(rootfs.join("usr/bin/app"), b"#!/bin/sh\necho ok\n").unwrap();
        fs::write(rootfs.join("etc/hosts"), b"127.0.0.1 localhost\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("usr/bin", rootfs.join("bin")).unwrap();

        let store = ObjectStore::open(tmp.path().join("composefs")).unwrap();
        let built = build_composefs_image(&rootfs, &store, "alpine_3.20").unwrap();
        assert!(built.erofs_path.exists());
        assert!(built.manifest_path.exists());
        assert_eq!(built.manifest.total_files, 2);

        let erofs_bytes = fs::read(&built.erofs_path).unwrap();
        let hdr = validate_erofs_image(&erofs_bytes).unwrap();
        assert_eq!(hdr.magic, EROFS_SUPER_MAGIC_V1);
        assert_eq!(hdr.block_size, EROFS_BLOCK_SIZE);
        assert!(hdr.root_entries.contains(&".".to_string()));
        assert!(hdr.root_entries.contains(&"..".to_string()));
        assert!(hdr.root_entries.contains(&"etc".to_string()));
        assert!(hdr.root_entries.contains(&"usr".to_string()));

        // Verify intact image passes full integrity check.
        verify_composefs_image(&built, &store).unwrap();

        // Tamper with EROFS superblock magic and confirm rejection.
        let mut bad = erofs_bytes.clone();
        bad[EROFS_SUPER_OFFSET] ^= 0xFF;
        assert!(matches!(
            validate_erofs_image(&bad),
            Err(ComposefsError::InvalidErofs(_))
        ));
    }

    #[test]
    fn composefs_overlay_options_format_matches_linux_spec() {
        let opts = build_composefs_overlay_options(
            Path::new("/pod/composefs/erofs-ro"),
            Path::new("/cache/composefs/objects"),
            Path::new("/pod/composefs/upper"),
            Path::new("/pod/composefs/work"),
            true,
        );
        assert_eq!(
            opts,
            "lowerdir=/pod/composefs/erofs-ro::/cache/composefs/objects,upperdir=/pod/composefs/upper,workdir=/pod/composefs/work,metacopy=on,redirect_dir=on,verity=on"
        );
    }
}
