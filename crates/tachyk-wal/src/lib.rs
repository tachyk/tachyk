pub mod backend;
pub mod format;
pub mod kms;
pub mod pitr;
pub mod replay;
pub mod secret_memory;
pub mod vault_kms;

pub use kms::{KmsError, KmsProvider, LocalKekProvider, WrappedDek, ZeroizingKey};
pub use vault_kms::{VaultTransitConfig, VaultTransitKms, kms_from_env, kms_from_lookup};

pub use backend::{WalBackendKind, WalKernelCaps};

use crossbeam_channel::{Receiver, Sender, TryRecvError};
use format::{
    FormatError, SnapshotData, SnapshotEntry, WalOp, WalRecord, WalSegmentCrypto,
    decode_snapshot_with_kms, decode_wal_frames_with_kms, encode_encrypted_snapshot,
    encode_encrypted_wal_frame, encode_snapshot, encode_wal_frame, encode_wal_header,
};
use parking_lot::{Condvar, Mutex};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use thiserror::Error;
use tokio::sync::watch;

pub use format::{SnapshotData as WalSnapshotData, SnapshotEntry as WalSnapshotEntry};

pub const WAL_FILENAME: &str = "wal.log";
pub const SNAPSHOT_FILENAME: &str = "snapshot.bin";

#[derive(Debug, Clone)]
pub struct WalConfig {
    /// Maximum encoded bytes grouped into a single write + fdatasync batch.
    pub max_batch_bytes: usize,
    /// Whether to call `fdatasync` after each group-commit batch.
    /// Must remain `true` for zero-data-loss durability guarantees.
    pub sync_on_commit: bool,
    /// Pre-zeroed fixed-size segment chunk in bytes (0 disables pre-zeroing).
    pub prealloc_chunk_bytes: u64,
    /// Enable Linux `io_uring` WAL backend when supported by the kernel.
    pub enable_io_uring: bool,
    /// Opt-in IORING_SETUP_SQPOLL (recommended only on >=16-core bare metal; steals 1 vCPU while active).
    pub enable_sqpoll: bool,
    /// Prefer `IORING_SETUP_SQPOLL` when permitted (gracefully falls back to standard `io_uring`).
    pub prefer_sqpoll: bool,
    /// Best-effort CPU core pinning for the dedicated WAL writer thread.
    pub pin_writer_core: bool,
    /// Register a page-aligned fixed I/O buffer for Linux `io_uring` `WriteFixed`.
    pub enable_fixed_buffers: bool,
    /// Enable sector-aligned `O_DIRECT` WAL writes on Linux (falls back cleanly when unsupported).
    pub enable_direct_io: bool,
    /// Enable `IORING_SETUP_DEFER_TASKRUN` (+ `SINGLE_ISSUER`/`COOP_TASKRUN`) on Linux `io_uring`.
    pub enable_defer_taskrun: bool,
    /// Auto-probe and use Linux 6.14+ `RWF_DONTCACHE` on buffered WAL appends.
    pub enable_rwf_dontcache: bool,
    /// Auto-probe Linux 6.11+ `STATX_WRITE_ATOMIC` and use `RWF_ATOMIC` on eligible direct writes.
    pub enable_rwf_atomic: bool,
    /// Optional KMS provider enabling AES-256-GCM envelope encryption for WAL frames and snapshots.
    /// In-memory reads remain unencrypted; encryption runs strictly on the background WAL writer thread.
    pub kms: Option<Arc<dyn KmsProvider>>,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            max_batch_bytes: 512 * 1024,
            sync_on_commit: true,
            prealloc_chunk_bytes: backend::DEFAULT_PREALLOC_CHUNK_BYTES,
            enable_io_uring: false,
            enable_sqpoll: false,
            prefer_sqpoll: true,
            pin_writer_core: false,
            enable_fixed_buffers: true,
            enable_direct_io: false,
            enable_defer_taskrun: true,
            enable_rwf_dontcache: true,
            enable_rwf_atomic: true,
            kms: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalRuntimeInfo {
    pub backend: WalBackendKind,
    pub fallocate_prealloc: bool,
    pub pinned_core: Option<usize>,
    pub fixed_buffers: bool,
    pub direct_io: bool,
    pub rwf_dsync: bool,
    pub kernel_caps: WalKernelCaps,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurabilityToken {
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryStats {
    pub snapshot_rev: u64,
    pub snapshot_entries: usize,
    pub replayed_wal_entries: usize,
    pub truncated_tail_bytes: u64,
    pub recovered_max_rev: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotStats {
    pub snapshot_rev: u64,
    pub entry_count: usize,
    pub snapshot_bytes: u64,
    pub wal_bytes_after: u64,
}

#[derive(Debug, Clone)]
pub struct RecoveredState {
    pub snapshot: Option<SnapshotData>,
    pub wal_records: Vec<WalRecord>,
    pub stats: RecoveryStats,
}

#[derive(Debug, Error)]
pub enum WalError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("WAL format error: {0}")]
    Format(#[from] FormatError),
    #[error("background WAL writer is closed")]
    WriterClosed,
    #[error("background WAL writer failed: {0}")]
    WriterFailed(String),
}

struct PendingSnapshot {
    snapshot_rev: u64,
    entries: Vec<SnapshotEntry>,
    reply: Sender<Result<SnapshotStats, String>>,
}

enum WriterCommand {
    Append(WalRecord),
    Flush(Sender<Result<u64, String>>),
    Snapshot {
        snapshot_rev: u64,
        entries: Vec<SnapshotEntry>,
        reply: Sender<Result<SnapshotStats, String>>,
    },
    Shutdown,
}

#[repr(align(64))]
struct CacheAlignedAtomicU64(AtomicU64);

struct SharedState {
    durable_rev: CacheAlignedAtomicU64,
    wal_bytes: CacheAlignedAtomicU64,
    snapshot_rev: CacheAlignedAtomicU64,
    closed: AtomicBool,
    cond_lock: Mutex<u64>,
    condvar: Condvar,
    watch_tx: watch::Sender<u64>,
}

impl SharedState {
    fn new(initial_durable_rev: u64, initial_wal_bytes: u64, initial_snapshot_rev: u64) -> Self {
        let (watch_tx, _) = watch::channel(initial_durable_rev);
        Self {
            durable_rev: CacheAlignedAtomicU64(AtomicU64::new(initial_durable_rev)),
            wal_bytes: CacheAlignedAtomicU64(AtomicU64::new(initial_wal_bytes)),
            snapshot_rev: CacheAlignedAtomicU64(AtomicU64::new(initial_snapshot_rev)),
            closed: AtomicBool::new(false),
            cond_lock: Mutex::new(initial_durable_rev),
            condvar: Condvar::new(),
            watch_tx,
        }
    }

    fn publish_durable(&self, rev: u64) {
        let prev = self.durable_rev.0.fetch_max(rev, Ordering::Release);
        let new_val = prev.max(rev);
        {
            let mut guard = self.cond_lock.lock();
            if new_val > *guard {
                *guard = new_val;
            }
            self.condvar.notify_all();
        }
        let _ = self.watch_tx.send_replace(new_val);
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        let _guard = self.cond_lock.lock();
        self.condvar.notify_all();
    }
}

/// Asynchronous, CRC32-framed Write-Ahead Log with group commit and atomic snapshots.
///
/// The hot-path `append()` never performs disk I/O; it enqueues into a lock-free channel
/// drained by a dedicated background writer thread.
pub struct Wal {
    dir: PathBuf,
    tx: Sender<WriterCommand>,
    shared: Arc<SharedState>,
    recovery_stats: RecoveryStats,
    runtime_info: WalRuntimeInfo,
    writer_handle: Mutex<Option<JoinHandle<()>>>,
}

impl Wal {
    /// Opens or creates a WAL directory, replays any existing snapshot + valid WAL frames,
    /// truncates any torn tail left by an abrupt crash, and starts the background writer.
    pub fn open(
        dir: impl AsRef<Path>,
        config: WalConfig,
    ) -> Result<(Self, RecoveredState), WalError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        // Clean up any stale temporary files left by an interrupted snapshot/compaction crash.
        for stale in ["snapshot.tmp", "wal.tmp"] {
            let p = dir.join(stale);
            if p.exists() {
                let _ = fs::remove_file(&p);
            }
        }

        let kms_ref = config.kms.as_deref();
        let snapshot_path = dir.join(SNAPSHOT_FILENAME);
        let snapshot = if snapshot_path.exists() {
            let file = File::open(&snapshot_path)?;
            Some(decode_snapshot_with_kms(file, kms_ref)?)
        } else {
            None
        };

        let snapshot_rev = snapshot.as_ref().map_or(0, |s| s.snapshot_rev);
        let snapshot_entries = snapshot.as_ref().map_or(0, |s| s.entries.len());

        let wal_path = dir.join(WAL_FILENAME);
        let (wal_records, valid_offset, truncated_tail_bytes, file, segment_crypto) =
            if wal_path.exists() {
                let bytes = fs::read(&wal_path)?;
                let (records, valid_offset, truncated, seg_crypto) =
                    decode_wal_frames_with_kms(&bytes, kms_ref)?;

                let mut file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&wal_path)?;

                if valid_offset == 0 {
                    // Empty or corrupt header-only file: initialize fresh header
                    file.set_len(0)?;
                    file.seek(SeekFrom::Start(0))?;
                    let (hdr, new_crypto) = init_wal_header(kms_ref)?;
                    file.write_all(&hdr)?;
                    file.sync_all()?;
                    (records, hdr.len() as u64, truncated, file, new_crypto)
                } else {
                    if truncated > 0 {
                        file.set_len(valid_offset)?;
                        file.sync_all()?;
                    }
                    file.seek(SeekFrom::Start(valid_offset))?;
                    (records, valid_offset, truncated, file, seg_crypto)
                }
            } else {
                let mut file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&wal_path)?;
                let (hdr, new_crypto) = init_wal_header(kms_ref)?;
                file.write_all(&hdr)?;
                file.sync_all()?;
                sync_dir(&dir)?;
                (Vec::new(), hdr.len() as u64, 0, file, new_crypto)
            };

        let mut recovered_max_rev = snapshot_rev;
        for rec in &wal_records {
            if rec.revision > recovered_max_rev {
                recovered_max_rev = rec.revision;
            }
        }

        let recovery_stats = RecoveryStats {
            snapshot_rev,
            snapshot_entries,
            replayed_wal_entries: wal_records.len(),
            truncated_tail_bytes,
            recovered_max_rev,
        };

        let shared = Arc::new(SharedState::new(
            recovered_max_rev,
            valid_offset,
            snapshot_rev,
        ));
        let (tx, rx) = crossbeam_channel::unbounded::<WriterCommand>();

        let mut allocated_len = file.metadata()?.len();
        let mut fallocate_prealloc = false;
        if config.prealloc_chunk_bytes > 0
            && allocated_len < valid_offset + config.prealloc_chunk_bytes / 4
        {
            let extend_by = config.prealloc_chunk_bytes;
            if backend::prezero_extend(&file, allocated_len, extend_by).is_ok() {
                allocated_len += extend_by;
                fallocate_prealloc = true;
            }
        } else if config.prealloc_chunk_bytes > 0 && allocated_len > valid_offset {
            fallocate_prealloc = true;
        }

        type WriterInitInfo = (
            Option<usize>,
            WalBackendKind,
            bool,
            bool,
            bool,
            WalKernelCaps,
        );
        let (info_tx, info_rx) = crossbeam_channel::bounded::<WriterInitInfo>(1);
        let encrypted = config.kms.is_some() || segment_crypto.is_some();
        let writer_shared = Arc::clone(&shared);
        let writer_dir = dir.clone();
        let writer_wal_path = wal_path.clone();
        let writer_handle = thread::Builder::new()
            .name("tachyk-wal-writer".to_string())
            .spawn(move || {
                let pinned = backend::tune_wal_writer_thread(config.pin_writer_core);
                // Probe and build the io_uring backend on the dedicated writer thread so
                // IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN binds to this thread.
                let io_backend = backend::WalIoBackend::probe_with_kernel_options(
                    config.enable_io_uring,
                    config.enable_sqpoll && config.prefer_sqpoll,
                    config.enable_fixed_buffers,
                    config.enable_direct_io,
                    config.enable_defer_taskrun,
                    config.enable_rwf_dontcache,
                    config.enable_rwf_atomic,
                    &writer_wal_path,
                    &file,
                    valid_offset,
                );
                let _ = info_tx.send((
                    pinned,
                    io_backend.kind(),
                    io_backend.has_fixed_buffers(),
                    io_backend.has_direct_io(),
                    io_backend.has_rwf_dsync(),
                    io_backend.kernel_caps(),
                ));
                run_writer_loop(
                    writer_dir,
                    file,
                    valid_offset,
                    allocated_len,
                    recovered_max_rev,
                    config,
                    segment_crypto,
                    io_backend,
                    rx,
                    writer_shared,
                );
            })?;

        let (pinned_core, backend_kind, fixed_buffers, direct_io, rwf_dsync, kernel_caps) =
            info_rx.recv().unwrap_or((
                None,
                WalBackendKind::PwriteFdatasync,
                false,
                false,
                false,
                WalKernelCaps::default(),
            ));
        let runtime_info = WalRuntimeInfo {
            backend: backend_kind,
            fallocate_prealloc,
            pinned_core,
            fixed_buffers,
            direct_io,
            rwf_dsync,
            kernel_caps,
            encrypted,
        };

        let wal = Self {
            dir,
            tx,
            shared,
            recovery_stats,
            runtime_info,
            writer_handle: Mutex::new(Some(writer_handle)),
        };

        let recovered = RecoveredState {
            snapshot,
            wal_records,
            stats: recovery_stats,
        };

        Ok((wal, recovered))
    }

    /// Non-blocking hot-path append. Never performs disk I/O on the caller thread.
    #[inline]
    pub fn append(&self, record: WalRecord) -> Result<DurabilityToken, WalError> {
        let rev = record.revision;
        self.tx
            .send(WriterCommand::Append(record))
            .map_err(|_| WalError::WriterClosed)?;
        Ok(DurabilityToken { revision: rev })
    }

    /// Convenience helper for Put records.
    #[inline]
    pub fn append_put(
        &self,
        revision: u64,
        key: bytes::Bytes,
        value: bytes::Bytes,
    ) -> Result<DurabilityToken, WalError> {
        self.append(WalRecord {
            op: WalOp::Put,
            revision,
            key,
            value,
        })
    }

    /// Convenience helper for Delete records.
    #[inline]
    pub fn append_delete(
        &self,
        revision: u64,
        key: bytes::Bytes,
    ) -> Result<DurabilityToken, WalError> {
        self.append(WalRecord {
            op: WalOp::Delete,
            revision,
            key,
            value: bytes::Bytes::new(),
        })
    }

    /// Highest revision guaranteed to be synced to disk.
    #[inline]
    pub fn durable_revision(&self) -> u64 {
        self.shared.durable_rev.0.load(Ordering::Acquire)
    }

    /// Current WAL file size in bytes.
    #[inline]
    pub fn wal_bytes(&self) -> u64 {
        self.shared.wal_bytes.0.load(Ordering::Relaxed)
    }

    /// Revision of the most recent persisted snapshot.
    #[inline]
    pub fn snapshot_revision(&self) -> u64 {
        self.shared.snapshot_rev.0.load(Ordering::Relaxed)
    }

    /// Statistics captured when this WAL directory was opened/recovered.
    #[inline]
    pub fn recovery_stats(&self) -> RecoveryStats {
        self.recovery_stats
    }

    /// Active WAL I/O backend and OS optimization capabilities.
    #[inline]
    pub fn runtime_info(&self) -> WalRuntimeInfo {
        self.runtime_info
    }

    /// Path to the WAL directory.
    #[inline]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Blocks the calling thread until `revision` is fsynced on disk.
    pub fn wait_durable_blocking(&self, revision: u64) -> Result<(), WalError> {
        if revision == 0 || self.durable_revision() >= revision {
            return Ok(());
        }
        let mut guard = self.shared.cond_lock.lock();
        while *guard < revision {
            if self.shared.closed.load(Ordering::Acquire) {
                if self.durable_revision() >= revision {
                    return Ok(());
                }
                return Err(WalError::WriterClosed);
            }
            self.shared.condvar.wait(&mut guard);
        }
        Ok(())
    }

    /// Asynchronously waits until `revision` is fsynced on disk.
    pub async fn wait_durable(&self, revision: u64) -> Result<(), WalError> {
        if revision == 0 || self.durable_revision() >= revision {
            return Ok(());
        }
        let mut rx = self.shared.watch_tx.subscribe();
        loop {
            if *rx.borrow_and_update() >= revision {
                return Ok(());
            }
            if rx.changed().await.is_err() {
                if self.durable_revision() >= revision {
                    return Ok(());
                }
                return Err(WalError::WriterClosed);
            }
        }
    }

    /// Forces all previously enqueued WAL records to be written and synced,
    /// returning the latest durable revision.
    pub fn flush(&self) -> Result<u64, WalError> {
        let (reply_tx, reply_rx) = crossbeam_channel::bounded(1);
        self.tx
            .send(WriterCommand::Flush(reply_tx))
            .map_err(|_| WalError::WriterClosed)?;
        match reply_rx.recv() {
            Ok(Ok(rev)) => Ok(rev),
            Ok(Err(msg)) => Err(WalError::WriterFailed(msg)),
            Err(_) => Err(WalError::WriterClosed),
        }
    }

    /// Atomically persists a snapshot at `snapshot_rev` and compacts the WAL file.
    pub fn write_snapshot(
        &self,
        snapshot_rev: u64,
        entries: Vec<SnapshotEntry>,
    ) -> Result<SnapshotStats, WalError> {
        let (reply_tx, reply_rx) = crossbeam_channel::bounded(1);
        self.tx
            .send(WriterCommand::Snapshot {
                snapshot_rev,
                entries,
                reply: reply_tx,
            })
            .map_err(|_| WalError::WriterClosed)?;
        match reply_rx.recv() {
            Ok(Ok(stats)) => Ok(stats),
            Ok(Err(msg)) => Err(WalError::WriterFailed(msg)),
            Err(_) => Err(WalError::WriterClosed),
        }
    }
}

impl Drop for Wal {
    fn drop(&mut self) {
        let _ = self.tx.send(WriterCommand::Shutdown);
        if let Some(handle) = self.writer_handle.lock().take() {
            let _ = handle.join();
        }
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let dir_file = File::open(dir)?;
    dir_file.sync_all()
}

#[allow(clippy::too_many_arguments)]
fn init_wal_header(
    kms: Option<&dyn KmsProvider>,
) -> Result<(Vec<u8>, Option<WalSegmentCrypto>), WalError> {
    if let Some(kms) = kms {
        let crypto = WalSegmentCrypto::new_segment(kms)?;
        let hdr = crypto.encode_header()?;
        Ok((hdr, Some(crypto)))
    } else {
        Ok((encode_wal_header().to_vec(), None))
    }
}

#[allow(clippy::too_many_arguments)]
fn run_writer_loop(
    dir: PathBuf,
    mut file: File,
    mut wal_bytes: u64,
    mut allocated_len: u64,
    mut durable_rev: u64,
    config: WalConfig,
    mut segment_crypto: Option<WalSegmentCrypto>,
    mut io_backend: backend::WalIoBackend,
    rx: Receiver<WriterCommand>,
    shared: Arc<SharedState>,
) {
    let mut encode_buf = Vec::with_capacity(config.max_batch_bytes.min(1024 * 1024));
    let mut batch_revs: Vec<u64> = Vec::with_capacity(256);
    let mut out_of_order_synced: BTreeSet<u64> = BTreeSet::new();
    let mut pending_flushes: Vec<Sender<Result<u64, String>>> = Vec::new();
    let mut pending_snapshot: Option<PendingSnapshot> = None;
    let mut shutting_down = false;

    loop {
        encode_buf.clear();
        batch_revs.clear();

        // Block until at least one command arrives.
        let first = match rx.recv() {
            Ok(cmd) => cmd,
            Err(_) => {
                shared.mark_closed();
                return;
            }
        };

        let handle_cmd = |cmd: WriterCommand,
                          buf: &mut Vec<u8>,
                          revs: &mut Vec<u64>,
                          flushes: &mut Vec<Sender<Result<u64, String>>>,
                          snap: &mut Option<PendingSnapshot>,
                          shutdown: &mut bool,
                          seg_crypto: &mut Option<WalSegmentCrypto>|
         -> bool {
            match cmd {
                WriterCommand::Append(rec) => {
                    revs.push(rec.revision);
                    if let Some(crypto) = seg_crypto.as_mut() {
                        let _ = encode_encrypted_wal_frame(&rec, crypto, buf);
                    } else {
                        let _ = encode_wal_frame(&rec, buf);
                    }
                    buf.len() < config.max_batch_bytes
                }
                WriterCommand::Flush(reply) => {
                    flushes.push(reply);
                    true
                }
                WriterCommand::Snapshot {
                    snapshot_rev,
                    entries,
                    reply,
                } => {
                    *snap = Some(PendingSnapshot {
                        snapshot_rev,
                        entries,
                        reply,
                    });
                    false
                }
                WriterCommand::Shutdown => {
                    *shutdown = true;
                    false
                }
            }
        };

        let mut keep_draining = handle_cmd(
            first,
            &mut encode_buf,
            &mut batch_revs,
            &mut pending_flushes,
            &mut pending_snapshot,
            &mut shutting_down,
            &mut segment_crypto,
        );

        // Adaptive group commit: drain all immediately queued commands into one batch.
        while keep_draining {
            match rx.try_recv() {
                Ok(cmd) => {
                    keep_draining = handle_cmd(
                        cmd,
                        &mut encode_buf,
                        &mut batch_revs,
                        &mut pending_flushes,
                        &mut pending_snapshot,
                        &mut shutting_down,
                        &mut segment_crypto,
                    );
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    shutting_down = true;
                    break;
                }
            }
        }

        // Write and sync the accumulated batch in a single I/O round trip (io_uring linked SQE or pwrite+fdatasync).
        if !encode_buf.is_empty() {
            let needed = wal_bytes + encode_buf.len() as u64;
            if config.prealloc_chunk_bytes > 0 && needed > allocated_len {
                let extend = config.prealloc_chunk_bytes.max(encode_buf.len() as u64);
                if backend::prezero_extend(&file, allocated_len, extend).is_ok() {
                    allocated_len += extend;
                }
            }
            let write_res =
                io_backend.write_and_sync(&file, wal_bytes, &encode_buf, config.sync_on_commit);

            match write_res {
                Ok(()) => {
                    wal_bytes += encode_buf.len() as u64;
                    shared.wal_bytes.0.store(wal_bytes, Ordering::Relaxed);
                    // Advance durable_rev only across contiguous synced revisions so out-of-order
                    // channel arrivals across concurrent shards never prematurely mark an unsynced
                    // lower revision as durable.
                    for rev in batch_revs.drain(..) {
                        if rev == durable_rev + 1 {
                            durable_rev = rev;
                            while out_of_order_synced.remove(&(durable_rev + 1)) {
                                durable_rev += 1;
                            }
                        } else if rev > durable_rev + 1 {
                            out_of_order_synced.insert(rev);
                        }
                    }
                    shared.publish_durable(durable_rev);
                }
                Err(err) => {
                    let msg = err.to_string();
                    for reply in pending_flushes.drain(..) {
                        let _ = reply.send(Err(msg.clone()));
                    }
                    if let Some(ps) = pending_snapshot.take() {
                        let _ = ps.reply.send(Err(msg));
                    }
                    shared.mark_closed();
                    return;
                }
            }
        }

        // Notify any flush waiters now that all preceding appends are durable.
        for reply in pending_flushes.drain(..) {
            let _ = reply.send(Ok(durable_rev));
        }

        // Handle snapshot + WAL compaction if requested.
        if let Some(PendingSnapshot {
            snapshot_rev,
            entries,
            reply,
        }) = pending_snapshot.take()
        {
            let snap_res =
                perform_snapshot_and_compact(&dir, snapshot_rev, &entries, config.kms.as_deref());
            match snap_res {
                Ok((new_file, new_crypto, stats)) => {
                    file = new_file;
                    segment_crypto = new_crypto;
                    wal_bytes = stats.wal_bytes_after;
                    allocated_len = wal_bytes;
                    if config.prealloc_chunk_bytes > 0
                        && backend::prezero_extend(
                            &file,
                            allocated_len,
                            config.prealloc_chunk_bytes,
                        )
                        .is_ok()
                    {
                        allocated_len += config.prealloc_chunk_bytes;
                    }
                    io_backend.on_wal_replaced(&dir.join(WAL_FILENAME), &file, wal_bytes);
                    shared.wal_bytes.0.store(wal_bytes, Ordering::Relaxed);
                    shared.snapshot_rev.0.store(snapshot_rev, Ordering::Relaxed);
                    if snapshot_rev > durable_rev {
                        durable_rev = snapshot_rev;
                        shared.publish_durable(durable_rev);
                    }
                    let _ = reply.send(Ok(stats));
                }
                Err(err) => {
                    let _ = reply.send(Err(err.to_string()));
                }
            }
        }

        if shutting_down {
            // Trim unused pre-allocated zero tail on graceful shutdown so closed WAL files are compact.
            if allocated_len > wal_bytes {
                let _ = file.set_len(wal_bytes);
                let _ = file.sync_all();
            }
            shared.mark_closed();
            return;
        }
    }
}

fn perform_snapshot_and_compact(
    dir: &Path,
    snapshot_rev: u64,
    entries: &[SnapshotEntry],
    kms: Option<&dyn KmsProvider>,
) -> Result<(File, Option<WalSegmentCrypto>, SnapshotStats), WalError> {
    let encoded = if let Some(kms) = kms {
        encode_encrypted_snapshot(snapshot_rev, entries, kms)?
    } else {
        encode_snapshot(snapshot_rev, entries)?
    };
    let snap_tmp = dir.join("snapshot.tmp");
    let snap_final = dir.join(SNAPSHOT_FILENAME);

    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&snap_tmp)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
    }
    fs::rename(&snap_tmp, &snap_final)?;
    sync_dir(dir)?;

    // Compact WAL: atomically replace wal.log with a fresh header-only file (and fresh DEK when encrypted).
    let (wal_hdr, new_crypto) = init_wal_header(kms)?;
    let wal_tmp = dir.join("wal.tmp");
    let wal_final = dir.join(WAL_FILENAME);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&wal_tmp)?;
        f.write_all(&wal_hdr)?;
        f.sync_all()?;
    }
    fs::rename(&wal_tmp, &wal_final)?;
    sync_dir(dir)?;

    let mut new_file = OpenOptions::new().read(true).write(true).open(&wal_final)?;
    new_file.seek(SeekFrom::End(0))?;

    let stats = SnapshotStats {
        snapshot_rev,
        entry_count: entries.len(),
        snapshot_bytes: encoded.len() as u64,
        wal_bytes_after: wal_hdr.len() as u64,
    };
    Ok((new_file, new_crypto, stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::WAL_HEADER_LEN;
    use bytes::Bytes;
    use tempfile::TempDir;

    #[test]
    fn wal_append_flush_and_reopen() {
        let dir = TempDir::new().unwrap();
        {
            let (wal, recovered) = Wal::open(dir.path(), WalConfig::default()).unwrap();
            assert_eq!(recovered.wal_records.len(), 0);
            for rev in 1..=50u64 {
                wal.append_put(
                    rev,
                    Bytes::from(format!("key/{rev}")),
                    Bytes::from(format!("val/{rev}")),
                )
                .unwrap();
            }
            let durable = wal.flush().unwrap();
            assert_eq!(durable, 50);
            assert_eq!(wal.durable_revision(), 50);
        }

        let (_wal, recovered) = Wal::open(dir.path(), WalConfig::default()).unwrap();
        assert_eq!(recovered.wal_records.len(), 50);
        assert_eq!(recovered.stats.truncated_tail_bytes, 0);
        assert_eq!(recovered.stats.recovered_max_rev, 50);
        assert_eq!(recovered.wal_records[0].key, Bytes::from_static(b"key/1"));
        assert_eq!(
            recovered.wal_records[49].value,
            Bytes::from_static(b"val/50")
        );
    }

    #[test]
    fn wal_recovers_cleanly_from_torn_tail_and_corrupted_crc() {
        let dir = TempDir::new().unwrap();
        {
            let (wal, _) = Wal::open(dir.path(), WalConfig::default()).unwrap();
            for rev in 1..=20u64 {
                wal.append_put(
                    rev,
                    Bytes::from(format!("pod/{rev}")),
                    Bytes::from("running"),
                )
                .unwrap();
            }
            wal.flush().unwrap();
        }

        // Simulate a torn write at the end of wal.log (partial frame + garbage bytes)
        let wal_path = dir.path().join(WAL_FILENAME);
        let valid_size = fs::metadata(&wal_path).unwrap().len();
        {
            let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
            f.write_all(&[0x40, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3])
                .unwrap();
            f.sync_all().unwrap();
        }

        {
            let (wal, recovered) = Wal::open(dir.path(), WalConfig::default()).unwrap();
            assert_eq!(recovered.wal_records.len(), 20);
            assert_eq!(recovered.stats.truncated_tail_bytes, 11);
            assert_eq!(wal.wal_bytes(), valid_size);

            // Verify we can continue appending after recovery
            wal.append_put(21, Bytes::from_static(b"pod/21"), Bytes::from_static(b"ok"))
                .unwrap();
            wal.flush().unwrap();
        }

        let (_wal, recovered2) = Wal::open(dir.path(), WalConfig::default()).unwrap();
        assert_eq!(recovered2.wal_records.len(), 21);
        assert_eq!(recovered2.stats.truncated_tail_bytes, 0);
    }

    #[test]
    fn wal_snapshot_and_compaction() {
        let dir = TempDir::new().unwrap();
        {
            let (wal, _) = Wal::open(dir.path(), WalConfig::default()).unwrap();
            for rev in 1..=10u64 {
                wal.append_put(rev, Bytes::from(format!("k{rev}")), Bytes::from("v"))
                    .unwrap();
            }
            wal.flush().unwrap();

            let entries: Vec<SnapshotEntry> = (1..=10u64)
                .map(|rev| SnapshotEntry {
                    key: Bytes::from(format!("k{rev}")),
                    value: Bytes::from_static(b"v"),
                    create_revision: rev,
                    mod_revision: rev,
                    version: 1,
                })
                .collect();
            let stats = wal.write_snapshot(10, entries).unwrap();
            assert_eq!(stats.snapshot_rev, 10);
            assert_eq!(stats.entry_count, 10);
            assert_eq!(stats.wal_bytes_after, WAL_HEADER_LEN as u64);

            // Write 2 more WAL entries after snapshot
            wal.append_put(11, Bytes::from_static(b"k11"), Bytes::from_static(b"v11"))
                .unwrap();
            wal.append_delete(12, Bytes::from_static(b"k1")).unwrap();
            wal.flush().unwrap();
        }

        let (_wal, recovered) = Wal::open(dir.path(), WalConfig::default()).unwrap();
        let snap = recovered.snapshot.expect("snapshot must exist");
        assert_eq!(snap.snapshot_rev, 10);
        assert_eq!(snap.entries.len(), 10);
        assert_eq!(recovered.wal_records.len(), 2);
        assert_eq!(recovered.stats.recovered_max_rev, 12);
    }

    #[tokio::test]
    async fn wal_async_wait_durable() {
        let dir = TempDir::new().unwrap();
        let (wal, _) = Wal::open(dir.path(), WalConfig::default()).unwrap();
        let tok = wal
            .append_put(1, Bytes::from_static(b"async-k"), Bytes::from_static(b"v"))
            .unwrap();
        wal.wait_durable(tok.revision).await.unwrap();
        assert!(wal.durable_revision() >= 1);
    }

    #[test]
    fn wal_detects_mid_file_crc_corruption_instead_of_silent_truncation() {
        let dir = TempDir::new().unwrap();
        {
            let (wal, _) = Wal::open(dir.path(), WalConfig::default()).unwrap();
            for rev in 1..=20u64 {
                wal.append_put(
                    rev,
                    Bytes::from(format!("key/{rev:03}")),
                    Bytes::from(format!("payload-data-{rev:03}")),
                )
                .unwrap();
            }
            wal.flush().unwrap();
        }

        // Flip a bit inside an early frame (frame ~3) while leaving subsequent frames valid.
        let wal_path = dir.path().join(WAL_FILENAME);
        let mut bytes = fs::read(&wal_path).unwrap();
        let corrupt_idx = WAL_HEADER_LEN + 8 + 20;
        bytes[corrupt_idx] ^= 0xFF;
        fs::write(&wal_path, &bytes).unwrap();

        let err = match Wal::open(dir.path(), WalConfig::default()) {
            Ok(_) => panic!("mid-file CRC corruption must be rejected"),
            Err(e) => e,
        };
        assert!(
            matches!(err, WalError::Format(FormatError::MidFileCorruption { .. })),
            "expected MidFileCorruption, got: {err:?}"
        );
    }

    #[test]
    fn wal_handles_large_multi_mib_and_edge_case_payloads() {
        let dir = TempDir::new().unwrap();
        let big_payload = Bytes::from(vec![0xABu8; 4 * 1024 * 1024]); // 4 MiB
        let binary_key = Bytes::from_static(b"bin\0key\xff\xfe/\xf0\x9f\x9a\x80");
        {
            let (wal, _) = Wal::open(dir.path(), WalConfig::default()).unwrap();
            wal.append_put(1, Bytes::from_static(b"empty-val"), Bytes::new())
                .unwrap();
            wal.append_put(2, binary_key.clone(), Bytes::from_static(b"ok"))
                .unwrap();
            wal.append_put(3, Bytes::from_static(b"big-4mib"), big_payload.clone())
                .unwrap();
            wal.flush().unwrap();
        }

        let (_wal, recovered) = Wal::open(dir.path(), WalConfig::default()).unwrap();
        assert_eq!(recovered.wal_records.len(), 3);
        assert_eq!(recovered.wal_records[0].value.len(), 0);
        assert_eq!(recovered.wal_records[1].key, binary_key);
        assert_eq!(recovered.wal_records[2].value.len(), 4 * 1024 * 1024);
        assert_eq!(recovered.wal_records[2].value, big_payload);
    }

    #[test]
    fn wal_fallocate_preallocated_zero_tail_recovers_cleanly_without_drop_trim() {
        let dir = TempDir::new().unwrap();
        let wal_path = dir.path().join(WAL_FILENAME);
        {
            let (wal, _) = Wal::open(dir.path(), WalConfig::default()).unwrap();
            let info = wal.runtime_info();
            #[cfg(target_os = "linux")]
            assert!(
                info.fallocate_prealloc,
                "expected fallocate prealloc on Linux ext4"
            );
            for rev in 1..=30u64 {
                wal.append_put(rev, Bytes::from(format!("pre/{rev}")), Bytes::from("ok"))
                    .unwrap();
            }
            wal.flush().unwrap();
        }

        // Simulate SIGKILL leaving a 1 MiB pre-allocated zero-filled tail after the valid frames
        {
            let f = OpenOptions::new().write(true).open(&wal_path).unwrap();
            let cur = f.metadata().unwrap().len();
            f.set_len(cur + 1024 * 1024).unwrap();
            f.sync_all().unwrap();
        }

        let (wal2, recovered) = Wal::open(dir.path(), WalConfig::default()).unwrap();
        assert_eq!(recovered.wal_records.len(), 30);
        assert_eq!(recovered.stats.truncated_tail_bytes, 0);
        assert_eq!(recovered.stats.recovered_max_rev, 30);

        // Appending more records after zero-tail recovery must work seamlessly
        wal2.append_put(
            31,
            Bytes::from_static(b"pre/31"),
            Bytes::from_static(b"after"),
        )
        .unwrap();
        wal2.flush().unwrap();
        drop(wal2);

        let (_wal3, recovered3) = Wal::open(dir.path(), WalConfig::default()).unwrap();
        assert_eq!(recovered3.wal_records.len(), 31);
        assert_eq!(recovered3.stats.recovered_max_rev, 31);
    }

    #[test]
    fn wal_recovers_from_interrupted_snapshot_and_wal_compaction_tmp_files() {
        let dir = TempDir::new().unwrap();
        {
            let (wal, _) = Wal::open(dir.path(), WalConfig::default()).unwrap();
            for rev in 1..=15u64 {
                wal.append_put(rev, Bytes::from(format!("k{rev}")), Bytes::from("v1"))
                    .unwrap();
            }
            wal.flush().unwrap();
        }

        // Simulate crash mid-snapshot (corrupt partial snapshot.tmp + partial wal.tmp left behind)
        fs::write(dir.path().join("snapshot.tmp"), b"TKSN-corrupt-partial").unwrap();
        fs::write(dir.path().join("wal.tmp"), b"TKWL-partial").unwrap();

        let (_wal, recovered) = Wal::open(dir.path(), WalConfig::default()).unwrap();
        assert!(!dir.path().join("snapshot.tmp").exists());
        assert!(!dir.path().join("wal.tmp").exists());
        assert_eq!(recovered.wal_records.len(), 15);
        assert_eq!(recovered.stats.recovered_max_rev, 15);
    }

    #[test]
    fn aligned_buffer_has_page_alignment() {
        let buf = backend::AlignedBuffer::new(100).unwrap();
        assert_eq!(buf.len(), backend::DIRECT_IO_ALIGN);
        assert_eq!(buf.as_ptr() as usize % backend::DIRECT_IO_ALIGN, 0);
    }

    #[test]
    fn wal_direct_io_and_fixed_buffer_fallback_roundtrip() {
        let dir = TempDir::new().unwrap();
        let cfg = WalConfig {
            enable_io_uring: true,
            enable_fixed_buffers: true,
            enable_direct_io: true,
            ..WalConfig::default()
        };
        {
            let (wal, _) = Wal::open(dir.path(), cfg.clone()).unwrap();
            for i in 1..=64u64 {
                let key = format!("direct/k{i:04}");
                let val = format!("payload-{i:04}-data");
                wal.append_put(i, key.into(), val.into()).unwrap();
            }
            let durable = wal.flush().unwrap();
            assert_eq!(durable, 64);

            // Verify snapshot + WAL compaction works seamlessly under direct/fixed-buffer mode.
            let entries = vec![SnapshotEntry {
                key: bytes::Bytes::from_static(b"direct/k0064"),
                value: bytes::Bytes::from_static(b"payload-0064-data"),
                create_revision: 64,
                mod_revision: 64,
                version: 1,
            }];
            let stats = wal.write_snapshot(64, entries).unwrap();
            assert_eq!(stats.snapshot_rev, 64);

            wal.append_put(
                65,
                bytes::Bytes::from_static(b"direct/after-snap"),
                bytes::Bytes::from_static(b"ok"),
            )
            .unwrap();
            assert_eq!(wal.flush().unwrap(), 65);
        }

        let (_wal2, recovered) = Wal::open(dir.path(), cfg).unwrap();
        assert_eq!(recovered.stats.snapshot_rev, 64);
        assert_eq!(recovered.stats.replayed_wal_entries, 1);
        assert_eq!(recovered.stats.recovered_max_rev, 65);
        assert_eq!(
            recovered.wal_records[0].key,
            bytes::Bytes::from_static(b"direct/after-snap")
        );
    }

    #[test]
    fn encrypted_wal_and_snapshot_recovery_and_no_plaintext_on_disk() {
        let dir = TempDir::new().unwrap();
        let kms = Arc::new(LocalKekProvider::new("kek-v1", [0x42; 32]).unwrap());
        let cfg = WalConfig {
            kms: Some(kms.clone()),
            ..WalConfig::default()
        };

        let secret_key = b"secret/banking/account-99421";
        let secret_val = b"CONFIDENTIAL-LEDGER-BALANCE-99887766";

        {
            let (wal, _) = Wal::open(dir.path(), cfg.clone()).unwrap();
            assert!(wal.runtime_info().encrypted);
            wal.append_put(
                1,
                Bytes::from_static(secret_key),
                Bytes::from_static(secret_val),
            )
            .unwrap();
            wal.append_put(2, Bytes::from_static(b"k/2"), Bytes::from_static(b"v/2"))
                .unwrap();
            wal.flush().unwrap();
        }

        // Verify raw WAL on disk contains no plaintext secret.
        let raw_wal = fs::read(dir.path().join(WAL_FILENAME)).unwrap();
        assert!(!raw_wal.windows(secret_val.len()).any(|w| w == secret_val));
        assert!(!raw_wal.windows(secret_key.len()).any(|w| w == secret_key));

        // Reopen with KMS: full recovery succeeds and new appends continue cleanly.
        {
            let (wal, recovered) = Wal::open(dir.path(), cfg.clone()).unwrap();
            assert_eq!(recovered.wal_records.len(), 2);
            assert_eq!(recovered.wal_records[0].key.as_ref(), secret_key);
            assert_eq!(recovered.wal_records[0].value.as_ref(), secret_val);
            assert_eq!(recovered.stats.recovered_max_rev, 2);

            // Snapshot & compact under KMS.
            let snap_entries = vec![
                SnapshotEntry {
                    key: Bytes::from_static(secret_key),
                    value: Bytes::from_static(secret_val),
                    create_revision: 1,
                    mod_revision: 1,
                    version: 1,
                },
                SnapshotEntry {
                    key: Bytes::from_static(b"k/2"),
                    value: Bytes::from_static(b"v/2"),
                    create_revision: 2,
                    mod_revision: 2,
                    version: 1,
                },
            ];
            wal.write_snapshot(2, snap_entries).unwrap();
            wal.append_put(3, Bytes::from_static(b"k/3"), Bytes::from_static(b"v/3"))
                .unwrap();
            wal.flush().unwrap();
        }

        // Verify raw snapshot on disk contains no plaintext secret.
        let raw_snap = fs::read(dir.path().join(SNAPSHOT_FILENAME)).unwrap();
        assert!(!raw_snap.windows(secret_val.len()).any(|w| w == secret_val));
        assert!(!raw_snap.windows(secret_key.len()).any(|w| w == secret_key));

        // Opening without KMS must fail cleanly.
        assert!(matches!(
            Wal::open(dir.path(), WalConfig::default()),
            Err(WalError::Format(FormatError::EncryptionKeyRequired))
        ));

        // Reopen with KMS recovers snapshot + post-snapshot WAL record.
        let (_wal, recovered) = Wal::open(dir.path(), cfg).unwrap();
        let snap = recovered.snapshot.unwrap();
        assert_eq!(snap.snapshot_rev, 2);
        assert_eq!(snap.entries.len(), 2);
        assert_eq!(snap.entries[0].value.as_ref(), secret_val);
        assert_eq!(recovered.wal_records.len(), 1);
        assert_eq!(recovered.wal_records[0].revision, 3);
    }

    #[test]
    fn encrypted_wal_key_rotation_and_rekey_on_snapshot() {
        let dir = TempDir::new().unwrap();
        let kms = Arc::new(LocalKekProvider::new("kek-v1", [0x11; 32]).unwrap());
        let cfg = WalConfig {
            kms: Some(kms.clone()),
            ..WalConfig::default()
        };

        // Write initial records under kek-v1.
        {
            let (wal, _) = Wal::open(dir.path(), cfg.clone()).unwrap();
            wal.append_put(1, Bytes::from_static(b"k1"), Bytes::from_static(b"v1"))
                .unwrap();
            wal.flush().unwrap();
        }

        // Rotate active KEK to kek-v2 (kek-v1 remains in keyring for decryption).
        kms.rotate_key("kek-v2", [0x22; 32]).unwrap();

        // Reopen decrypts kek-v1 WAL seamlessly, then snapshot re-keys both snapshot + WAL to kek-v2.
        {
            let (wal, recovered) = Wal::open(dir.path(), cfg.clone()).unwrap();
            assert_eq!(recovered.wal_records.len(), 1);
            assert_eq!(recovered.wal_records[0].value, Bytes::from_static(b"v1"));

            wal.write_snapshot(
                1,
                vec![SnapshotEntry {
                    key: Bytes::from_static(b"k1"),
                    value: Bytes::from_static(b"v1"),
                    create_revision: 1,
                    mod_revision: 1,
                    version: 1,
                }],
            )
            .unwrap();
            wal.append_put(2, Bytes::from_static(b"k2"), Bytes::from_static(b"v2"))
                .unwrap();
            wal.flush().unwrap();
        }

        // Retire kek-v1 completely: recovery must still succeed using ONLY kek-v2!
        kms.retire_key("kek-v1").unwrap();
        let (_wal, recovered) = Wal::open(dir.path(), cfg).unwrap();
        assert_eq!(recovered.snapshot.unwrap().entries.len(), 1);
        assert_eq!(recovered.wal_records.len(), 1);
        assert_eq!(recovered.wal_records[0].key, Bytes::from_static(b"k2"));
    }

    #[test]
    fn encrypted_wal_and_snapshot_tamper_detection() {
        let dir = TempDir::new().unwrap();
        let kms = Arc::new(LocalKekProvider::new("kek-tamper", [0x77; 32]).unwrap());
        let cfg = WalConfig {
            kms: Some(kms.clone()),
            ..WalConfig::default()
        };

        {
            let (wal, _) = Wal::open(dir.path(), cfg.clone()).unwrap();
            wal.write_snapshot(
                1,
                vec![SnapshotEntry {
                    key: Bytes::from_static(b"snap-k"),
                    value: Bytes::from_static(b"snap-v"),
                    create_revision: 1,
                    mod_revision: 1,
                    version: 1,
                }],
            )
            .unwrap();
            wal.append_put(
                2,
                Bytes::from_static(b"wal-k"),
                Bytes::from_static(b"wal-v"),
            )
            .unwrap();
            wal.flush().unwrap();
        }

        // 1. Tamper with encrypted WAL frame ciphertext -> AuthenticationFailed.
        let wal_path = dir.path().join(WAL_FILENAME);
        let orig_wal = fs::read(&wal_path).unwrap();
        let mut tampered_wal = orig_wal.clone();
        let last_idx = tampered_wal.len() - 1;
        tampered_wal[last_idx] ^= 0xFF;
        fs::write(&wal_path, &tampered_wal).unwrap();
        assert!(matches!(
            Wal::open(dir.path(), cfg.clone()),
            Err(WalError::Format(FormatError::AuthenticationFailed { .. }))
        ));
        fs::write(&wal_path, &orig_wal).unwrap();

        // 2. Tamper with encrypted snapshot ciphertext -> AuthenticationFailed.
        let snap_path = dir.path().join(SNAPSHOT_FILENAME);
        let orig_snap = fs::read(&snap_path).unwrap();
        let mut tampered_snap = orig_snap.clone();
        let s_last = tampered_snap.len() - 1;
        tampered_snap[s_last] ^= 0x01;
        fs::write(&snap_path, &tampered_snap).unwrap();
        assert!(matches!(
            Wal::open(dir.path(), cfg.clone()),
            Err(WalError::Format(FormatError::AuthenticationFailed { .. }))
        ));

        // 3. Tamper with encrypted snapshot header metadata (snapshot_rev) -> AAD mismatch!
        let mut tampered_hdr = orig_snap.clone();
        tampered_hdr[8] ^= 0x01;
        fs::write(&snap_path, &tampered_hdr).unwrap();
        assert!(matches!(
            Wal::open(dir.path(), cfg),
            Err(WalError::Format(FormatError::AuthenticationFailed { .. }))
        ));
    }
}
