use bytes::Bytes;
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tachyk_wal::format::{SnapshotEntry, WalOp};
use tachyk_wal::{
    DurabilityToken, RecoveryStats, SnapshotStats, Wal, WalConfig, WalError, WalRuntimeInfo,
};
use thiserror::Error;
use tokio::sync::broadcast;

pub const NUM_SHARDS: usize = 64;

#[derive(Debug, Clone)]
pub struct StoreConfig {
    pub wal: WalConfig,
    /// Broadcast ring-buffer capacity for Watch subscribers.
    pub watch_capacity: usize,
    /// Whether to retain per-key MVCC revision history for `get_at_revision`.
    pub keep_history: bool,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            wal: WalConfig::default(),
            watch_capacity: 8192,
            keep_history: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: Bytes,
    pub value: Bytes,
    pub create_revision: u64,
    pub mod_revision: u64,
    pub version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteReceipt {
    pub revision: u64,
    pub token: DurabilityToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEventKind {
    Put,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEvent {
    pub kind: WatchEventKind,
    pub key: Bytes,
    pub value: Option<Bytes>,
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreStatus {
    pub revision: u64,
    pub durable_revision: u64,
    pub live_keys: usize,
    pub shard_count: usize,
    pub wal_bytes: u64,
    pub snapshot_revision: u64,
    pub recovery: RecoveryStats,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("WAL error: {0}")]
    Wal(#[from] WalError),
}

#[derive(Debug, Error)]
pub enum WatchError {
    #[error("watch subscriber lagged by {0} events")]
    Lagged(u64),
    #[error("watch channel closed")]
    Closed,
}

pub struct WatchStream {
    prefix: Bytes,
    rx: broadcast::Receiver<WatchEvent>,
}

impl WatchStream {
    pub async fn recv(&mut self) -> Result<WatchEvent, WatchError> {
        loop {
            match self.rx.recv().await {
                Ok(ev) => {
                    if ev.key.starts_with(&self.prefix) {
                        return Ok(ev);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => return Err(WatchError::Lagged(n)),
                Err(broadcast::error::RecvError::Closed) => return Err(WatchError::Closed),
            }
        }
    }

    pub fn try_recv(&mut self) -> Result<Option<WatchEvent>, WatchError> {
        loop {
            match self.rx.try_recv() {
                Ok(ev) => {
                    if ev.key.starts_with(&self.prefix) {
                        return Ok(Some(ev));
                    }
                }
                Err(broadcast::error::TryRecvError::Empty) => return Ok(None),
                Err(broadcast::error::TryRecvError::Lagged(n)) => {
                    return Err(WatchError::Lagged(n));
                }
                Err(broadcast::error::TryRecvError::Closed) => return Err(WatchError::Closed),
            }
        }
    }
}

#[derive(Debug, Clone)]
struct VersionEntry {
    revision: u64,
    entry: Option<Entry>,
}

#[derive(Debug, Default)]
struct KeySlot {
    current: Option<Entry>,
    history: Vec<VersionEntry>,
}

#[inline]
fn shard_index(key: &[u8]) -> usize {
    // 64-bit FNV-1a hash: fast, zero-dependency, well-distributed across power-of-2 shards.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (NUM_SHARDS - 1)
}

/// 64-byte cache-line aligned shard to eliminate false sharing across CPU cores.
#[repr(align(64))]
struct AlignedShard(RwLock<BTreeMap<Bytes, KeySlot>>);

#[repr(align(64))]
struct AlignedAtomicU64(AtomicU64);

#[repr(align(64))]
struct AlignedAtomicUsize(AtomicUsize);

/// Sharded, 100% in-memory MVCC key-value/resource store with event-driven Watch
/// subscriptions and decoupled async WAL persistence.
pub struct Store {
    shards: Box<[AlignedShard]>,
    revision: AlignedAtomicU64,
    live_keys: AlignedAtomicUsize,
    wal: Wal,
    watch_tx: broadcast::Sender<WatchEvent>,
    keep_history: bool,
}

impl Store {
    /// Opens or creates a `Store` backed by `dir`, replaying any persisted snapshot + WAL.
    pub fn open(dir: impl AsRef<Path>, config: StoreConfig) -> Result<Self, StoreError> {
        let (wal, recovered) = Wal::open(dir, config.wal)?;

        let mut shards_vec = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards_vec.push(AlignedShard(RwLock::new(BTreeMap::new())));
        }
        let shards = shards_vec.into_boxed_slice();
        let (watch_tx, _) = broadcast::channel(config.watch_capacity.max(64));

        let store = Self {
            shards,
            revision: AlignedAtomicU64(AtomicU64::new(0)),
            live_keys: AlignedAtomicUsize(AtomicUsize::new(0)),
            wal,
            watch_tx,
            keep_history: config.keep_history,
        };

        let mut max_rev = 0u64;

        // 1. Load snapshot if present.
        if let Some(snap) = recovered.snapshot {
            max_rev = max_rev.max(snap.snapshot_rev);
            for se in snap.entries {
                let idx = shard_index(&se.key);
                let mut shard = store.shards[idx].0.write();
                let entry = Entry {
                    key: se.key.clone(),
                    value: se.value,
                    create_revision: se.create_revision,
                    mod_revision: se.mod_revision,
                    version: se.version,
                };
                let slot = shard.entry(se.key).or_default();
                if slot.current.is_none() {
                    store.live_keys.0.fetch_add(1, Ordering::Relaxed);
                }
                if store.keep_history {
                    slot.history.push(VersionEntry {
                        revision: entry.mod_revision,
                        entry: Some(entry.clone()),
                    });
                }
                slot.current = Some(entry);
            }
        }

        // 2. Replay WAL records in strict revision order.
        let mut wal_records = recovered.wal_records;
        wal_records.sort_by_key(|r| r.revision);
        for rec in wal_records {
            if rec.revision <= recovered.stats.snapshot_rev {
                continue;
            }
            max_rev = max_rev.max(rec.revision);
            let idx = shard_index(&rec.key);
            let mut shard = store.shards[idx].0.write();
            let slot = shard.entry(rec.key.clone()).or_default();

            match rec.op {
                WalOp::Put => {
                    let (create_rev, version) = match &slot.current {
                        Some(prev) => (prev.create_revision, prev.version + 1),
                        None => {
                            store.live_keys.0.fetch_add(1, Ordering::Relaxed);
                            (rec.revision, 1)
                        }
                    };
                    let entry = Entry {
                        key: rec.key,
                        value: rec.value,
                        create_revision: create_rev,
                        mod_revision: rec.revision,
                        version,
                    };
                    if store.keep_history {
                        slot.history.push(VersionEntry {
                            revision: rec.revision,
                            entry: Some(entry.clone()),
                        });
                    }
                    slot.current = Some(entry);
                }
                WalOp::Delete => {
                    if slot.current.is_some() {
                        store.live_keys.0.fetch_sub(1, Ordering::Relaxed);
                        slot.current = None;
                        if store.keep_history {
                            slot.history.push(VersionEntry {
                                revision: rec.revision,
                                entry: None,
                            });
                        }
                    }
                }
            }
        }

        store.revision.0.store(max_rev, Ordering::Release);
        Ok(store)
    }

    /// Hot-path in-memory Put + non-blocking async WAL enqueue.
    /// Never blocks on disk I/O.
    pub fn put(
        &self,
        key: impl Into<Bytes>,
        value: impl Into<Bytes>,
    ) -> Result<WriteReceipt, StoreError> {
        let key = key.into();
        let value = value.into();
        let idx = shard_index(&key);

        let (rev, token) = {
            let mut shard = self.shards[idx].0.write();
            let rev = self.revision.0.fetch_add(1, Ordering::AcqRel) + 1;
            let slot = shard.entry(key.clone()).or_default();

            let (create_rev, version) = match &slot.current {
                Some(prev) => (prev.create_revision, prev.version + 1),
                None => {
                    self.live_keys.0.fetch_add(1, Ordering::Relaxed);
                    (rev, 1)
                }
            };

            let entry = Entry {
                key: key.clone(),
                value: value.clone(),
                create_revision: create_rev,
                mod_revision: rev,
                version,
            };

            if self.keep_history {
                slot.history.push(VersionEntry {
                    revision: rev,
                    entry: Some(entry.clone()),
                });
            }
            slot.current = Some(entry);

            let token = self.wal.append_put(rev, key.clone(), value.clone())?;
            (rev, token)
        };

        if self.watch_tx.receiver_count() > 0 {
            let _ = self.watch_tx.send(WatchEvent {
                kind: WatchEventKind::Put,
                key,
                value: Some(value),
                revision: rev,
            });
        }

        Ok(WriteReceipt {
            revision: rev,
            token,
        })
    }

    /// Hot-path 100% in-memory Get. Zero disk I/O, zero payload copies (`Bytes` refcount clone).
    #[inline]
    pub fn get(&self, key: &[u8]) -> Option<Entry> {
        let idx = shard_index(key);
        let shard = self.shards[idx].0.read();
        shard.get(key).and_then(|slot| slot.current.clone())
    }

    /// Hot-path MVCC point-in-time Get at `target_revision`. Zero disk I/O.
    pub fn get_at_revision(&self, key: &[u8], target_revision: u64) -> Option<Entry> {
        let idx = shard_index(key);
        let shard = self.shards[idx].0.read();
        let slot = shard.get(key)?;
        if !self.keep_history {
            return slot
                .current
                .as_ref()
                .filter(|e| e.mod_revision <= target_revision)
                .cloned();
        }
        let pos = slot
            .history
            .partition_point(|v| v.revision <= target_revision);
        if pos == 0 {
            return None;
        }
        slot.history[pos - 1].entry.clone()
    }

    /// Hot-path in-memory Delete + non-blocking async WAL enqueue.
    /// Returns `Ok(None)` if the key does not currently exist.
    pub fn delete(&self, key: &[u8]) -> Result<Option<WriteReceipt>, StoreError> {
        let idx = shard_index(key);
        let key_bytes = Bytes::copy_from_slice(key);

        let receipt = {
            let mut shard = self.shards[idx].0.write();
            let Some(slot) = shard.get_mut(key) else {
                return Ok(None);
            };
            if slot.current.is_none() {
                return Ok(None);
            }

            let rev = self.revision.0.fetch_add(1, Ordering::AcqRel) + 1;
            slot.current = None;
            self.live_keys.0.fetch_sub(1, Ordering::Relaxed);
            if self.keep_history {
                slot.history.push(VersionEntry {
                    revision: rev,
                    entry: None,
                });
            }
            let token = self.wal.append_delete(rev, key_bytes.clone())?;
            WriteReceipt {
                revision: rev,
                token,
            }
        };

        if self.watch_tx.receiver_count() > 0 {
            let _ = self.watch_tx.send(WatchEvent {
                kind: WatchEventKind::Delete,
                key: key_bytes,
                value: None,
                revision: receipt.revision,
            });
        }

        Ok(Some(receipt))
    }

    /// Hot-path 100% in-memory prefix scan across all shards, returned sorted by key.
    pub fn list_prefix(&self, prefix: &[u8]) -> Vec<Entry> {
        let prefix_bytes = Bytes::copy_from_slice(prefix);
        let mut results = Vec::new();
        for shard_lock in &self.shards {
            let shard = shard_lock.0.read();
            for (k, slot) in shard.range(prefix_bytes.clone()..) {
                if !k.starts_with(prefix) {
                    break;
                }
                if let Some(entry) = &slot.current {
                    results.push(entry.clone());
                }
            }
        }
        results.sort_by(|a, b| a.key.cmp(&b.key));
        results
    }

    /// Subscribes to real-time Put/Delete events matching `prefix`.
    pub fn watch(&self, prefix: impl Into<Bytes>) -> WatchStream {
        WatchStream {
            prefix: prefix.into(),
            rx: self.watch_tx.subscribe(),
        }
    }

    /// Blocks until `revision` has been synced to disk by the background WAL writer.
    #[inline]
    pub fn wait_durable_blocking(&self, revision: u64) -> Result<(), StoreError> {
        self.wal.wait_durable_blocking(revision)?;
        Ok(())
    }

    /// Asynchronously waits until `revision` has been synced to disk.
    #[inline]
    pub async fn wait_durable(&self, revision: u64) -> Result<(), StoreError> {
        self.wal.wait_durable(revision).await?;
        Ok(())
    }

    /// Flushes all previously enqueued mutations to disk and returns the durable revision.
    #[inline]
    pub fn flush(&self) -> Result<u64, StoreError> {
        Ok(self.wal.flush()?)
    }

    /// Persists an atomic point-in-time snapshot and compacts the WAL + old MVCC history.
    pub fn snapshot(&self) -> Result<SnapshotStats, StoreError> {
        // Ensure all preceding mutations are durable before snapshotting.
        self.wal.flush()?;

        let snap_rev = self.revision.0.load(Ordering::Acquire);
        let mut entries = Vec::with_capacity(self.live_keys.0.load(Ordering::Relaxed));

        for shard_lock in &self.shards {
            let shard = shard_lock.0.read();
            for slot in shard.values() {
                if let Some(e) = &slot.current
                    && e.mod_revision <= snap_rev
                {
                    entries.push(SnapshotEntry {
                        key: e.key.clone(),
                        value: e.value.clone(),
                        create_revision: e.create_revision,
                        mod_revision: e.mod_revision,
                        version: e.version,
                    });
                }
            }
        }

        let stats = self.wal.write_snapshot(snap_rev, entries)?;

        // Compact in-memory MVCC history older than snapshot_rev while keeping the latest version.
        if self.keep_history {
            for shard_lock in &self.shards {
                let mut shard = shard_lock.0.write();
                for slot in shard.values_mut() {
                    if slot.history.len() > 1 {
                        let keep_from = slot
                            .history
                            .partition_point(|v| v.revision <= snap_rev)
                            .saturating_sub(1);
                        if keep_from > 0 {
                            slot.history.drain(0..keep_from);
                        }
                    }
                }
            }
        }

        Ok(stats)
    }

    #[inline]
    pub fn current_revision(&self) -> u64 {
        self.revision.0.load(Ordering::Acquire)
    }

    #[inline]
    pub fn durable_revision(&self) -> u64 {
        self.wal.durable_revision()
    }

    #[inline]
    pub fn live_keys(&self) -> usize {
        self.live_keys.0.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn wal_runtime(&self) -> WalRuntimeInfo {
        self.wal.runtime_info()
    }

    pub fn status(&self) -> StoreStatus {
        StoreStatus {
            revision: self.current_revision(),
            durable_revision: self.durable_revision(),
            live_keys: self.live_keys(),
            shard_count: NUM_SHARDS,
            wal_bytes: self.wal.wal_bytes(),
            snapshot_revision: self.wal.snapshot_revision(),
            recovery: self.wal.recovery_stats(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use tempfile::TempDir;

    #[test]
    fn crud_prefix_and_mvcc_history() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        let r1 = store.put("pods/default/web-1", "v1").unwrap();
        let r2 = store.put("pods/default/web-1", "v2").unwrap();
        let r3 = store.put("pods/default/api-1", "running").unwrap();
        let _r4 = store.put("nodes/node-1", "ready").unwrap();

        assert_eq!(r1.revision, 1);
        assert_eq!(r2.revision, 2);
        assert_eq!(store.live_keys(), 3);

        let cur = store.get(b"pods/default/web-1").unwrap();
        assert_eq!(cur.value, Bytes::from_static(b"v2"));
        assert_eq!(cur.create_revision, 1);
        assert_eq!(cur.mod_revision, 2);
        assert_eq!(cur.version, 2);

        // MVCC point-in-time read
        let hist = store
            .get_at_revision(b"pods/default/web-1", r1.revision)
            .unwrap();
        assert_eq!(hist.value, Bytes::from_static(b"v1"));

        // Prefix listing is sorted
        let pods = store.list_prefix(b"pods/");
        assert_eq!(pods.len(), 2);
        assert_eq!(pods[0].key, Bytes::from_static(b"pods/default/api-1"));
        assert_eq!(pods[1].key, Bytes::from_static(b"pods/default/web-1"));

        // Delete
        let del = store.delete(b"pods/default/api-1").unwrap().unwrap();
        assert!(del.revision > r3.revision);
        assert!(store.get(b"pods/default/api-1").is_none());
        assert_eq!(
            store
                .get_at_revision(b"pods/default/api-1", r3.revision)
                .unwrap()
                .value,
            Bytes::from_static(b"running")
        );
        assert!(
            store
                .get_at_revision(b"pods/default/api-1", del.revision)
                .is_none()
        );
        assert_eq!(store.live_keys(), 2);
    }

    #[tokio::test]
    async fn watch_stream_filters_by_prefix() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        let mut watcher = store.watch("pods/");
        store.put("nodes/n1", "ready").unwrap();
        store.put("pods/p1", "pending").unwrap();
        store.delete(b"pods/p1").unwrap();

        let ev1 = watcher.recv().await.unwrap();
        assert_eq!(ev1.kind, WatchEventKind::Put);
        assert_eq!(ev1.key, Bytes::from_static(b"pods/p1"));
        assert_eq!(ev1.value, Some(Bytes::from_static(b"pending")));

        let ev2 = watcher.recv().await.unwrap();
        assert_eq!(ev2.kind, WatchEventKind::Delete);
        assert_eq!(ev2.key, Bytes::from_static(b"pods/p1"));
        assert_eq!(ev2.value, None);
    }

    #[test]
    fn concurrent_sharded_writes_and_restart_recovery() {
        let dir = TempDir::new().unwrap();
        {
            let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
            let mut handles = Vec::new();
            for t in 0..8 {
                let s = Arc::clone(&store);
                handles.push(thread::spawn(move || {
                    for i in 0..250 {
                        let k = format!("svc/t{t}/k{i:04}");
                        let v = format!("payload-{t}-{i}");
                        s.put(k, v).unwrap();
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            let durable = store.flush().unwrap();
            assert_eq!(durable, 2000);
            assert_eq!(store.live_keys(), 2000);
        }

        // Reopen from disk and verify every single entry survived
        let reopened = Store::open(dir.path(), StoreConfig::default()).unwrap();
        assert_eq!(reopened.live_keys(), 2000);
        assert_eq!(reopened.current_revision(), 2000);
        for t in 0..8 {
            for i in 0..250 {
                let k = format!("svc/t{t}/k{i:04}");
                let expected = format!("payload-{t}-{i}");
                let got = reopened.get(k.as_bytes()).expect("missing recovered key");
                assert_eq!(got.value, Bytes::from(expected));
            }
        }
    }
}
