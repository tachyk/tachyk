pub mod backup;
pub mod dr;
pub mod hugepage;
pub mod migrations;
pub mod rollback;

pub use migrations::{
    MigrationDescriptor, MigrationOptions, MigrationOutcome, MigrationPlan, MigrationRecord,
    MigrationRegistry, MigrationReport, MigrationStatus, SCHEMA_HISTORY_PREFIX, SCHEMA_VERSION_KEY,
    SYSTEM_KEY_PREFIX, StoreMigration,
};
pub use rollback::{
    NamedSnapshotMeta, ROLLBACK_SNAPSHOT_PREFIX, RollbackApplyOptions, RollbackApplyResult,
    RollbackDiff, RollbackMetrics, key_matches_k8s_namespace, validate_snapshot_name,
    validate_snapshot_namespace,
};

use bytes::Bytes;
use hashbrown::HashMap;
pub use hugepage::{
    BackingKind, HUGE_PAGE_SIZE, HUGE_PAGE_THRESHOLD, HugePageBuffer, advise_hugepage_slice,
    advise_hugepage_vec_capacity,
};
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use tachyk_security::{DEFAULT_SECRETS_PREFIX, EncryptionError, SecretsEncryptor};
pub use tachyk_wal::DurabilityToken;
use tachyk_wal::format::{SnapshotEntry, WalOp};
pub use tachyk_wal::{
    KmsError, KmsProvider, LocalKekProvider, VaultTransitConfig, VaultTransitKms, WalConfig,
    WrappedDek, ZeroizingKey, kms_from_env, kms_from_lookup,
};
use tachyk_wal::{RecoveryStats, SnapshotStats, Wal, WalError, WalRuntimeInfo};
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
    /// Optional envelope encryption engine for Kubernetes `Secret` (and configured resource) values.
    pub secrets_encryptor: Option<Arc<SecretsEncryptor>>,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            wal: WalConfig::default(),
            watch_capacity: 8192,
            keep_history: true,
            secrets_encryptor: None,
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

/// Summary of Secrets encryption-at-rest state in the store.
#[derive(Debug, Clone, Serialize)]
pub struct SecretsEncryptionStatus {
    pub enabled: bool,
    pub provider: Option<String>,
    pub primary_key_id: Option<String>,
    pub configured_key_ids: Vec<String>,
    pub cipher: Option<String>,
    pub resource_prefixes: Vec<String>,
    pub total_count: usize,
    pub encrypted_count: usize,
    pub plaintext_count: usize,
    pub by_key_id: BTreeMap<String, usize>,
}

/// Summary returned by `Store::rotate_encrypted_count`.
#[derive(Debug, Clone, Serialize)]
pub struct RotationReport {
    pub primary_provider: String,
    pub primary_key_id: String,
    pub total_scanned: usize,
    pub rotated_count: usize,
    pub already_current_count: usize,
    pub remaining_plaintext: usize,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("WAL error: {0}")]
    Wal(#[from] WalError),
    #[error("replication error: {0}")]
    Replication(String),
    #[error("secrets encryption error: {0}")]
    Encryption(#[from] EncryptionError),
    #[error("invalid snapshot name '{0}'")]
    InvalidSnapshotName(String),
    #[error("invalid snapshot prefix '{0}'")]
    InvalidSnapshotPrefix(String),
    #[error("invalid snapshot namespace '{0}'")]
    InvalidSnapshotNamespace(String),
    #[error("cannot specify both --prefix and --namespace for a snapshot")]
    ConflictingSnapshotScope,
    #[error("snapshot '{0}' already exists")]
    SnapshotAlreadyExists(String),
    #[error("snapshot '{0}' not found")]
    SnapshotNotFound(String),
    #[error("corrupt snapshot payload: {0}")]
    CorruptSnapshot(String),
    #[error("invalid migration registry: {0}")]
    InvalidMigrationRegistry(String),
    #[error("invalid migration target version {target} (latest is {latest})")]
    InvalidMigrationTarget { target: u64, latest: u64 },
    #[error("corrupt schema version metadata: {0}")]
    CorruptSchemaVersion(String),
    #[error("migration #{id} ('{name}') failed (counter remains at v{current_version}): {reason}")]
    MigrationFailed {
        id: u64,
        name: String,
        current_version: u64,
        snapshot_name: Option<String>,
        reason: String,
    },
}

/// Optional write-through replicator (e.g. Raft consensus) attached to a `Store`.
/// When unset (single-node mode), `Store::put` and `Store::delete` take the direct
/// local in-memory fast path with zero overhead.
pub trait WriteReplicator: Send + Sync {
    fn put(&self, key: Bytes, value: Bytes) -> Result<WriteReceipt, StoreError>;
    fn delete(&self, key: &[u8]) -> Result<Option<WriteReceipt>, StoreError>;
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
    active_watchers: Arc<AtomicUsize>,
}

impl Drop for WatchStream {
    fn drop(&mut self) {
        self.active_watchers.fetch_sub(1, Ordering::AcqRel);
    }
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

/// Keys whose values are rewritten wholesale on a short interval (container log
/// snapshots synced by the agent). Retaining every previous version of these
/// keys makes resident memory grow with the total number of bytes ever written,
/// so only the newest version is kept in MVCC history.
fn retains_single_version(key: &[u8]) -> bool {
    key.starts_with(b"pod_logs/")
}

fn push_history(slot: &mut KeySlot, key: &[u8], version: VersionEntry) {
    if retains_single_version(key) {
        slot.history.clear();
    }
    slot.history.push(version);
}

#[derive(Debug, Default)]
struct KeySlot {
    current: Option<Entry>,
    history: Vec<VersionEntry>,
}

#[inline]
fn shard_index(key: &[u8]) -> usize {
    // 64-bit FNV-1a hash: fast, well-distributed across power-of-2 shards.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (NUM_SHARDS - 1)
}

/// Returns the first path segment up to and including the first `/` byte
/// (e.g., `b"pods/"` for `b"pods/default/web-1"`), or empty slice if no `/` exists.
#[inline]
fn prefix_bucket(key: &[u8]) -> &[u8] {
    match key.iter().position(|&b| b == b'/') {
        Some(pos) => &key[..=pos],
        None => b"",
    }
}

/// Bucketed sorted key index for fast `list_prefix` queries without scanning all 64 shards.
/// Keys are partitioned by their first `/`-delimited segment; updates to existing live keys
/// never touch this index.
struct PrefixIndex {
    buckets: RwLock<HashMap<Bytes, Arc<RwLock<BTreeSet<Bytes>>>>>,
}

impl PrefixIndex {
    fn new() -> Self {
        Self {
            buckets: RwLock::new(HashMap::new()),
        }
    }

    fn insert(&self, key: Bytes) {
        let bucket_slice = prefix_bucket(&key);
        let bucket_lock = {
            let guard = self.buckets.read();
            guard.get(bucket_slice).cloned()
        };
        let bucket_lock = match bucket_lock {
            Some(lock) => lock,
            None => {
                let mut guard = self.buckets.write();
                guard
                    .entry(Bytes::copy_from_slice(bucket_slice))
                    .or_insert_with(|| Arc::new(RwLock::new(BTreeSet::new())))
                    .clone()
            }
        };
        bucket_lock.write().insert(key);
    }

    fn remove(&self, key: &[u8]) {
        let bucket_slice = prefix_bucket(key);
        let bucket_lock = {
            let guard = self.buckets.read();
            guard.get(bucket_slice).cloned()
        };
        if let Some(lock) = bucket_lock {
            lock.write().remove(key);
        }
    }

    /// Returns matching keys and whether they are already in sorted order.
    fn keys_with_prefix(&self, prefix: &[u8]) -> (Vec<Bytes>, bool) {
        if prefix.contains(&b'/') {
            let bucket_slice = prefix_bucket(prefix);
            let bucket_lock = {
                let guard = self.buckets.read();
                guard.get(bucket_slice).cloned()
            };
            let Some(lock) = bucket_lock else {
                return (Vec::new(), true);
            };
            let set = lock.read();
            let mut keys = Vec::new();
            for k in set.range::<[u8], _>((Bound::Included(prefix), Bound::Unbounded)) {
                if !k.starts_with(prefix) {
                    break;
                }
                keys.push(k.clone());
            }
            return (keys, true);
        }

        // Prefix without '/' (including empty prefix ""): check all buckets that can match.
        let matching_buckets: Vec<Arc<RwLock<BTreeSet<Bytes>>>> = {
            let guard = self.buckets.read();
            guard
                .iter()
                .filter(|(b, _)| prefix.is_empty() || b.is_empty() || b.starts_with(prefix))
                .map(|(_, lock)| Arc::clone(lock))
                .collect()
        };

        let mut keys = Vec::new();
        for lock in matching_buckets {
            let set = lock.read();
            if prefix.is_empty() {
                keys.extend(set.iter().cloned());
            } else {
                for k in set.range::<[u8], _>((Bound::Included(prefix), Bound::Unbounded)) {
                    if !k.starts_with(prefix) {
                        break;
                    }
                    keys.push(k.clone());
                }
            }
        }
        (keys, false)
    }
}

/// Prefix-routed Watch fan-out registry.
/// Avoids waking unrelated prefix watchers and skips event allocation when no watchers exist.
struct WatchRegistry {
    capacity: usize,
    active_watchers: Arc<AtomicUsize>,
    global_tx: broadcast::Sender<WatchEvent>,
    buckets: RwLock<HashMap<Bytes, broadcast::Sender<WatchEvent>>>,
}

impl WatchRegistry {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(64);
        let (global_tx, _) = broadcast::channel(cap);
        Self {
            capacity: cap,
            active_watchers: Arc::new(AtomicUsize::new(0)),
            global_tx,
            buckets: RwLock::new(HashMap::new()),
        }
    }

    fn subscribe(&self, prefix: Bytes) -> WatchStream {
        self.active_watchers.fetch_add(1, Ordering::AcqRel);
        let rx = if prefix.contains(&b'/') {
            let bucket_slice = prefix_bucket(&prefix);
            let existing = {
                let guard = self.buckets.read();
                guard.get(bucket_slice).map(broadcast::Sender::subscribe)
            };
            match existing {
                Some(rx) => rx,
                None => {
                    let mut guard = self.buckets.write();
                    let tx = guard
                        .entry(Bytes::copy_from_slice(bucket_slice))
                        .or_insert_with(|| broadcast::channel(self.capacity).0);
                    tx.subscribe()
                }
            }
        } else {
            self.global_tx.subscribe()
        };

        WatchStream {
            prefix,
            rx,
            active_watchers: Arc::clone(&self.active_watchers),
        }
    }

    #[inline]
    fn has_watchers(&self) -> bool {
        self.active_watchers.load(Ordering::Acquire) > 0
    }

    fn emit(&self, kind: WatchEventKind, key: Bytes, value: Option<Bytes>, revision: u64) {
        if !self.has_watchers() {
            return;
        }
        let global_active = self.global_tx.receiver_count() > 0;
        let bucket_slice = prefix_bucket(&key);
        let bucket_tx = if !bucket_slice.is_empty() {
            let guard = self.buckets.read();
            guard
                .get(bucket_slice)
                .filter(|tx| tx.receiver_count() > 0)
                .cloned()
        } else {
            None
        };

        if !global_active && bucket_tx.is_none() {
            return;
        }

        let event = WatchEvent {
            kind,
            key,
            value,
            revision,
        };

        if let Some(tx) = bucket_tx {
            if global_active {
                let _ = self.global_tx.send(event.clone());
            }
            let _ = tx.send(event);
        } else if global_active {
            let _ = self.global_tx.send(event);
        }
    }
}

/// 64-byte cache-line aligned shard backed by hashbrown SwissTable + foldhash.
#[repr(align(64))]
struct AlignedShard(RwLock<HashMap<Bytes, KeySlot>>);

#[repr(align(64))]
struct AlignedAtomicU64(AtomicU64);

#[repr(align(64))]
struct AlignedAtomicUsize(AtomicUsize);

/// Sharded, 100% in-memory MVCC key-value/resource store with prefix-indexed scans,
/// prefix-routed Watch subscriptions, and decoupled async WAL persistence.
pub struct Store {
    shards: Box<[AlignedShard]>,
    prefix_index: PrefixIndex,
    revision: AlignedAtomicU64,
    live_keys: AlignedAtomicUsize,
    wal: Wal,
    watches: WatchRegistry,
    keep_history: bool,
    replicator: OnceLock<Arc<dyn WriteReplicator>>,
    secrets_encryptor: Option<Arc<SecretsEncryptor>>,
    rollback_lock: OnceLock<parking_lot::Mutex<()>>,
    rollback_metrics: rollback::RollbackMetrics,
    /// Serializes public Put/Delete calls with conditional writes so a
    /// check-then-write update cannot race a concurrent delete.
    write_gate: parking_lot::Mutex<()>,
    /// UID of the most recently deleted Kubernetes API object per k8s/ key.
    /// A stale controller write that carries the same UID cannot recreate the
    /// deleted object; a newly created object always gets a fresh UID.
    deleted_uids: parking_lot::Mutex<HashMap<Bytes, String>>,
}

impl Store {
    /// Opens or creates a `Store` backed by `dir`, replaying any persisted snapshot + WAL.
    pub fn open(dir: impl AsRef<Path>, config: StoreConfig) -> Result<Self, StoreError> {
        let (wal, recovered) = Wal::open(dir, config.wal)?;

        let mut shards_vec = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards_vec.push(AlignedShard(RwLock::new(HashMap::new())));
        }
        let shards = shards_vec.into_boxed_slice();

        let store = Self {
            shards,
            prefix_index: PrefixIndex::new(),
            revision: AlignedAtomicU64(AtomicU64::new(0)),
            live_keys: AlignedAtomicUsize(AtomicUsize::new(0)),
            wal,
            watches: WatchRegistry::new(config.watch_capacity),
            keep_history: config.keep_history,
            replicator: OnceLock::new(),
            secrets_encryptor: config.secrets_encryptor,
            rollback_lock: OnceLock::new(),
            rollback_metrics: rollback::RollbackMetrics::default(),
            write_gate: parking_lot::Mutex::new(()),
            deleted_uids: parking_lot::Mutex::new(HashMap::new()),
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
                let slot = shard.entry(se.key.clone()).or_default();
                let became_live = slot.current.is_none();
                if became_live {
                    store.live_keys.0.fetch_add(1, Ordering::Relaxed);
                }
                if store.keep_history {
                    push_history(
                        slot,
                        &se.key,
                        VersionEntry {
                            revision: entry.mod_revision,
                            entry: Some(entry.clone()),
                        },
                    );
                }
                slot.current = Some(entry);
                drop(shard);
                if became_live {
                    store.prefix_index.insert(se.key);
                }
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
                    let (create_rev, version, became_live) = match &slot.current {
                        Some(prev) => (prev.create_revision, prev.version + 1, false),
                        None => {
                            store.live_keys.0.fetch_add(1, Ordering::Relaxed);
                            (rec.revision, 1, true)
                        }
                    };
                    let key_for_index = if became_live {
                        Some(rec.key.clone())
                    } else {
                        None
                    };
                    let entry = Entry {
                        key: rec.key,
                        value: rec.value,
                        create_revision: create_rev,
                        mod_revision: rec.revision,
                        version,
                    };
                    if store.keep_history {
                        push_history(
                            slot,
                            &entry.key,
                            VersionEntry {
                                revision: rec.revision,
                                entry: Some(entry.clone()),
                            },
                        );
                    }
                    slot.current = Some(entry);
                    drop(shard);
                    if let Some(k) = key_for_index {
                        store.prefix_index.insert(k);
                    }
                }
                WalOp::Delete => {
                    if slot.current.is_some() {
                        store.live_keys.0.fetch_sub(1, Ordering::Relaxed);
                        slot.current = None;
                        if store.keep_history {
                            push_history(
                                slot,
                                &rec.key,
                                VersionEntry {
                                    revision: rec.revision,
                                    entry: None,
                                },
                            );
                        }
                        drop(shard);
                        store.prefix_index.remove(&rec.key);
                    }
                }
            }
        }

        store.revision.0.store(max_rev, Ordering::Release);
        Ok(store)
    }

    /// Attaches a cluster write replicator (such as `RaftNode`) to this store.
    /// Can only be called once; subsequent calls return `Err`.
    pub fn set_replicator(
        &self,
        replicator: Arc<dyn WriteReplicator>,
    ) -> Result<(), Arc<dyn WriteReplicator>> {
        self.replicator.set(replicator)
    }

    /// Hot-path in-memory Put + non-blocking async WAL enqueue.
    /// Routes through the attached `WriteReplicator` when running in replicated HA mode.
    fn prepare_value_for_storage(
        &self,
        key: &[u8],
        value: Bytes,
    ) -> Result<(Bytes, Bytes), StoreError> {
        let Some(enc) = &self.secrets_encryptor else {
            return Ok((value.clone(), value));
        };
        if !enc.matches_key(key) {
            return Ok((value.clone(), value));
        }
        let key_str = std::str::from_utf8(key).unwrap_or("");
        if SecretsEncryptor::is_encrypted(&value) {
            let watch_val = enc
                .decrypt(key_str, &value)
                .map(Bytes::from)
                .unwrap_or_else(|_| value.clone());
            return Ok((value, watch_val));
        }
        let ciphertext = enc.encrypt(key_str, &value)?;
        Ok((Bytes::from(ciphertext), value))
    }

    fn decrypt_entry(&self, mut entry: Entry) -> Result<Entry, StoreError> {
        let Some(enc) = &self.secrets_encryptor else {
            return Ok(entry);
        };
        if !enc.matches_key(&entry.key) {
            return Ok(entry);
        }
        let key_str = std::str::from_utf8(&entry.key).unwrap_or("");
        let plain = enc.decrypt(key_str, &entry.value)?;
        entry.value = Bytes::from(plain);
        Ok(entry)
    }

    pub fn put(
        &self,
        key: impl Into<Bytes>,
        value: impl Into<Bytes>,
    ) -> Result<WriteReceipt, StoreError> {
        let _gate = self.write_gate.lock();
        self.put_unlocked(key, value)
    }

    fn put_unlocked(
        &self,
        key: impl Into<Bytes>,
        value: impl Into<Bytes>,
    ) -> Result<WriteReceipt, StoreError> {
        let key = key.into();
        let value = value.into();
        if self.is_stale_resurrection(&key, &value) {
            let rev = self.revision.0.load(Ordering::Acquire);
            return Ok(WriteReceipt {
                revision: rev,
                token: DurabilityToken { revision: rev },
            });
        }
        if let Some(rep) = self.replicator.get() {
            let (stored_value, _) = self.prepare_value_for_storage(&key, value)?;
            return rep.put(key, stored_value);
        }
        self.put_local(key, value)
    }

    /// Atomically writes `value` only when `key` currently exists and
    /// `predicate` accepts its current (decrypted) value. The existence check
    /// and the write are serialized with every public `put` and `delete`, so a
    /// controller status update can never resurrect an object that a
    /// concurrent delete removed. Returns `Ok(false)` when nothing was written.
    pub fn put_if(
        &self,
        key: impl Into<Bytes>,
        value: impl Into<Bytes>,
        predicate: impl FnOnce(&[u8]) -> bool,
    ) -> Result<bool, StoreError> {
        let key = key.into();
        let _gate = self.write_gate.lock();
        let Some(current) = self.get(&key) else {
            return Ok(false);
        };
        if !predicate(&current.value) {
            return Ok(false);
        }
        self.put_unlocked(key, value)?;
        Ok(true)
    }

    fn k8s_object_uid(key: &[u8], value: &[u8]) -> Option<String> {
        if !key.starts_with(b"k8s/") {
            return None;
        }
        let v: serde_json::Value = serde_json::from_slice(value).ok()?;
        v.pointer("/metadata/uid")
            .and_then(serde_json::Value::as_str)
            .filter(|u| !u.is_empty())
            .map(str::to_string)
    }

    /// True when key is absent and value is the same Kubernetes object
    /// (same metadata.uid) that was deleted from it, i.e. a stale write-back.
    /// EndpointSlices, Endpoints, and IPAddresses are regenerated by their
    /// controllers with a deterministic UID derived from the object name, so a
    /// legitimate recreation after deletion carries the same UID as the deleted
    /// object and must not be treated as a stale write-back.
    fn has_deterministic_uid(key: &[u8]) -> bool {
        key.starts_with(b"k8s/discovery.k8s.io/v1/endpointslices/")
            || key.starts_with(b"k8s/v1/endpoints/")
            || key.starts_with(b"k8s/networking.k8s.io/v1/ipaddresses/")
            || (key.starts_with(b"k8s/v1/configmaps/") && key.ends_with(b"/kube-root-ca.crt"))
            || (key.starts_with(b"k8s/v1/serviceaccounts/") && key.ends_with(b"/default"))
            || key.starts_with(b"k8s/v1/events/")
            || key.starts_with(b"k8s/events.k8s.io/v1/events/")
            || key.starts_with(b"k8s/v1/nodes/")
            || key.starts_with(b"k8s/v1/persistentvolumes/")
            || key.starts_with(b"k8s/storage.k8s.io/v1/storageclasses/")
            || key.starts_with(b"k8s/storage.k8s.io/v1/csidrivers/")
            || key.starts_with(b"k8s/snapshot.storage.k8s.io/v1/volumesnapshotclasses/")
            || key.starts_with(b"k8s/snapshot.storage.k8s.io/v1/volumesnapshotcontents/")
    }

    fn is_stale_resurrection(&self, key: &[u8], value: &[u8]) -> bool {
        if !key.starts_with(b"k8s/") || Self::has_deterministic_uid(key) {
            return false;
        }
        let tomb = {
            let map = self.deleted_uids.lock();
            match map.get(key) {
                Some(uid) => uid.clone(),
                None => return false,
            }
        };
        if self.get_raw(key).is_some() {
            return false;
        }
        Self::k8s_object_uid(key, value).as_deref() == Some(tomb.as_str())
    }

    fn remember_deleted_uid(&self, key: &[u8], previous: Option<&Bytes>) {
        if !key.starts_with(b"k8s/") {
            return;
        }
        let Some(prev) = previous else {
            return;
        };
        if let Some(uid) = Self::k8s_object_uid(key, prev) {
            let mut map = self.deleted_uids.lock();
            if map.len() > 65_536 {
                map.clear();
            }
            map.insert(Bytes::copy_from_slice(key), uid);
        }
    }

    /// Direct local in-memory Put + async WAL enqueue, bypassing any attached replicator.
    /// Used by Raft state-machine apply and static startup seeding.
    pub fn put_local(
        &self,
        key: impl Into<Bytes>,
        value: impl Into<Bytes>,
    ) -> Result<WriteReceipt, StoreError> {
        let key = key.into();
        let raw_input = value.into();
        let (value, watch_value) = self.prepare_value_for_storage(&key, raw_input)?;
        let idx = shard_index(&key);

        let (rev, token, became_live) = {
            let mut shard = self.shards[idx].0.write();
            let rev = self.revision.0.fetch_add(1, Ordering::AcqRel) + 1;

            let (create_rev, version, became_live) = if let Some(slot) = shard.get_mut(key.as_ref())
            {
                let (cr, ver, live) = match &slot.current {
                    Some(prev) => (prev.create_revision, prev.version + 1, false),
                    None => {
                        self.live_keys.0.fetch_add(1, Ordering::Relaxed);
                        (rev, 1, true)
                    }
                };
                let entry = Entry {
                    key: key.clone(),
                    value: value.clone(),
                    create_revision: cr,
                    mod_revision: rev,
                    version: ver,
                };
                if self.keep_history {
                    push_history(
                        slot,
                        &key,
                        VersionEntry {
                            revision: rev,
                            entry: Some(entry.clone()),
                        },
                    );
                }
                slot.current = Some(entry);
                (cr, ver, live)
            } else {
                self.live_keys.0.fetch_add(1, Ordering::Relaxed);
                let entry = Entry {
                    key: key.clone(),
                    value: value.clone(),
                    create_revision: rev,
                    mod_revision: rev,
                    version: 1,
                };
                let mut history = Vec::new();
                if self.keep_history {
                    history.push(VersionEntry {
                        revision: rev,
                        entry: Some(entry.clone()),
                    });
                }
                shard.insert(
                    key.clone(),
                    KeySlot {
                        current: Some(entry),
                        history,
                    },
                );
                (rev, 1, true)
            };
            let _ = (create_rev, version);

            let token = self.wal.append_put(rev, key.clone(), value.clone())?;
            (rev, token, became_live)
        };

        if became_live {
            self.prefix_index.insert(key.clone());
        }

        if self.watches.has_watchers() {
            self.watches
                .emit(WatchEventKind::Put, key, Some(watch_value), rev);
        }

        Ok(WriteReceipt {
            revision: rev,
            token,
        })
    }

    /// Raw in-memory Get returning the exact persisted value bytes (ciphertext if encrypted).
    #[inline]
    pub fn get_raw(&self, key: &[u8]) -> Option<Entry> {
        let idx = shard_index(key);
        let shard = self.shards[idx].0.read();
        shard.get(key).and_then(|slot| slot.current.clone())
    }

    /// Hot-path 100% in-memory Get with transparent Secrets decryption.
    #[inline]
    pub fn get(&self, key: &[u8]) -> Option<Entry> {
        let entry = self.get_raw(key)?;
        self.decrypt_entry(entry).ok()
    }

    /// Checked Get that surfaces decryption or AEAD authentication errors explicitly.
    pub fn get_checked(&self, key: &[u8]) -> Result<Option<Entry>, StoreError> {
        let Some(entry) = self.get_raw(key) else {
            return Ok(None);
        };
        self.decrypt_entry(entry).map(Some)
    }

    /// Hot-path MVCC point-in-time Get at `target_revision`. Zero disk I/O.
    pub fn get_at_revision(&self, key: &[u8], target_revision: u64) -> Option<Entry> {
        let idx = shard_index(key);
        let shard = self.shards[idx].0.read();
        let slot = shard.get(key)?;
        let entry = if !self.keep_history {
            slot.current
                .as_ref()
                .filter(|e| e.mod_revision <= target_revision)
                .cloned()?
        } else {
            let pos = slot
                .history
                .partition_point(|v| v.revision <= target_revision);
            if pos == 0 {
                return None;
            }
            slot.history[pos - 1].entry.clone()?
        };
        drop(shard);
        self.decrypt_entry(entry).ok()
    }

    /// Hot-path in-memory Delete + non-blocking async WAL enqueue.
    /// Routes through the attached `WriteReplicator` when running in replicated HA mode.
    /// Returns `Ok(None)` if the key does not currently exist.
    pub fn delete(&self, key: &[u8]) -> Result<Option<WriteReceipt>, StoreError> {
        let _gate = self.write_gate.lock();
        if let Some(rep) = self.replicator.get() {
            return rep.delete(key);
        }
        self.delete_local(key)
    }

    /// Direct local in-memory Delete + async WAL enqueue, bypassing any attached replicator.
    /// Used by Raft state-machine apply.
    pub fn delete_local(&self, key: &[u8]) -> Result<Option<WriteReceipt>, StoreError> {
        let previous = if key.starts_with(b"k8s/") {
            self.get_raw(key).map(|e| e.value)
        } else {
            None
        };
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
                push_history(
                    slot,
                    &key_bytes,
                    VersionEntry {
                        revision: rev,
                        entry: None,
                    },
                );
            }
            let token = self.wal.append_delete(rev, key_bytes.clone())?;
            WriteReceipt {
                revision: rev,
                token,
            }
        };

        self.prefix_index.remove(key);
        if previous.is_some() {
            self.remember_deleted_uid(key, previous.as_ref());
        }

        if self.watches.has_watchers() {
            self.watches
                .emit(WatchEventKind::Delete, key_bytes, None, receipt.revision);
        }

        Ok(Some(receipt))
    }

    /// Raw in-memory prefix scan returning persisted value bytes without decryption.
    pub fn list_prefix_raw(&self, prefix: &[u8]) -> Vec<Entry> {
        let (keys, already_sorted) = self.prefix_index.keys_with_prefix(prefix);
        let mut results = Vec::with_capacity(keys.len());
        let _ = advise_hugepage_vec_capacity(&results);
        for k in &keys {
            let idx = shard_index(k);
            let shard = self.shards[idx].0.read();
            if let Some(entry) = shard.get(k.as_ref()).and_then(|slot| slot.current.as_ref()) {
                results.push(entry.clone());
            }
        }
        if !already_sorted {
            results.sort_by(|a, b| a.key.cmp(&b.key));
        }
        results
    }

    /// Hot-path 100% in-memory prefix scan using the bucketed prefix index, returned sorted by key.
    pub fn list_prefix(&self, prefix: &[u8]) -> Vec<Entry> {
        let raw = self.list_prefix_raw(prefix);
        if self.secrets_encryptor.is_none() {
            return raw;
        }
        raw.into_iter()
            .filter_map(|entry| self.decrypt_entry(entry).ok())
            .collect()
    }

    /// Returns a reference to the attached `SecretsEncryptor`, if enabled.
    pub fn secrets_encryptor(&self) -> Option<&Arc<SecretsEncryptor>> {
        self.secrets_encryptor.as_ref()
    }

    /// Inspects encryption status across all configured Secret resource prefixes.
    pub fn secrets_encryption_status(&self) -> SecretsEncryptionStatus {
        let prefixes: Vec<String> = self
            .secrets_encryptor
            .as_ref()
            .map(|e| e.resource_prefixes().to_vec())
            .unwrap_or_else(|| vec![DEFAULT_SECRETS_PREFIX.to_string()]);

        let mut total_count = 0usize;
        let mut encrypted_count = 0usize;
        let mut plaintext_count = 0usize;
        let mut by_key_id: BTreeMap<String, usize> = BTreeMap::new();

        for p in &prefixes {
            for entry in self.list_prefix_raw(p.as_bytes()) {
                total_count += 1;
                if let Some(hdr) = SecretsEncryptor::parse_header(&entry.value) {
                    encrypted_count += 1;
                    *by_key_id.entry(hdr.key_id).or_insert(0) += 1;
                } else {
                    plaintext_count += 1;
                }
            }
        }

        SecretsEncryptionStatus {
            enabled: self.secrets_encryptor.is_some(),
            provider: self
                .secrets_encryptor
                .as_ref()
                .map(|e| e.primary_provider_name().to_string()),
            primary_key_id: self.secrets_encryptor.as_ref().map(|e| e.primary_key_id()),
            configured_key_ids: self
                .secrets_encryptor
                .as_ref()
                .map(|e| e.all_key_ids())
                .unwrap_or_default(),
            cipher: self
                .secrets_encryptor
                .as_ref()
                .map(|e| e.cipher().as_str().to_string()),
            resource_prefixes: prefixes,
            total_count,
            encrypted_count,
            plaintext_count,
            by_key_id,
        }
    }

    /// Zero-downtime re-encryption of all stored Secret objects to the active primary key,
    /// followed by WAL compaction via `snapshot()` so zero plaintext or retired-key secret
    /// bytes remain on disk.
    pub fn rotate_encrypted_count(&self) -> Result<RotationReport, StoreError> {
        let Some(enc) = &self.secrets_encryptor else {
            return Err(StoreError::Encryption(
                EncryptionError::NoProvidersConfigured,
            ));
        };
        let prefixes = enc.resource_prefixes().to_vec();
        let mut total_scanned = 0usize;
        let mut rotated_count = 0usize;
        let mut already_current_count = 0usize;

        for p in &prefixes {
            for entry in self.list_prefix_raw(p.as_bytes()) {
                total_scanned += 1;
                if !enc.needs_rotation(&entry.value) {
                    already_current_count += 1;
                    continue;
                }
                let key_str = std::str::from_utf8(&entry.key).unwrap_or("");
                let plain = enc.decrypt(key_str, &entry.value)?;
                self.put(entry.key, Bytes::from(plain))?;
                rotated_count += 1;
            }
        }

        // Flush and compact WAL so old plaintext/retired-key WAL frames are purged from disk.
        self.snapshot()?;

        // Verify zero plaintext secrets remain.
        let status = self.secrets_encryption_status();
        Ok(RotationReport {
            primary_provider: enc.primary_provider_name().to_string(),
            primary_key_id: enc.primary_key_id(),
            total_scanned,
            rotated_count,
            already_current_count,
            remaining_plaintext: status.plaintext_count,
        })
    }

    /// Subscribes to real-time Put/Delete events matching `prefix`.
    pub fn watch(&self, prefix: impl Into<Bytes>) -> WatchStream {
        self.watches.subscribe(prefix.into())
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

    /// Stages all live entries matching `prefix` into a contiguous `HugePageBuffer`
    /// (`len_u32 || key || len_u32 || value` records), using 2 MiB-aligned `MADV_HUGEPAGE`
    /// mappings automatically when the estimated staging size reaches `HUGE_PAGE_THRESHOLD`.
    pub fn stage_prefix_snapshot(&self, prefix: &[u8]) -> HugePageBuffer {
        let entries = self.list_prefix(prefix);
        let estimated: usize = entries
            .iter()
            .map(|e| 8 + e.key.len() + e.value.len())
            .sum();
        let mut buf = HugePageBuffer::with_capacity(estimated);
        for e in &entries {
            buf.extend_from_slice(&(e.key.len() as u32).to_le_bytes());
            buf.extend_from_slice(&e.key);
            buf.extend_from_slice(&(e.value.len() as u32).to_le_bytes());
            buf.extend_from_slice(&e.value);
        }
        buf
    }

    /// Persists an atomic point-in-time snapshot and compacts the WAL + old MVCC history.
    pub fn snapshot(&self) -> Result<SnapshotStats, StoreError> {
        // Ensure all preceding mutations are durable before snapshotting.
        self.wal.flush()?;

        let snap_rev = self.revision.0.load(Ordering::Acquire);
        let mut entries = Vec::with_capacity(self.live_keys.0.load(Ordering::Relaxed));
        let _ = advise_hugepage_vec_capacity(&entries);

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
    fn pod_log_snapshots_keep_only_the_newest_history_version() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let key: &[u8] = b"pod_logs/default/e2e/conformance";
        let mut first = 0;
        let mut last = 0;
        for i in 0..200u32 {
            let value = format!("snapshot-{i}-{}", "x".repeat(4096));
            let receipt = store.put(key, value.clone().into_bytes()).unwrap();
            if i == 0 {
                first = receipt.revision;
            }
            last = receipt.revision;
        }
        // The current log snapshot stays readable.
        let current = store.get(key).unwrap();
        assert!(current.value.starts_with(b"snapshot-199-"));
        assert_eq!(current.mod_revision, last);
        // Superseded snapshots are not retained, so memory does not grow with
        // the total number of log syncs.
        assert!(
            store.get_at_revision(key, first).is_none(),
            "old pod log snapshots must not be retained"
        );
        assert!(store.get_at_revision(key, last).is_some());

        // Ordinary keys keep their MVCC history.
        let a = store.put("pods/default/web-1", "v1").unwrap();
        store.put("pods/default/web-1", "v2").unwrap();
        assert_eq!(
            store
                .get_at_revision(b"pods/default/web-1", a.revision)
                .unwrap()
                .value,
            Bytes::from_static(b"v1")
        );

        // Recovery from the WAL applies the same bound.
        store.flush().unwrap();
        drop(store);
        let reopened = Store::open(dir.path(), StoreConfig::default()).unwrap();
        assert!(
            reopened
                .get(key)
                .unwrap()
                .value
                .starts_with(b"snapshot-199-")
        );
        assert!(reopened.get_at_revision(key, first).is_none());
        assert_eq!(
            reopened
                .get_at_revision(b"pods/default/web-1", a.revision)
                .unwrap()
                .value,
            Bytes::from_static(b"v1")
        );
    }

    #[test]
    fn crud_prefix_and_mvcc_history() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        let r1 = store.put("pods/default/web-1", "v1").unwrap();
        let r2 = store.put("pods/default/web-1", "v2").unwrap();
        let r3 = store.put("pods/default/api-1", "running").unwrap();
        let _r4 = store.put("nodes/node-1", "ready").unwrap();

        let latest = store.get(b"pods/default/web-1").unwrap();
        assert_eq!(latest.value, Bytes::from_static(b"v2"));
        assert_eq!(latest.create_revision, r1.revision);
        assert_eq!(latest.mod_revision, r2.revision);
        assert_eq!(latest.version, 2);

        let hist = store
            .get_at_revision(b"pods/default/web-1", r1.revision)
            .unwrap();
        assert_eq!(hist.value, Bytes::from_static(b"v1"));

        let pods = store.list_prefix(b"pods/default/");
        assert_eq!(pods.len(), 2);
        assert_eq!(pods[0].key, Bytes::from_static(b"pods/default/api-1"));
        assert_eq!(pods[1].key, Bytes::from_static(b"pods/default/web-1"));

        let del = store.delete(b"pods/default/api-1").unwrap().unwrap();
        assert!(store.get(b"pods/default/api-1").is_none());
        assert!(
            store
                .get_at_revision(b"pods/default/api-1", r3.revision)
                .is_some()
        );
        assert!(
            store
                .get_at_revision(b"pods/default/api-1", del.revision)
                .is_none()
        );
        assert_eq!(store.list_prefix(b"pods/default/").len(), 1);
    }

    #[test]
    fn prefix_index_handles_flat_keys_deletes_and_reinsert() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        store.put("alpha", "1").unwrap();
        store.put("alpha/sub1", "2").unwrap();
        store.put("alpha/sub2", "3").unwrap();
        store.put("beta/sub1", "4").unwrap();

        assert_eq!(store.list_prefix(b"").len(), 4);
        let a_keys: Vec<_> = store
            .list_prefix(b"al")
            .into_iter()
            .map(|e| e.key)
            .collect();
        assert_eq!(
            a_keys,
            vec![
                Bytes::from_static(b"alpha"),
                Bytes::from_static(b"alpha/sub1"),
                Bytes::from_static(b"alpha/sub2"),
            ]
        );

        let sub = store.list_prefix(b"alpha/");
        assert_eq!(sub.len(), 2);
        store.delete(b"alpha/sub1").unwrap();
        assert_eq!(store.list_prefix(b"alpha/").len(), 1);

        // Reinsert deleted key must reappear in prefix index.
        store.put("alpha/sub1", "reborn").unwrap();
        let sub_after = store.list_prefix(b"alpha/");
        assert_eq!(sub_after.len(), 2);
        assert_eq!(sub_after[0].value, Bytes::from_static(b"reborn"));
    }

    #[tokio::test]
    async fn watch_stream_filters_by_prefix_and_routes_buckets() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        let mut pod_watcher = store.watch("pods/");
        let mut global_watcher = store.watch("");

        store.put("nodes/n1", "ok").unwrap();
        store.put("pods/p1", "pending").unwrap();
        store.delete(b"pods/p1").unwrap();

        let ev1 = pod_watcher.recv().await.unwrap();
        assert_eq!(ev1.kind, WatchEventKind::Put);
        assert_eq!(ev1.key, Bytes::from_static(b"pods/p1"));
        assert_eq!(ev1.value, Some(Bytes::from_static(b"pending")));

        let ev2 = pod_watcher.recv().await.unwrap();
        assert_eq!(ev2.kind, WatchEventKind::Delete);
        assert_eq!(ev2.key, Bytes::from_static(b"pods/p1"));
        assert_eq!(ev2.value, None);

        // Global watcher receives all 3 events.
        let g1 = global_watcher.recv().await.unwrap();
        let g2 = global_watcher.recv().await.unwrap();
        let g3 = global_watcher.recv().await.unwrap();
        assert_eq!(g1.key, Bytes::from_static(b"nodes/n1"));
        assert_eq!(g2.key, Bytes::from_static(b"pods/p1"));
        assert_eq!(g3.kind, WatchEventKind::Delete);

        drop(pod_watcher);
        drop(global_watcher);
        assert!(!store.watches.has_watchers());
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
        assert_eq!(reopened.list_prefix(b"svc/").len(), 2000);
        for t in 0..8 {
            for i in 0..250 {
                let k = format!("svc/t{t}/k{i:04}");
                let expected = format!("payload-{t}-{i}");
                let got = reopened.get(k.as_bytes()).expect("missing recovered key");
                assert_eq!(got.value, Bytes::from(expected));
            }
        }
    }

    #[test]
    fn stage_prefix_snapshot_uses_hugepage_buffer_above_threshold() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let payload = Bytes::from(vec![0x5Au8; 64 * 1024]);
        for i in 0..40u32 {
            store
                .put(format!("snap/blob/{i:03}"), payload.clone())
                .unwrap();
        }
        let staged = store.stage_prefix_snapshot(b"snap/blob/");
        assert!(staged.len() > HUGE_PAGE_THRESHOLD);
        #[cfg(target_os = "linux")]
        {
            assert_ne!(staged.backing(), BackingKind::HeapVec);
            assert!(staged.is_hugepage_aligned());
        }
    }

    #[test]
    fn stale_write_back_cannot_resurrect_deleted_k8s_object_but_deterministic_uid_recreation_works()
    {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let dep_key = b"k8s/apps/v1/deployments/hm-harbor/hm-harbor-core".to_vec();
        let dep = br#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"hm-harbor-core","uid":"dep-uid-1"}}"#.to_vec();
        store.put(dep_key.clone(), dep.clone()).unwrap();
        store.delete(&dep_key).unwrap();
        // A stale controller write carrying the deleted object's UID is dropped.
        store.put(dep_key.clone(), dep.clone()).unwrap();
        assert!(
            store.get(&dep_key).is_none(),
            "stale write resurrected a deleted Deployment"
        );
        // A newly created object with a fresh UID is accepted.
        let dep2 = br#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"hm-harbor-core","uid":"dep-uid-2"}}"#.to_vec();
        store.put(dep_key.clone(), dep2).unwrap();
        assert!(store.get(&dep_key).is_some());

        // EndpointSlices are recreated by their controller with the same deterministic UID.
        let eps_key = b"k8s/discovery.k8s.io/v1/endpointslices/default/web".to_vec();
        let eps = br#"{"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"web","uid":"es-default-web"}}"#.to_vec();
        store.put(eps_key.clone(), eps.clone()).unwrap();
        store.delete(&eps_key).unwrap();
        store.put(eps_key.clone(), eps).unwrap();
        assert!(
            store.get(&eps_key).is_some(),
            "EndpointSlice recreation was blocked"
        );

        // Namespace bootstrap resources (kube-root-ca.crt and default ServiceAccount)
        // also use deterministic synthetic UIDs and must recreate cleanly after namespace
        // deletion/recreation or explicit ConfigMap deletion.
        let ca_key = b"k8s/v1/configmaps/conformance/kube-root-ca.crt".to_vec();
        let ca = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"kube-root-ca.crt","namespace":"conformance","uid":"cm-conformance-ca"}}"#.to_vec();
        store.put(ca_key.clone(), ca.clone()).unwrap();
        store.delete(&ca_key).unwrap();
        store.put(ca_key.clone(), ca).unwrap();
        assert!(
            store.get(&ca_key).is_some(),
            "kube-root-ca.crt recreation was blocked"
        );

        let sa_key = b"k8s/v1/serviceaccounts/conformance/default".to_vec();
        let sa = br#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"default","namespace":"conformance","uid":"sa-conformance-default"}}"#.to_vec();
        store.put(sa_key.clone(), sa.clone()).unwrap();
        store.delete(&sa_key).unwrap();
        store.put(sa_key.clone(), sa).unwrap();
        assert!(
            store.get(&sa_key).is_some(),
            "default ServiceAccount recreation was blocked"
        );
    }
}
