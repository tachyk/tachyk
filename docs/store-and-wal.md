# Module Spec: In-Memory State Store & Async WAL (`store-and-wal`)

> **Status:** Module 1 (`tachyk-wal`, `tachyk-store`, `tachyk-cli`)
> **Date:** 2026-12-23

---

## 1. Goal & Target Metrics

- **Scope:**
  The central state and persistence layer of `tachyk`:
  1. `tachyk-store`: a 100 % RAM-resident, sharded MVCC key-value/resource store with an event-driven watch engine (replaces the `etcd` hot path).
  2. `tachyk-wal`: a binary, CRC32-protected write-ahead log with an async background group-commit writer, atomic snapshots and crash recovery including torn-tail cleanup (zero data loss for acknowledged state without blocking the hot path).
  3. `tachyk-cli`: the first executable CLI (`tachyk`) for CRUD operations, status queries and reproducible release benchmarks.
- **Target latency (p50 / p99):**
  - In-memory read (`get`): p50 < 1 µs, p99 < 5 µs
  - Hot-path write (`put`, async WAL enqueue): p50 < 5 µs, p99 < 25 µs
  - Durable group-committed write (`put` + `wait_durable` under concurrency): p50 < 5 ms, p99 < 15 ms (SSD/virtio-blk, bound by `fdatasync`)
- **Target throughput:**
  - In-memory reads: > 1.000.000 ops/s (multi-threaded)
  - Hot-path writes (async WAL): > 200.000 ops/s
  - Durable group-committed writes: > 10.000 ops/s (parallel threads through group commit)
- **Memory budget (RAM):**
  - Minimal per-key overhead (< 256 bytes of metadata per entry plus key/value bytes), no double buffering from JSON serialization.

---

## 2. Hot Path (In-Memory)

- **Data structures & memory layout:**
  - **Sharded MVCC store (`NUM_SHARDS = 64`):**
    - Partitioned by FNV-1a-64 hash of the key (`hash & 63`).
    - Each shard holds a `parking_lot::RwLock<BTreeMap<Bytes, KeySlot>>`.
    - `KeySlot` stores the current state (`current: Option<Entry>`) for O(1) access after lookup plus a compact MVCC history (`history: Vec<VersionEntry>`) for historical reads (`get_at_revision`), which can be compacted up to `snapshot_rev` on snapshot.
    - `Entry` holds `key: Bytes`, `value: Bytes`, `create_revision: u64`, `mod_revision: u64`, `version: u64`.
    - Global monotonic revision counter: `AtomicU64` (`revision`), plus `AtomicUsize` (`live_keys`).
  - **Event-driven watch engine:**
    - Built on `tokio::sync::broadcast::Sender<WatchEvent>` (ring buffer, e.g. capacity 8192).
    - Zero-cost fast path: when `receiver_count() == 0`, no `WatchEvent` is created or cloned.
    - `WatchStream` filters events on the client side by byte prefix (`key.starts_with(&prefix)`).
- **Concurrency / locking:**
  - No global lock on data operations: reads and writes on different shards run fully in parallel.
  - A `parking_lot::RwLock` per shard avoids syscalls when uncontended and allows any number of concurrent readers per shard.
  - On `put`/`delete` the shard write lock is held while the next revision is taken via `AtomicU64::fetch_add(1, AcqRel)` and the WAL record is pushed into the MPSC channel without blocking. This keeps per-key revisions strictly monotonic and deterministic on recovery.
  - **Guarantee:** no `write()`, `fsync()` or `fdatasync()` ever runs on the request/hot-path thread.
- **Zero-copy / allocation budget:**
  - Keys and values use `bytes::Bytes` (refcounted slices). Reads (`get`) and watch fanout only clone the `Bytes` handle (atomic refcount increment) without copying payloads.
  - No JSON serialization on the hot path or in the WAL; binary framing only.

---

## 3. Durability Path (Async, Zero Data Loss)

- **WAL format & batching / async writer:**
  - **Binary file header (12 bytes):**
    - Magic: `b"TKWL"` (4 B) | Version: `u32 = 1` (4 B, LE) | Flags: `u32 = 0` (4 B, LE).
  - **Frame format per mutation:**
    - `payload_len: u32` (LE) | `crc32: u32` (LE, `crc32fast`) | `payload: [u8; payload_len]`
    - Payload layout: `op: u8` (`1 = Put`, `2 = Delete`) | `revision: u64` (LE) | `key_len: u32` (LE) | `val_len: u32` (LE) | `key` | `val`.
  - **Background group-commit writer:**
    - A dedicated OS background thread drains all pending `WalRecord`s from a lock-free MPSC channel (`crossbeam_channel`) in one go (`recv()` + `try_recv()` drain up to `max_batch_bytes`, default 512 KiB).
    - All records of a batch are encoded into a reused `Vec<u8>` buffer, written with a single `write_all()` and persisted with `file.sync_data()` (`fdatasync`).
    - After a successful `fdatasync`, `durable_rev: AtomicU64` (Release) is updated and all waiters are notified via `(Mutex<u64>, Condvar)` and `tokio::sync::watch::Sender<u64>`.
    - *Note on evolution:* in module 1 the writer uses a dedicated OS thread with batched `write_all` + `fdatasync`. The interface is encapsulated so a later optimization step can swap in Linux `io_uring` (`IORING_OP_WRITE` + `IORING_OP_FSYNC`) without an API break.
- **Snapshot strategy:**
  - Atomic snapshot: all live entries at the consistent revision `snapshot_rev` are written in binary to `snapshot.tmp` (header `b"TKSN"` + version + `snapshot_rev` + `entry_count` + `payload_crc32`), persisted with `sync_all()`, atomically renamed to `snapshot.bin` and anchored in the directory with `dir.sync_all()`.
  - The WAL is then rotated/compacted (only entries with `revision > snapshot_rev` remain, or a fresh WAL header after a full flush).
- **Crash recovery:**
  1. Open `<data_dir>`: if `snapshot.bin` exists, check magic/version/CRC32 and load all snapshot entries into the in-memory store (`base_rev = snapshot_rev`).
  2. If `wal.log` exists: check the header, read frames sequentially and validate each frame against `crc32`.
  3. Replay valid frames with `revision > base_rev` into the store (idempotent via revision comparison `frame.revision > slot.mod_revision`).
  4. **Torn tail handling:** if the file ends in a partial frame (EOF mid-header/payload) or a CRC32 error after a hard crash (`SIGKILL`/power loss), the WAL file is truncated to the offset of the last valid frame (`set_len(valid_offset)` + `sync_all()`) and the number of truncated bytes is recorded in `RecoveryStats`.
  5. The store is then ready for reads and writes with 0 lost acknowledged entries.

---

## 4. Interfaces & CLI (`tachyk`)

- **Internal Rust traits / API:**
  - `tachyk_wal`:
    - `WalConfig`, `WalOp`, `WalRecord`, `DurabilityToken`, `RecoveryStats`, `SnapshotEntry`
    - `Wal::open(dir, config) -> Result<(Wal, RecoveredState)>`
    - `Wal::append(&self, record: WalRecord) -> Result<DurabilityToken>` (non-blocking hot path)
    - `Wal::durable_revision(&self) -> u64`
    - `Wal::wait_durable_blocking(&self, rev: u64) -> Result<()>`
    - `Wal::wait_durable(&self, rev: u64) -> impl Future<Output = Result<()>>`
    - `Wal::flush(&self) -> Result<u64>`
    - `Wal::write_snapshot(&self, snapshot_rev: u64, entries: &[SnapshotEntry]) -> Result<SnapshotStats>`
  - `tachyk_store`:
    - `StoreConfig`, `Entry`, `WriteReceipt`, `WatchEvent`, `WatchEventKind`, `WatchStream`, `StoreStatus`
    - `Store::open(dir, config) -> Result<Store>`
    - `Store::put(&self, key: impl Into<Bytes>, value: impl Into<Bytes>) -> Result<WriteReceipt>`
    - `Store::get(&self, key: &[u8]) -> Option<Entry>`
    - `Store::get_at_revision(&self, key: &[u8], revision: u64) -> Option<Entry>`
    - `Store::delete(&self, key: &[u8]) -> Result<Option<WriteReceipt>>`
    - `Store::list_prefix(&self, prefix: &[u8]) -> Vec<Entry>`
    - `Store::watch(&self, prefix: impl Into<Bytes>) -> WatchStream`
    - `Store::wait_durable_blocking(&self, rev: u64) -> Result<()>` / `Store::wait_durable(&self, rev: u64)`
    - `Store::flush(&self) -> Result<u64>`
    - `Store::snapshot(&self) -> Result<SnapshotStats>`
    - `Store::status(&self) -> StoreStatus`
- **CLI commands / flags (`tachyk`):**
  - Globales Flag: `--data-dir <PATH>` (Env: `TACHYK_DATA_DIR`, Default: `./.tachyk-data`)
- **CLI commands / flags (`tachyk`):**
  - Global flag: `--data-dir <PATH>` (env: `TACHYK_DATA_DIR`, default: `./.tachyk-data`)
  - `tachyk put <KEY> <VALUE> [--no-wait]`: writes a key/value (by default waits for `wait_durable` before exit)
  - `tachyk get <KEY> [--revision <REV>]`: reads the current or a historical value from the in-memory store
  - `tachyk delete <KEY>`: deletes a key and waits for WAL persistence
  - `tachyk list [PREFIX]`: lists all keys, sorted, with an optional prefix
  - `tachyk status`: shows revision, durable revision, key count, shards, WAL size, snapshot revision and recovery stats
  - `tachyk bench [--ops <N>] [--threads <T>] [--value-size <BYTES>]`: runs reproducible latency, throughput and RSS benchmarks

---

## 5. Tests & Acceptance Criteria

- **Unit/integration tests:**
  - `tachyk-wal`: frame encoding/CRC32 checks, group-commit batching under multithreading, snapshot write & load, WAL compaction, torn-tail corruption (truncated frame + flipped bit at end of file).
  - `tachyk-store`: `put`/`get`/`delete`/`list_prefix`, MVCC `get_at_revision`, concurrent access across all 64 shards, watch stream prefix filtering for `Put` and `Delete`, snapshot followed by WAL entries.
  - `tachyk-cli`: end-to-end CLI commands (`put`, `get`, `list`, `delete`, `status`).
- **Crash/recovery test:**
  - Real process abort test: a child process writes a fixed number of acknowledged entries (`wait_durable`), does not release the target directory cleanly and exits hard via `std::process::abort()` / `SIGKILL`. The test process then reopens the store in the same directory and verifies that **0 acknowledged entries were lost**.
  - Additional torn-tail test: after regular acknowledged entries, partial/corrupt bytes are appended to `wal.log`; on reopen all acknowledged entries must be present and the damaged tail must be truncated cleanly.
- **Benchmark scenario & baseline:**
  - Release build (`cargo build --release`) on this host.
  - Measured: p50, p95, p99, ops/s and RSS (`/proc/self/status`):
    1. In-memory reads (`get`, 1 thread & multi-thread)
    2. Hot-path writes (`put`, async WAL enqueue)
    3. Durable group-committed writes (`put` + `wait_durable`, multi-thread)
    4. Prefix scan (`list_prefix`)
  - Baseline: a synchronous single-write `fdatasync` path (1 write = 1 `fdatasync`, no group commit) plus typical reference numbers for `etcd`/disk-bound key-value stores.
