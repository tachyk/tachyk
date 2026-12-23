# In-Memory MVCC State Store, Async `io_uring` WAL & PITR Backups (`tachyk-store`, `tachyk-wal`)

## 1. Overview & Target Metrics

- **`tachyk-store`:** 100% RAM-resident, 64-shard MVCC key-value and resource store with segmented prefix indexing, prefix-routed watch streams, and 2 MiB hugepage staging buffers.
- **`tachyk-wal`:** Binary, CRC32-protected write-ahead log with a background group-commit `io_uring` writer, atomic snapshots, crash recovery with torn-tail truncation, and S3-compatible Point-in-Time Recovery (PITR) backups.
- **Target latency:** In-memory `get` p50 < 1 µs, hot-path `put` p50 < 5 µs, durable group-committed `put` bound only by storage sync latency.

## 2. Sharded In-Memory MVCC Store (`tachyk-store`)

- **64-shard `hashbrown` layout (`NUM_SHARDS = 64`):**
  - Keys are partitioned across 64 cache-line-aligned shards (`#[repr(align(64))]`) using `hashbrown::HashMap` with `foldhash` for O(1) lookup and minimal allocator overhead.
  - Each `KeySlot` stores `current: Option<Entry>` (`key`, `value`, `create_revision`, `mod_revision`, `version`) plus optional MVCC history for `get_at_revision` (compactable on snapshot or disabled via `--no-history`).
  - A segmented prefix index accelerates `list_prefix` scans without locking all shards globally, and a prefix-routed watch registry delivers `WatchEvent` notifications only to subscribers whose prefix matches (zero-cost fast path when no watchers are registered).
  - Keys and values use refcounted `bytes::Bytes` for zero-copy reads and watch fan-out.
- **2 MiB hugepage staging buffers (`tachyk-store/src/hugepage.rs`):**
  - `HugePageBuffer` allocates 2 MiB-aligned (`HUGE_PAGE_SIZE = 2 MiB`) anonymous mmap regions with `MADV_HUGEPAGE` (THP) for large snapshots and bulk buffers, falling back transparently to standard pages when hugepages are unavailable.

## 3. Async Group-Commit WAL & `io_uring` Backend (`tachyk-wal/src/backend.rs`, `format.rs`)

- **Binary format:**
  - 12-byte WAL header: magic `b"TKWL"` | `version = 1` | `flags = 0`.
  - Per-mutation frame: `payload_len: u32` | `crc32: u32` (`crc32fast`) | `op: u8` (`Put`/`Delete`) | `revision: u64` | `key_len: u32` | `val_len: u32` | `key` | `val`.
- **Background group-commit writer:**
  - Hot-path `put`/`delete` never performs disk I/O; records are pushed onto a lock-free `crossbeam-channel` and drained in batches (up to `max_batch_bytes`) by a dedicated writer thread.
  - Waiters block asynchronously via `wait_durable(rev).await` (`tokio::sync::watch`) until the batch sync completes.
- **`WalIoBackend` (`io_uring` + portable fallback):**
  - Probes `IoUringSqpoll` (`IORING_SETUP_SQPOLL`), then `IoUring` (with `IORING_SETUP_DEFER_TASKRUN` on Linux 6.1+), then `PwriteFdatasync`.
  - Uses pre-zeroed, `fallocate`-extended WAL segments, 1 MiB page-aligned registered buffers (`AlignedBuffer`, `IORING_OP_WRITE_FIXED`), linked `IORING_OP_FSYNC` (`IORING_FSYNC_DATASYNC`) SQEs, sector-aligned `O_DIRECT` (`DIRECT_IO_ALIGN = 4096`) with automatic buffered fallback, and runtime-probed `RWF_DSYNC`, `RWF_DONTCACHE`, and `RWF_ATOMIC` (`statx STATX_WRITE_ATOMIC`) reported via `WalKernelCaps`.
- **Snapshots & crash recovery:**
  - Atomic binary snapshots (`b"TKSN"` header + payload CRC32) written via `snapshot.tmp -> sync_all -> rename -> dir sync_all`, followed by WAL compaction.
  - Recovery loads `snapshot.bin`, replays valid WAL frames with `revision > snapshot_rev`, treats a preallocated zero tail as clean EOF, and truncates genuine torn tails cleanly while flagging mid-file CRC32 corruption.

## 4. S3-Compatible Backup & Point-in-Time Recovery (`tachyk-wal/src/pitr.rs`)

- **Object backends (`ObjectBackend` trait):**
  - `S3Backend`: pure-Rust AWS Signature Version 4 signer (`sign_sigv4`) supporting AWS S3 and S3-compatible endpoints (`s3://bucket/prefix`, custom endpoint/region/credentials via environment).
  - `LocalFsBackend`: local filesystem archive backend (`file:///path/to/backup`) for air-gapped or single-host backups.
- **Archive & verification:** Archives snapshots (`ArchivedSnapshotMeta`), incremental WAL segments (`ArchivedSegmentMeta`), and a JSON `BackupManifest` with CRC32 integrity verification on restore.
- **Point-in-time restore:**
  - `restore_to_revision`: restores the base snapshot plus WAL frames up to an exact inclusive MVCC revision.
  - `restore_to_timestamp`: parses an RFC 3339 timestamp (`parse_rfc3339_unix_secs`) and restores cluster state as of that point in time.

## 5. CLI Commands & Verification

- `tachyk put|get|delete|list|watch|status|snapshot|bench ...`
- `tachyk backup --dest <s3://bucket/prefix | file:///path/to/backup>`
- `tachyk restore --src <s3://bucket/prefix | file:///path/to/backup> [--target-rev <N> | --target-time <RFC3339>]`
- Verified by unit, `SIGKILL` crash-recovery, torn-tail, `O_DIRECT`/`io_uring`, and S3/local PITR round-trip tests in `crates/tachyk-wal/` and `crates/tachyk-store/`.
