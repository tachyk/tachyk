# In-Memory MVCC State Store, Async Group-Commit WAL & PITR Backups (`tachyk-store`, `tachyk-wal`)

## 1. Overview & Target Metrics

- **`tachyk-store`:** 100% RAM-resident, 64-shard MVCC key-value and resource store with segmented prefix indexing, prefix-routed watch streams, and 2 MiB hugepage staging buffers.
- **`tachyk-wal`:** Binary, CRC32-protected write-ahead log with a background group-commit writer (`pwrite+fdatasync` by default, optional `io_uring`), atomic snapshots, crash recovery with torn-tail truncation, and S3-compatible Point-in-Time Recovery (PITR) backups.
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
- **`WalIoBackend` (`pwrite+fdatasync` by default, optional `io_uring`):**
  - Uses `PwriteFdatasync` by default (`WalConfig::enable_io_uring = false`). Only `--enable-io-uring` (`TACHYK_ENABLE_IO_URING=true`) or an equivalent library configuration opts in to `io_uring`; see [Linux Kernel Security Hardening](kernel-security.md).
  - When opted in, probes `IoUringSqpoll` (`IORING_SETUP_SQPOLL`), then `IoUring` (with `IORING_SETUP_DEFER_TASKRUN` on Linux 6.1+), then `PwriteFdatasync`.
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

## 5. Read-Only WAL Replay & Incident Timelines (`tachyk-wal/src/replay.rs`)

- **Strict read-only inspection:** `tachyk replay` reads `snapshot.bin` and `wal.log` (including KMS-encrypted segments via `kms_from_env()`) or local PITR backup archives (`manifest.json` + `snapshots/` + `segments/`) without ever mutating, truncating, or writing into the source directory. Torn WAL tails are reported in the output without altering `wal.log`.
- **Filtering & output:** Supports inclusive `--from-rev`/`--to-rev` MVCC revision bounds, `--from-time`/`--to-time` RFC 3339 timestamp bounds, `--filter-prefix`, and `--format table|json`.
- **Sandboxed snapshot export:** `--export-snapshot <path>` writes a CRC32-verified binary `tachyk-wal` snapshot of the reconstructed state at the end of the replay window (atomically via temp-file + rename, refusing to write inside the source WAL directory).

## 6. Live Workload & Cluster State Migration (`tachyk migrate`)

- **Node-to-node migration (`tachyk migrate node`):**
  - Validates destination capacity, labels, node affinity, and taints/tolerations before mutating state (`--dry-run` prints the plan with zero writes).
  - Cordons the source node with `node.kubernetes.io/unschedulable:NoSchedule`, drains active pods (retargeting to `--to <node>` or marking `Pending` for the live scheduler), and polls readiness (`--timeout-secs`, `--require-running`).
  - Automatically rolls back every mutated pod and uncordons the source node (unless `--keep-cordoned`) on any write error or readiness timeout.
- **Cluster-to-cluster migration (`tachyk migrate cluster`):**
  - Transfers namespace-scoped (`--namespace`), prefix-scoped (`--prefix`), or full cluster state between live `tachyk serve` endpoints or `file://` data directories.
  - Supports `--dry-run` key diffs, default-on post-transfer SHA-256 + CRC32 readback verification, JSON audit bundle export (`--export-bundle`), and `--atomic-cutover` (pre-migration destination snapshot, automatic destination rollback on error, durable cutover marker under `_tachyk/migrations/`, and optional `--cutover-drain-source`).

## 7. CLI Commands & Verification

- `tachyk put|get|delete|list|watch|status|snapshot|bench ...`
- `tachyk backup --dest <s3://bucket/prefix | file:///path/to/backup>`
- `tachyk restore --src <s3://bucket/prefix | file:///path/to/backup> [--target-rev <N> | --target-time <RFC3339>]`
- `tachyk replay [--wal-dir <path>] [--from-rev <N>] [--to-rev <N>] [--from-time <RFC3339>] [--to-time <RFC3339>] [--filter-prefix <pfx>] [--format table|json] [--export-snapshot <path>]`
- `tachyk migrate node --from <node> [--to <node>] [--namespace <ns>] [--dry-run] [--timeout-secs <N>] [--require-running] [--format table|json]`
- `tachyk migrate cluster --from <endpoint> --to <endpoint> [--namespace <ns>] [--prefix <pfx>] [--dry-run] [--atomic-cutover] [--cutover-drain-source] [--export-bundle <path>] [--format table|json]`
- Verified by unit, `SIGKILL` crash-recovery, torn-tail, `O_DIRECT`/`io_uring`, S3/local PITR, read-only WAL replay, and live multi-daemon migration tests in `crates/tachyk-wal/`, `crates/tachyk-store/`, and `crates/tachyk-cli/tests/migrate_replay_e2e.rs`.
