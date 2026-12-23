# Module Spec: Portable OS/Kernel Tuning Pass (`kernel-tuning`)

> **Status:** Cross-cutting OS/kernel optimization pass (`tachyk-wal`, `tachyk-store`, `tachyk-api`, `tachyk-cli`)
> **Date:** 2026-12-23

---

## 1. Goal & Target Metrics

- **Scope:**
  Get the most out of the Linux kernel **without** losing portability. Every optimization is probed at runtime (`RuntimeCapabilities`) and falls back silently, without crashing, to the default path in unprivileged containers, seccomp sandboxes or other OS versions.
- **Target metrics (before vs. after on the same hardware):**
  - **Durable writes (1T & 8T):** higher ops/s and lower p50/p99 from `fallocate` preallocation (no inode size metadata updates on `fdatasync`) + `io_uring` linked SQEs (`Write` + `Fsync(DATASYNC)`).
  - **Multi-thread reads & hot writes:** less lock/allocator contention from `mimalloc` + 64-byte cache line padding (`#[repr(align(64))]`) for hot shards and atomics.
  - **Over-socket TCP latency & throughput:** lower tail latency and scalable accept via multi-listener `SO_REUSEPORT`, `TCP_NODELAY`, `TCP_QUICKACK`, tuned socket buffers (512 KiB) and `PR_SET_TIMERSLACK = 1`.
  - **Visibility:** `tachyk status` reports every active or fallen-back kernel feature.

---

## 2. Hot Path (In-Memory & Network)

- **Global allocator (`mimalloc`):**
  - Set as `#[global_allocator]` in `tachyk-cli`. No config, portable, thread-local free lists without `glibc` arena contention.
- **64-byte cache line alignment (`#[repr(align(64))]`):**
  - Each of the 64 `Store` shards (`AlignedShard`) and the hot atomics (`revision`, `live_keys`, `durable_rev`, `wal_bytes`) sit on their own 64-byte cache lines to avoid false sharing between CPU cores.
- **Network fast path (`tachyk-api`):**
  - Multi-listener `SO_REUSEPORT` for TCP (via `socket2`; the kernel spreads incoming connections across several accept tasks without locks).
  - `TCP_NODELAY = true`, `SO_SNDBUF`/`SO_RCVBUF = 512 KiB` and periodically re-applied `TCP_QUICKACK` on Linux (removes 40 ms delayed-ACK stalls).
- **OS runtime tuning (`kernel_tune`):**
  - `PR_SET_TIMERSLACK = 1` (1 ns instead of the default 50 µs slack, for precise wakeups).
  - Best-effort core pinning (`sched_setaffinity`) of the dedicated WAL writer thread to the last CPU core (when `num_cpus >= 2`, configurable via `--pin-cores`).
  - Best-effort `MADV_HUGEPAGE` / optional `--mlock` (`mlockall`); does not abort when `CAP_IPC_LOCK` is missing.

---

## 3. Durability Path (`fallocate` + `io_uring` with Fallback)

- **Preallocated WAL segments (`fallocate`):**
  - On creation/rotation and when nearing the segment end, `tachyk-wal` reserves 16 MiB blocks via `libc::fallocate(fd, 0, offset, 16 MiB)` (zero-initialized blocks on `ext4`/`xfs`, falls back to plain append when unsupported).
  - Since the file size is preallocated, `fdatasync()` on commit does **not** have to flush inode size metadata, only the written data blocks.
  - **Recovery guarantee for the preallocated zero tail:** `decode_wal_frames` treats a zero frame header (`payload_len == 0 && crc == 0`) at the logical end as the clean end of the written region (0 truncation errors), but still detects real torn tails (non-zero partial frames) and **mid-file CRC corruption** (bit flip followed by a valid frame → explicit error).
- **`io_uring` WAL backend (Linux):**
  - Probes `io_uring` at startup (first with `IORING_SETUP_SQPOLL` if permitted, then plain `io_uring`, then falls back to `pwrite` + `fdatasync`).
  - Writes each group-commit batch as a **linked SQE pair** (`IORING_OP_WRITE` with `IOSQE_IO_LINK` + `IORING_OP_FSYNC` with `IORING_FSYNC_DATASYNC`) in a **single `io_uring_enter` syscall**.

---

## 4. Interfaces & CLI (`tachyk`)

- `tachyk_wal::WalBackendKind`: `IoUringSqpoll | IoUring | PwriteFdatasync`
- `tachyk_wal::WalRuntimeInfo`: `backend`, `fallocate_prealloc`, `pinned_core`
- `tachyk_api::KernelCapabilities`: probe results for `io_uring`, `sqpoll`, `fallocate`, `reuseport`, `quickack`, `timerslack`, `core_pinning`, `mlock`
- `tachyk serve`: new optional flags `--pin-cores`, `--mlock`, `--disable-io-uring` (for A/B benchmarks)
- `tachyk status`: shows the active WAL engine, `fallocate` state and OS/kernel capabilities, local and remote.

---

## 5. Tests & Acceptance Criteria

- Unit/integration tests for `fallocate` preallocation + zero-tail recovery + mid-file CRC errors + `io_uring` backend + `SO_REUSEPORT` multi-listener + `kernel_tune` probe.
- The existing 27 tests, including the 25× `SIGKILL` load test and the `tachyk serve --scheduler` `SIGKILL` tests, now pass **directly on the new `fallocate` + `io_uring` backend**.
- Reproducible before/after benchmark on the same hardware in `./benchmarks/2026-12-23-kernel-turbo.md`.
