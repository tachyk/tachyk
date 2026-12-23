# Benchmark Report: Module 1, In-Memory State Store & Async WAL (`store-and-wal`)

- **Date:** 2026-12-23
- **Commit / Version:** `tachyk v0.1.0` (module 1 initial implementation, release build with `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`)
- **Hardware & Kernel:** Intel(R) Xeon(R) Processor (8 vCPUs / 8 Cores, 1 Thread/Core), 15 GiB RAM (0 Swap), virtio-blk SSD (`/dev/vdc`, `ROTA=0`, `ext4`), Kernel `6.12.115+ #1 SMP PREEMPT_DYNAMIC x86_64`, `rustc 1.100.1 (20ddd0171 2026-11-25)`
- **Baseline:** Synchronous single-thread write path with an unbatched `write_all()` + `fdatasync()` per write on the same `ext4` filesystem (`baseline_sync_fdatasync (1T)`, 500 ops, 256 B payload + 48 B metadata).

---

## Results

Measured on the release build (`ops=100000`, `threads=8`, `value_size=256B`, `durable_ops=4000`, `baseline_ops=500`, 10.000 active keys, 204.000 persisted WAL revisions, 63,0 MB WAL volume):

### 1. Write Hot Path & Group-Commit Durability vs. Synchronous Baseline

| Metric | Baseline (`sync fdatasync`, 1T) | `tachyk` hot-path write (1T, async WAL) | `tachyk` hot-path write (8T, async WAL) | `tachyk` durable group commit (8T, `wait_durable`) | Factor / delta vs. baseline |
| --- | --- | --- | --- | --- | --- |
| Latency p50 | 69,53 µs | **0,27 µs** | **1,76 µs** | 204,24 µs | **257× faster** (1T hot path) / **39,5× faster** (8T hot path) |
| Latency p95 | 107,83 µs | **0,61 µs** | **3,24 µs** | 231,80 µs | **177× faster** (1T hot path) |
| Latency p99 | 131,96 µs | **2,03 µs** | **8,03 µs** | 291,64 µs | **65× faster** (1T hot path) |
| Throughput (ops/s) | 13.465 ops/s | **2.495.709 ops/s** | **3.043.420 ops/s** | **40.840 ops/s** | **185×** (1T hot) / **226×** (8T hot) / **3,03×** (8T durable) |
| RAM (RSS) | n/a | 16,07 MiB (`VmRSS` / `VmHWM`, 10k keys + 204k revs) | 16,07 MiB | 16,07 MiB | Start RSS: 2,88 MiB (2.944 KiB) → end: 16,07 MiB (16.456 KiB) |

### 2. In-Memory Read & Prefix Scan Performance (`tachyk`, 0 Disk I/O)

| Metric | `in_memory_read` (1T) | `in_memory_read` (8T) | `list_prefix` (100 hits / 10k keys) |
| --- | --- | --- | --- |
| Latency p50 | **0,17 µs** | **0,75 µs** | **9,75 µs** |
| Latency p95 | **0,24 µs** | **1,40 µs** | **9,85 µs** |
| Latency p99 | **0,34 µs** | **1,81 µs** | **13,16 µs** |
| Throughput (ops/s) | **4.595.119 ops/s** | **8.441.892 ops/s** | **100.870 ops/s** |
| RAM (RSS) | 16,07 MiB (`VmHWM`) | 16,07 MiB (`VmHWM`) | 16,07 MiB (`VmHWM`) |

---

## Reproduction

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cd tachyk
cargo build --release -p tachyk-cli
./target/release/tachyk bench \
  --ops 100000 \
  --threads 8 \
  --value-size 256 \
  --durable-ops 4000 \
  --baseline-ops 500
```

---

## Observations & Next Optimizations

- **Zero disk I/O hot path confirmed:** in-memory reads reach **8,44 M ops/s** (p50 = 0,17 µs single-threaded, 0,75 µs at 8 threads) and hot-path writes with the async WAL reach **3,04 M ops/s** (p50 = 0,27 µs 1T / 1,76 µs 8T), with a final `flush()` at revision 204.000 and no data loss.
- **Adaptive group commit:** with 8 parallel writer threads and explicit `wait_durable_blocking()`, durable throughput rises to **40.840 ops/s**, more than **3×** the synchronous baseline (13.465 ops/s), even though every entry is CRC32-framed and persisted with `fdatasync`.
- **Memory efficiency:** 10.000 live keys (256 B value) including 64 shards, Tokio/channel infrastructure and the bench harness need only **16,07 MiB** peak RSS (`VmHWM`).
- **Known limitations & next steps:**
  - *Single-node WAL:* module 1 persists locally on one node (no multi-node Raft quorum; comes in a later module).
  - *`io_uring` upgrade:* the background writer currently uses batched `write_all()` + `fdatasync()` syscalls on a dedicated OS thread. An `io_uring` backend (`IORING_OP_WRITE` + `IORING_OP_FSYNC`) can lower syscall latency further under high concurrency.
  - *Prefix scan scaling:* `list_prefix` walks all 64 sharded `BTreeMap`s and sorts the result; for very large keyspaces (> 1 M keys) an optional secondary prefix index can be added.
