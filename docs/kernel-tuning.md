# Linux Kernel Tuning & Appliance Hardening (`kernel-tuning`)

## 1. Scope & Portability Principle

Every Linux kernel optimization in `tachyk` is probed at runtime (`KernelCapabilities`, `WalKernelCaps`, `NetCapabilities`) and degrades gracefully to a portable fallback in unprivileged containers, seccomp sandboxes, older Linux kernels, or macOS without panicking. `tachyk status` reports which optimizations are active.

## 2. Memory & CPU Hot Path

- **Global allocator (`mimalloc`):** Configured as `#[global_allocator]` in `tachyk-cli` for thread-local free lists without `glibc` arena contention.
- **64-byte cache-line alignment (`#[repr(align(64))]`):** Each of the 64 `Store` shards and hot atomics (`revision`, `live_keys`, `durable_rev`, `wal_bytes`) sit on dedicated 64-byte cache lines to eliminate false sharing.
- **2 MiB hugepage buffers (`HugePageBuffer`):** `tachyk-store/src/hugepage.rs` provides 2 MiB-aligned (`HUGE_PAGE_SIZE = 2 MiB`) anonymous mmap staging buffers backed by `MADV_HUGEPAGE` (THP) for large snapshot and bulk allocations, plus `advise_hugepage_vec_capacity` / `advise_hugepage_slice` helpers with automatic fallback to standard pages when unavailable.
- **OS runtime tuning (`tachyk-api/src/kernel_tune.rs`):**
  - `PR_SET_TIMERSLACK = 1` (1 ns wakeup precision instead of 50 µs default).
  - Optional WAL writer core pinning (`sched_setaffinity`, `--pin-cores`) when `num_cpus >= 2`.
  - Best-effort `--mlock` (`mlockall`) that logs and continues when `CAP_IPC_LOCK` is absent.

## 3. Storage & WAL I/O (`tachyk-wal/src/backend.rs`)

- **Preallocated, pre-zeroed WAL segments:** `try_fallocate_extend` reserves chunks via `fallocate` (default 8 MiB on release Linux builds) and `prezero_extend` keeps segment size fixed so `fdatasync` avoids inode-size metadata flushes. Recovery treats a zero frame header at the logical tail as clean EOF while still catching real torn tails and mid-file CRC32 corruption.
- **`io_uring` backend (`WalBackendKind`):**
  - Probes `IoUringSqpoll` (`IORING_SETUP_SQPOLL`), then `IoUring` with `IORING_SETUP_DEFER_TASKRUN` (Linux 6.1+, reduces cross-CPU task work IPIs), and falls back to `PwriteFdatasync`.
  - Uses pre-registered 1 MiB page-aligned fixed buffers (`AlignedBuffer`, `FIXED_BUF_BYTES = 1 MiB`) with `IORING_OP_WRITE_FIXED` and linked `IORING_OP_FSYNC` (`IORING_FSYNC_DATASYNC`) SQEs in a single `io_uring_enter` syscall.
  - Supports sector-aligned `O_DIRECT` (`DIRECT_IO_ALIGN = 4096`) and `RWF_DSYNC` with automatic buffered fallback when the filesystem rejects direct I/O.
- **Modern Linux write flags (`WalKernelCaps`):**
  - `RWF_DONTCACHE` (`0x0080`, Linux 6.14+): probed via `probe_rwf_dontcache` to keep sequential WAL writes from polluting the kernel page cache.
  - `RWF_ATOMIC` (`0x0040`, Linux 6.11+): probed via `statx` `STATX_WRITE_ATOMIC` (`probe_rwf_atomic`) recording `atomic_unit_min` / `atomic_unit_max` for hardware-assisted untorn writes when supported by the block device and filesystem.
  - Every flag in `WalKernelCaps` (`defer_taskrun`, `rwf_dontcache`, `rwf_atomic`, `atomic_unit_min`, `atomic_unit_max`) falls back cleanly on older kernels or virtualized storage.

## 4. Network Fast Path & eBPF `SOCKMAP`

- **Socket tuning (`tachyk-api`, `tachyk-net`):** Multi-listener `SO_REUSEPORT` accept loops, `TCP_NODELAY = true`, 512 KiB `SO_SNDBUF`/`SO_RCVBUF`, and periodic Linux `TCP_QUICKACK` re-arming to prevent 40 ms delayed-ACK stalls.
- **eBPF `SOCKMAP` / `SK_MSG` (`tachyk-net/src/sockmap.rs`):** Probes `CAP_BPF`/`CAP_NET_ADMIN` and `SYS_bpf`; when available, loads an `SK_MSG` redirect program (`build_sk_msg_redirect_program`) backed by a `SOCKHASH` map (`SockmapMode::EbpfSockhash`) for zero-copy pod-to-pod socket redirection. On unprivileged hosts or containers, automatically degrades to `SockmapMode::UserspaceFallback`.

## 5. Read-Only UKI / `composefs` Kernel Hardening (`appliance/`)

For dedicated bare-metal or VM nodes, `tachyk OS` (`appliance/`) pairs these performance features with a hardened monolithic Linux 6.12+ kernel configuration:
- `appliance/kernel.config`: enables `io_uring`, `MADV_HUGEPAGE`, eBPF `SOCKMAP`, `EROFS`, `composefs`, and `fs-verity` while disabling loadable kernel modules, `kexec`, and `/dev/mem`, and enabling `lockdown=confidentiality` with LSM stack `landlock,lockdown,yama,integrity,bpf`.
- `appliance/sysctl-hardening.conf`: strict runtime kernel sysctls applied directly by the static C PID 1 (`appliance/init.c`, including `vm.memfd_noexec=2`) before `tachyk` starts.
- See [appliance/README.md](../appliance/README.md) for UKI build, QEMU/OVMF boot, and TPM 2.0 PCR 7/11 attestation details.

## 6. CLI Flags & Inspection

- `tachyk serve [--pin-cores] [--mlock] [--disable-io-uring]`
- `tachyk status`: displays active `WalBackendKind`, `fallocate` state, `WalKernelCaps`, and `KernelCapabilities`.
