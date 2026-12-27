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

## Phase 2 Kernel Hardening, Netlink, Idmapped Mounts & PSI Scheduling

- **Landlock LSM Self-Sandboxing (`--landlock`):** `tachyk serve --landlock` applies `PR_SET_NO_NEW_PRIVS` and enforces a thread-level Landlock filesystem allow-list (`landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`) scoped to `--data-dir`, TLS certificates, and audit log directories, reporting `tachyk_landlock_enforced{component="serve"|"agent"}` on `/metrics`.
- **Socket & Anonymous Memory Tuning:** `bind_tuned_tcp_listener_with_options` supports Linux `TCP_DEFER_ACCEPT` and `SO_BUSY_POLL`; `create_anonymous_memfd` / `seal_memfd_size` wrap `memfd_create(2)` with `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`.
- **Pure-Rust Netlink (`tachyk-net::netlink`):** Direct `AF_NETLINK` `NETLINK_ROUTE` (`RTM_GETLINK`, `RTM_GETROUTE`, `RTM_NEWLINK`) and `NETLINK_NETFILTER` (`nf_tables` probe + atomic batch encoder) remove `ip` subprocess forks (measured **119.8x faster** on Linux 6.12: 23.24 µs vs 2,783.02 µs per link+route query).
- **Opt-In eBPF Sockmap (`tachyk net --sockmap`):** Wires `SockmapDataplane` into `L4ProxyServer` with `splice(2)` fallback and `tachyk_sockmap_redirects_total` / `tachyk_sockmap_fallback_total` / `tachyk_service_dataplane_info` telemetry.
- **Idmapped Mounts (`tachyk-agent::idmap`):** Probes Linux 5.12+ `open_tree(2)` + `mount_setattr(2)` (`MOUNT_ATTR_IDMAP`) for `fsGroup` volume ownership with automatic `chown` fallback and `tachyk_volume_idmap_total` counters.
- **PSI-Triggered Eviction & Scheduling Hints:** `tachyk-agent::psi_eviction` evaluates sustained `/proc/pressure/*` windows with hysteresis (never evicting on a single spike), supports Linux `POLLPRI` PSI triggers, orders victims by QoS class (`BestEffort` -> `Burstable` -> `Guaranteed`), and emits node pressure labels consumed by `tachyk-scheduler` to penalize stressed nodes and avoid critical-pressure nodes.

## 7. Phase 3 Hardening, Cgroup v2 Enforcement & Multi-Listener Socket Tuning

- **Seccomp-BPF Syscall Filtering (`tachyk-api/src/seccomp.rs`, `tachyk serve --seccomp`, `tachyk agent --seccomp`):** Pure-Rust classic BPF (`sock_filter` / `sock_fprog`) default-allow / deny-dangerous-syscalls filter installed via `PR_SET_NO_NEW_PRIVS` + `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)` with `AUDIT_ARCH` validation. Blocks kernel module loading (`init_module`, `finit_module`, `delete_module`), `kexec_load`/`kexec_file_load`, `reboot`, `ptrace`, `bpf`, `userfaultfd`, `mount`/`umount2`, namespace-escape, and keyring syscalls with `EPERM`. `tachyk agent --seccomp` pre-compiles `SeccompProfile::for_workload()` in the parent and installs it via async-signal-safe `install_precompiled_seccomp_bpf` inside `pre_exec` for direct process workloads (`Sandbox`). Exposes `tachyk_seccomp_enforced{component="serve"|"agent"}` and `tachyk_kernel_feature_enabled{feature="seccomp"}` on `/metrics`. Measured overhead on Linux 6.12 (`--release`, 200,000 `SYS_getpid` calls): **89.7 ns** vs **79.0 ns** baseline (**+10.7 ns/syscall**).
- **Cgroup v2 Resource Enforcement (`tachyk-agent/src/cgroup.rs`):** Pure-Rust `CgroupV2Manager` writes `memory.high` (85% soft throttle threshold), `memory.max`, `cpu.max`, `pids.max`, and `cgroup.procs`, and reads live `memory.current`, `cpu.stat`, and `pids.current` counters. Wired directly into `tachyk-agent`'s workload spawn and teardown lifecycle (`spawn_pod_process_with_isolation` / `cleanup_pod_cgroup`): translates pod CPU/memory budgets via `CgroupLimits::from_k8s_resources`, attaches spawned PIDs to `cgroup.procs`, cleans up empty pod cgroup directories on exit, and degrades cleanly when running unprivileged or without writable cgroupfs while recording outcomes in `tachyk_cgroup_enforcements_total{result="enforced"|"fallback"}`.
- **TCP Fast Open & Multi-Listener `SO_REUSEPORT` (`tachyk-api/src/kernel_tune.rs`):** `TcpListenerTuneOptions` supports `tcp_fastopen_qlen` (`TCP_FASTOPEN`) and configurable `SO_SNDBUF`/`SO_RCVBUF` sizes alongside `bind_multi_reuseport_listeners` for binding multiple `SO_REUSEPORT` listeners to a single address (including ephemeral port `0` resolution) with automatic single-listener fallback. Measured on Linux 6.12 loopback (1,600 connections × 16 workers, 5-round median, `--release`): single tuned listener **63.84 ms (25,064 conn/s)** vs 4× `SO_REUSEPORT` + `TCP_FASTOPEN` **71.53 ms (22,368 conn/s)**.
