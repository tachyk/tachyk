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

- `tachyk serve [--pin-cores] [--mlock] [--landlock] [--seccomp] [--no-dumpable] [--disable-io-uring]`
- `tachyk agent [--seccomp] [--landlock] [--image-store auto|composefs|overlayfs]`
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

## 8. Phase 4 Workload Landlock Confinement & Process Hardening

- **Per-Workload Landlock LSM Filesystem Confinement (`tachyk-api/src/kernel_tune.rs`, `tachyk-agent/src/runtime.rs`, `tachyk agent --landlock`):** `LandlockPolicy::for_workload` restricts direct process workloads (`Sandbox`) to read-write access inside their own pod `workdir`, optional `volumes_dir`, a private per-pod `TMPDIR` (`workdir/tmp`, avoiding host-wide `/tmp` cross-pod leaks), and standard pseudo-devices (`/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`), plus read-only access to standard system binaries, shared libraries, dynamic linker cache, DNS/TLS configuration, and `/proc`. Sibling pod workdirs, `/etc/shadow`, `/home`, and unrelated host directories are denied with `EACCES`. `prepare_landlock_ruleset` builds the ruleset fd in the parent before `fork()` and `enforce_prepared_landlock_ruleset` applies `PR_SET_NO_NEW_PRIVS` + `landlock_restrict_self(2)` + `close(2)` inside `pre_exec` with zero heap allocations. ABI v5+ `rw_file_access` includes `FS_IOCTL_DEV` so allowed device nodes work cleanly on Linux 6.12+. Exposes `tachyk_landlock_enforced{component="agent"}` and `tachyk_landlock_enforcements_total{result="enforced"|"fallback"}` on `/metrics`.
- **Workload & Server Process Hardening (`PR_SET_DUMPABLE(0)` + `PR_CAPBSET_DROP`):** `tachyk serve --no-dumpable` calls `apply_process_non_dumpable()` (`PR_SET_DUMPABLE(0)`) to block unprivileged `ptrace(PTRACE_ATTACH)` and core dumps of key material. When `tachyk agent --landlock` or `--seccomp` is active, `apply_workload_process_hardening_pre_exec` sets `PR_SET_DUMPABLE(0)` and drops high-privilege capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_PTRACE`, `CAP_SYS_BOOT`, `CAP_NET_ADMIN`, `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH`, `CAP_MKNOD`) from the bounding set inside `pre_exec` before enforcing Landlock and Seccomp-BPF.
- **Measured Overhead (Linux 6.12.115+, Landlock ABI v6, `--release`, 40 `/bin/true` workload spawns):** baseline median **3,990.3 µs** vs Landlock-only **3,998.2 µs (+7.9 µs, +0.20%)** vs full 4-layer defense-in-depth (Landlock + Seccomp-BPF + `PR_SET_DUMPABLE(0)` + `PR_CAPBSET_DROP`) **4,006.4 µs (+16.1 µs, +0.40%)**.

## 9. `composefs` / `EROFS` Content-Addressed Image Store & `fs-verity` (`tachyk-agent::composefs`)

- **Shared Content-Addressed Backing Object Store (`ObjectStore`):** Unpacked OCI image files are hashed with SHA-256 and stored atomically under `<cache_dir>/composefs/objects/<aa>/<rest>` with read-only permissions (`0444`). Identical files across layers and across distinct container images are deduplicated to a single backing file on disk and in the kernel page cache.
- **Linux `fs-verity` Probing & Enablement:** On Linux, `probe_fsverity_supported` probes `FS_IOC_MEASURE_VERITY` (`ENODATA` confirms kernel + filesystem support) and `enable_fsverity` enables SHA-256 4 KiB Merkle-tree verification via `FS_IOC_ENABLE_VERITY`. When the host filesystem or kernel lacks `fs-verity` support (e.g. `tmpfs`, unprivileged containers, or non-Linux hosts), `tachyk-agent` falls back cleanly to deterministic userspace Merkle-tree SHA-256 digest computation (`compute_fsverity_digest_userspace`).
- **Pure-Rust EROFS v1 Builder & Mount Driver:** `build_composefs_image` builds a deterministic EROFS v1 metadata image (`<image_key>.erofs`, superblock magic `0xE0F5E1E2`, 4 KiB blocks) embedding `trusted.overlay.metacopy`, `trusted.overlay.redirect`, and `trusted.overlay.verity` inline xattrs alongside a tamper-evident `<image_key>.manifest.json`. At pod start, `prepare_pod_rootfs` mounts the EROFS metadata image read-only and stacks `overlayfs` with `lowerdir=<erofs-ro>::<objects>,metacopy=on,redirect_dir=on[,verity=on]` plus a per-pod writable upperdir, degrading seamlessly to `prepare_overlay_rootfs` (`metacopy=on`) when unprivileged or on kernels without EROFS/loopback support.
- **CLI Flag & Prometheus Telemetry:** Configured via `--image-store <auto|composefs|overlayfs>` (or `TACHYK_IMAGE_STORE`, default `auto`) on `tachyk agent`, `tachyk join`, and `tachyk image pull`. Exposes `tachyk_kernel_feature_enabled{feature="erofs"|"fsverity"|"composefs"}`, `tachyk_image_store_objects_ingested_total`, `tachyk_image_store_dedup_hits_total`, `tachyk_image_store_dedup_saved_bytes_total`, `tachyk_image_store_fsverity_files_total{result="verified"|"fallback"}`, and `tachyk_image_store_mounts_total{backend="composefs"|"overlayfs",result="mounted"|"fallback"}` on `/metrics`.
- **Netlink Overlay & `nf_tables` Cutover (`tachyk-net/src/netlink.rs`, `overlay.rs`, `service_proxy.rs`):** `NetlinkExecutor` executes VXLAN (`NETLINK_ROUTE`) and WireGuard (`NETLINK_GENERIC`) device/peer/FDB/ARP/route mutations directly over `AF_NETLINK`, and `ServiceProxyReconciler` commits atomic `nf_tables` DNAT batches over `NETLINK_NETFILTER` before falling back to `ip`/`bridge`/`wg`/`iptables-restore`.
- **eBPF Service Load Balancing & NetworkPolicy (`tachyk-net/src/ebpf_lb.rs`, `ebpf_policy.rs`):** Pure-Rust `cgroup/connect4`, `cgroup/connect6`, `sockops`, and TCX/TC/`cgroup_skb` eBPF programs loaded via `bpf(2)` (`tachyk net --ebpf-lb --ebpf-policy`) with automatic kernel capability probing, seamless fallback, and Prometheus metrics on `/metrics`.

- **XDP NodePort/ClusterIP fast path (`tachyk net --xdp-nodeport [--xdp-iface <iface>]`):** Pure-Rust `BPF_PROG_TYPE_XDP` ingress DNAT + `BPF_TCX_EGRESS` reverse-NAT (`crates/tachyk-net/src/xdp_nodeport.rs`), probing `XDP_FLAGS_DRV_MODE` (Native) -> `XDP_FLAGS_SKB_MODE` (Generic) -> existing proxy fallback. Requires Linux >= 6.6 with `CAP_BPF` and `CAP_NET_ADMIN`.
## io_uring network receive with provided buffer rings

Roadmap item 3.3 adds an optional receive path in `crates/tachyk-api/src/io_uring_net.rs`. Accepted TCP connections of the native API server, the Kubernetes HTTP compatibility shim, and incoming Raft peer RPCs can be read by a small set of reactor threads. Each reactor registers one provided buffer ring and keeps one multishot receive request armed per connection, so idle connections do not each hold a dedicated receive buffer. Per-connection queues apply high-water and low-water backpressure, and buffers return to the ring after the reader consumes them.

`tachyk serve --io-uring-net <auto|on|off>` (environment `TACHYK_IO_URING_NET`) selects the path. The default is `off`. `auto` and `on` both probe at startup and fall back to the existing Tokio/epoll reads when the probe fails; `on` differs only in that it is an explicit request. The startup line reports `io_uring_net=active` or `io_uring_net=tokio_epoll`.

Requirements and detection:

- Linux 5.19 or later for provided buffer rings, and Linux 6.0 or later for multishot receive. Sources: [io_uring_register_buf_ring(3)](https://man7.org/linux/man-pages/man3/io_uring_register_buf_ring.3.html) and [io_uring_prep_recv_multishot(3)](https://man7.org/linux/man-pages/man3/io_uring_prep_recv_multishot.3.html).
- `kernel.io_uring_disabled=2` disables io_uring for all tasks, and `kernel.io_uring_disabled=1` disables it for tasks without `CAP_SYS_ADMIN`. The probe reads this sysctl and also performs a real registration, so a seccomp filter that blocks `io_uring_setup` or `io_uring_register` is detected the same way. See the kernel documentation for [io_uring](https://docs.kernel.org/io_uring/io_uring.html).
- Ubuntu 24.04 kernels `6.8.0-136-generic` and later in that series carried a regression that makes `IORING_REGISTER_PBUF_RING` return `EINVAL` for valid registrations ([Launchpad bug 2162843](https://bugs.launchpad.net/ubuntu/+source/linux/+bug/2162843)). On Hetzner `ccx33` with `6.8.0-163-generic`, `tachyk serve --io-uring-net on` logged `IORING_REGISTER_PBUF_RING failed: Invalid argument (os error 22)` and continued on Tokio/epoll. The same binary enabled the reactor on Linux 6.12 and on Ubuntu 26.04 with `7.0.0-56-generic`.
- With `kernel.io_uring_disabled=2`, `tachyk serve --io-uring-net auto` logged `io_uring network receive unavailable (disabled by sysctl kernel.io_uring_disabled=2); falling back to tokio/epoll`, and `/metrics` reported `tachyk_io_uring_net_active 0` and `tachyk_io_uring_net_fallbacks_total 1`.

Metrics on the Kubernetes shim `/metrics` endpoint: `tachyk_io_uring_net_active`, `tachyk_io_uring_net_connections_total`, `tachyk_io_uring_net_connections_active`, `tachyk_io_uring_net_fallbacks_total`, `tachyk_io_uring_net_recv_cqes_total`, `tachyk_io_uring_net_recv_bytes_total`, `tachyk_io_uring_net_buf_recycled_total`, `tachyk_io_uring_net_enobufs_total`, `tachyk_io_uring_net_rearms_total`, `tachyk_io_uring_net_backpressure_pauses_total`, `tachyk_io_uring_net_submit_calls_total`.

Measured A/B comparison, Hetzner `ccx33` (AMD EPYC-Milan, 8 dedicated vCPUs), Ubuntu 26.04, kernel `7.0.0-56-generic`, release build, server pinned to CPUs 0-3 and the driver pinned to CPUs 4-7. Workload: 1000 watch clients, 100 updates, 200 concurrent ping clients, three alternating rounds after warmup. The `on` rounds reported `tachyk_io_uring_net_active 1`.

| Mode | Median watch events/s | Median ping/s | Median p50 us | Median p95 us | Median p99 us | Median server CPU ticks | Median RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `off` (Tokio/epoll) | 154,252.4 | 181,344.2 | 2,338 | 4,780 | 5,743 | 259 | 87,032 |
| `on` (io_uring) | 152,363.3 | 159,408.0 | 2,288 | 3,743 | 4,972 | 252 | 95,904 |

Watch delivery was 1.2% lower and ping throughput was 12.1% lower with io_uring receive. Watch p95 was 21.7% lower and p99 was 13.4% lower. Server CPU ticks were 2.7% lower, and RSS was 8,872 KiB higher. Because receive throughput did not improve, the feature stays opt-in and the default remains the Tokio/epoll path.

## Linux kernel TLS

`tachyk serve --ktls off|auto|on` controls optional Linux kernel TLS for TLS connections. The default is `off`, which uses userspace `rustls`. `auto` uses kernel TLS when the kernel and cipher suite support it and otherwise falls back to userspace `rustls`. `on` requires kernel TLS support at startup. FIPS builds disable kernel TLS. When kernel TLS handles an incoming TLS connection, that connection bypasses `--io-uring-net`.

In the measured loopback benchmark without NIC offload, software kernel TLS reduced userspace CPU usage, but total CPU usage increased and throughput was lower than with userspace `rustls`. See [Linux Kernel TLS (kTLS) Offload](ktls-offload.md) for requirements and measurements.

<a id="10-memfd_secret-key-storage-roadmap-34"></a>

## 10. `memfd_secret` Key Storage (Roadmap 3.4)

Long-lived private key material is kept in hardened memory by `tachyk-wal::secret_memory` and wiped with volatile writes when it is dropped:

- **Keys covered:** WAL and snapshot data encryption keys and local key-encryption keys (`ZeroizingKey`), Secrets encryption-at-rest keys and the KMS v2 data-key cache (`SecretKeyBytes`), backup encryption keys (`BackupEncryptionKey`), the SPIFFE CA private key and JWT-SVID signing key, and the TLS private keys used for serving, client, Raft peer, SPIFFE mTLS, and ACME certificates.
- **`memfd_secret` backend:** pages created with `memfd_secret(2)` (Linux 5.14 or newer, built with `CONFIG_SECRETMEM=y`) are removed from the kernel direct map, are never swapped, and are left out of hibernation images. Reads of these pages through `/proc/<pid>/mem` fail with `EIO`, and `process_vm_readv(2)` fails with `EFAULT`. Secret pages are charged against `RLIMIT_MEMLOCK`. Keys up to one page share one secret arena with one page per key; larger keys get their own mapping.
- **Fallback backend:** when `memfd_secret` is unavailable (older kernels returning `ENOSYS`, a seccomp policy returning `EPERM`, `CONFIG_SECRETMEM=n`, `secretmem.enable=0`, non-Linux targets), when creating or mapping the file fails, when the first access faults, or when the locked-memory budget is exhausted, each key is stored in a page-aligned anonymous mapping with `MADV_DONTDUMP` and best-effort `mlock`, the same protection as roadmap item 1.6. A successful `memfd_secret(2)` call and `mmap` do not guarantee that the page is usable: the first access can raise `SIGBUS` or another fatal signal, for example when `RLIMIT_MEMLOCK` is exhausted or the kernel cannot provide a secret page. Every new `memfd_secret` page is therefore first read and written by a short-lived forked probe child, before tachyk stores any key material there. If the probe fails, that page is not handed out and the allocation falls back. The first automatic fallback writes one warning with the reason to standard error per process. `tachyk doctor` reports the result of its own probe as `host.secret_memory`.
- **Limits of the fallback:** fallback memory is zeroized on drop and, for `mmap`, excluded from core dumps. It is weaker than `memfd_secret`: its pages remain in the kernel direct map and can be read through `/proc/<pid>/mem` by a process with the required access. If `mlock` fails, the pages may also be swapped. On non-Linux targets, or if the anonymous mapping itself fails, keys are kept in zeroized heap memory, which is neither locked nor excluded from core dumps.
- **Selection:** the global flag `--secret-memory auto|memfd-secret|mmap` or the environment variable `TACHYK_SECRET_MEMORY` (default `auto`). `mmap` keeps the fallback backend even when `memfd_secret` is available.
- **TLS keys:** rustls normally keeps a parsed provider key for the lifetime of each certificate. tachyk instead keeps only the DER encoding in secret memory and rebuilds the provider key for each handshake signature; the rebuilt key and its temporary DER copy are wiped right after signing.
- **Metrics:** `/metrics` on `tachyk serve` exports `tachyk_secret_memory_memfd_secret_available`, `tachyk_secret_memory_mode{mode=...}`, `tachyk_secret_memory_keys{backend=...}`, `tachyk_secret_memory_mapped_bytes`, `tachyk_secret_memory_allocations_total{backend=...}`, and `tachyk_secret_memory_fallbacks_total`.
- **Requirements:** `memfd_secret` needs a Linux kernel 5.14 or newer with `CONFIG_SECRETMEM=y` and works for unprivileged processes. Kernels can disable it at boot with `secretmem.enable=0`; tachyk then uses the fallback automatically. See the Linux kernel documentation for [secret memory](https://docs.kernel.org/mm/secretmem.html) and the [`memfd_secret(2)` manual page](https://man7.org/linux/man-pages/man2/memfd_secret.2.html).
