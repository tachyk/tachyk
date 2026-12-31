# Linux Kernel Security Hardening

tachyk enforces defense-in-depth using Linux kernel security primitives with runtime feature detection, graceful degradation on older kernels, and a `--strict-kernel` mode that refuses startup when required host protections are absent.

## Feature Matrix

| Category | Feature | Min Kernel | Detection | tachyk Behavior |
|---|---|---:|---|---|
| **LSM** | Landlock FS (ABI v1–v3, v5) | 5.13–6.10 | `landlock_create_ruleset(VERSION)` | Filesystem allowlists for `serve`, `agent`, and workloads |
| **LSM** | Landlock Network TCP bind/connect (ABI v4+) | 6.7 | ABI version >= 4 | Optional library API `LandlockPolicy::with_network_ports` restricts TCP bind/connect; disabled in the default policies |
| **LSM** | Landlock IPC Scoping (ABI v6+) | 6.12 | ABI version >= 6 | Scopes abstract UNIX sockets and signals by default |
| **LSM** | Seccomp-BPF + `user_notif` | 3.5 / 5.0 | `PR_GET_SECCOMP`, `SECCOMP_GET_ACTION_AVAIL` | Per-component profiles blocking `ptrace`, `bpf`, `init_module`, `kexec`, and `io_uring_*` |
| **LSM** | BPF-LSM, AppArmor, SELinux, Yama, IPE, Lockdown | 2.6–6.12 | `/sys/kernel/security/*`, `/proc/sys/kernel/yama/*` | Probed by `tachyk doctor`; Yama `ptrace_scope >= 1` required by `--strict-kernel` |
| **Process** | `PR_SET_NO_NEW_PRIVS`, ambient cap drop, locked securebits | 3.5 / 4.3 | `prctl(2)`, `capset(2)` | Enforced on workloads and hardened daemons |
| **Process** | `PR_SET_MDWE` (Memory-Deny-Write-Execute) | 6.3 | `prctl(PR_GET_MDWE)` | Refuses `PROT_WRITE\|PROT_EXEC` and W->X `mprotect` |
| **Process** | x86_64 CET Shadow Stack | 6.6 | `arch_prctl(ARCH_SHSTK_STATUS)` | Probed by `tachyk doctor`; optional opt-in via `try_enable_shadow_stack` |
| **Process** | `memfd_secret`, `mlock`, `MADV_DONTDUMP`, `PR_SET_DUMPABLE=0` | 5.14 / 3.4 | `SYS_memfd_secret`, `PR_GET_DUMPABLE` | Protects KMS/WAL key material and blocks `ptrace`/core dumps |
| **Process** | `openat2(2)` (`RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS`) | 5.6 | `SYS_openat2` | Enforced in volume `subPath` resolution to eliminate TOCTOU symlink escapes |
| **Process** | `pidfd_open(2)`, `close_range(2)`, `O_CLOEXEC` | 5.3 / 5.9 | `SYS_pidfd_open`, `SYS_close_range` | Race-free process tracking and descriptor hygiene in node agent |
| **Namespaces** | User namespaces, idmapped mounts, cgroup v2, time ns, masked `/proc` | 3.8–5.12 | `/proc/self/ns/*`, `/sys/fs/cgroup` | Masks `/proc/kcore`, `/proc/keys`, `/proc/sched_debug`, etc., and remounts `/proc/sys` and `/sys/firmware` read-only |
| **Integrity** | `fs-verity`/`composefs`, `dm-verity`, IMA/EVM, TPM 2.0, UEFI Secure Boot | 3.4–6.6 | `FS_IOC_MEASURE_VERITY`, `/dev/tpmrm0`, EFI vars | Image blob `fs-verity` used by `composefs` when supported; host posture reported in `tachyk doctor` |
| **Network** | nftables default-deny host firewall, WireGuard, kTLS | 3.13 / 5.6 / 4.13 | Netlink, `/sys/module/wireguard`, `KtlsCapabilities` | `render_host_firewall_nftables_rules` generates `inet tachyk_host_fw` default-deny inbound policy |

## Kernel Hardening Sysctls

Pass `--apply-kernel-sysctls` (or `TACHYK_APPLY_KERNEL_SYSCTLS=true`, requires `CAP_SYS_ADMIN`) to `tachyk serve` or `tachyk agent` to apply KSPP-aligned sysctls that remain compatible with Kubernetes networking (`net.ipv4.ip_forward=1` and loose reverse-path filtering `rp_filter=2` for CNI/WireGuard asymmetric routing):

- `kernel.kptr_restrict = 2`
- `kernel.dmesg_restrict = 1`
- `kernel.unprivileged_bpf_disabled = 2`
- `net.core.bpf_jit_harden = 2`
- `kernel.perf_event_paranoid = 3`
- `kernel.kexec_load_disabled = 1`
- `kernel.yama.ptrace_scope = 2`
- `fs.protected_symlinks = 1`, `fs.protected_hardlinks = 1`, `fs.protected_fifos = 2`, `fs.protected_regular = 2`
- `vm.unprivileged_userfaultfd = 0`
- `kernel.io_uring_disabled = 2` (when `io_uring` is disabled, the default)
- `net.ipv4.conf.all.rp_filter = 2` (accepts `1` or `2`)

## Strict Kernel Mode and Diagnostics

- `tachyk doctor` reports every probed Linux kernel security subsystem under `kernel.*`.
- `tachyk serve --strict-kernel` and `tachyk agent --strict-kernel` (or `TACHYK_STRICT_KERNEL=true`) refuse to start unless cgroups v2, Seccomp-BPF, Landlock, `openat2`, and the core KSPP sysctls (`kptr_restrict`, `dmesg_restrict`, `unprivileged_bpf_disabled`, `yama.ptrace_scope`, `protected_symlinks`, `protected_hardlinks`) are active.

## `io_uring` Default-Off Policy and Live Benchmark

Because `io_uring` has historically been a high-density Linux kernel exploit surface (disabled across ChromeOS, Android apps, and Google production servers), tachyk disables `io_uring` by default for both the WAL backend and the network receive path (`--io-uring-net off`).

The measurement record is in [docs/evidence/io-uring-benchmark.md](evidence/io-uring-benchmark.md). The before-and-after benchmark of #186 and #193 is in [docs/evidence/pr-186-193-benchmark.md](evidence/pr-186-193-benchmark.md). Operators who explicitly require `io_uring` for the WAL backend can opt in via `--enable-io-uring` (`TACHYK_ENABLE_IO_URING=true`). Otherwise, set `sysctl -w kernel.io_uring_disabled=2` on Linux 6.6+ hosts.

Live A/B benchmark on Hetzner `cx23` (2 vCPU, 4 GiB RAM, Debian 13, Linux `6.12.122+deb13-cloud-amd64`, 2026-12-30, 10,000 ops, 4 threads, 4,000 durable ops):

| Path | Mode | `remote_read (MT)` | `remote_hot_write_async (MT)` | `remote_durable_write (1T)` | `remote_durable_write (MT)` |
|---|---|---:|---:|---:|---:|
| WAL | `io_uring` ON | 109,976 ops/s | 71,709 ops/s | 8,756 ops/s (p99 543.6 µs) | 35,070 ops/s (p99 224.9 µs) |
| WAL | `io_uring` OFF (`pwrite+fdatasync`, **default**) | 97,866 ops/s | **111,544 ops/s** (+55.6%) | **18,955 ops/s** (+116.5%, p99 100.6 µs) | **46,567 ops/s** (+32.8%, p99 177.0 µs) |
| Net receive | `--io-uring-net on` | 40,607 ops/s | 51,219 ops/s | 13,659 ops/s | 36,299 ops/s |
| Net receive | `--io-uring-net off` (`tokio_epoll`, **default**) | **87,854 ops/s** (+116.4%) | **77,560 ops/s** (+51.4%) | 12,997 ops/s | **37,728 ops/s** (+3.9%) |

## Host Firewall

`tachyk serve --host-firewall` (or `TACHYK_HOST_FIREWALL=true`) installs the nftables table `inet tachyk_host_fw` with a default-deny inbound policy. It requires `CAP_NET_ADMIN` and the `nft` binary; if the ruleset cannot be installed, `tachyk serve` exits with an error instead of running unprotected.

| Inbound traffic | Rule |
|---|---|
| Loopback, established/related connections, ICMP and ICMPv6 | Accepted |
| Kubernetes-compatible API (TCP 6443) | Open to every source |
| SSH (TCP 22 by default) | Configurable with `--host-firewall-ssh-ports` (comma-separated ports, or `off`) |
| NodePort range (TCP/UDP 30000-32767 by default) | Configurable with `--host-firewall-node-ports` (`START-END`, or `off`) |
| Native API (TCP 7443 and the `--listen` port), Raft (TCP 7500-7599 and a custom `--raft-addr` port), WireGuard (UDP 51820) and the WireGuard relay (UDP 51821) | Accepted only from the cluster peer sets |
| Everything else | Dropped and counted |

The cluster peer sets `cluster_peers_v4` and `cluster_peers_v6` are maintained from Raft membership (`RaftNode::peers()`), the local listen and Raft addresses, the WireGuard mesh registry, and any addresses given with `--host-firewall-peers`. A background task refreshes the sets every 2 seconds, so members added or removed through membership changes are picked up without a restart. When the peer set is empty, remote hosts cannot reach the peer-only ports.

The peer-only rules take precedence over the SSH and NodePort rules, so overlapping SSH or NodePort configuration cannot expose cluster-internal ports to non-peers. TCP 6443 remains open.

`--host-firewall` applies only to the host running `tachyk serve`; `tachyk agent` on worker nodes does not install this firewall. It filters traffic addressed to the host itself (input hook), not forwarded traffic. It drops other services that listen on the host, such as VXLAN (UDP 4789), DNS (port 53), and a Kubernetes-compatible API or metrics server configured on a custom port. Add the address of a new node with `--host-firewall-peers` before that node joins through port 7443, because the node is not yet in Raft membership or the WireGuard mesh registry. If `--landlock` is also enabled, the server's Landlock policy allows read and execute access to the `nft` binary and its system libraries so that the firewall and its peer updates can run.

The firewall is opt-in because enabling a default-deny input policy on a host that serves other workloads can block unrelated services. Review the allowed ports before enabling it on shared hosts. Remove it with `nft destroy table inet tachyk_host_fw`.

## Primary References

- Linux Kernel Documentation: [Landlock LSM](https://docs.kernel.org/userspace-api/landlock.html), [IPE](https://docs.kernel.org/admin-guide/LSM/ipe.html), [x86 CET Shadow Stack](https://docs.kernel.org/arch/x86/shstk.html), [Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html), [Kernel Sysctls](https://docs.kernel.org/admin-guide/sysctl/kernel.html)
- Kernel Self Protection Project: [KSPP Recommended Settings](https://github.com/KSPP/kspp.github.io/blob/main/Recommended_Settings.md)
- Reference hardened distributions: [Bottlerocket Security Features](https://github.com/bottlerocket-os/bottlerocket/blob/develop/SECURITY_FEATURES.md), [Talos Linux](https://www.talos.dev/latest/introduction/what-is-talos/), [Flatcar Container Linux](https://www.flatcar.org/docs/latest/), [gVisor Security Model](https://gvisor.dev/docs/architecture_guide/security/)
