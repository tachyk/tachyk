# Benchmark Report: tachyk Module 4: Container-Runtime & Node-Agent

- **Date:** 2026-12-23
- **Subject:** End-to-End Pod Cold-Start & Concurrent Execution (`Put -> Scheduled -> Agent Spawn -> Starting -> Running -> Succeeded`) over UDS & TCP
- **Hardware & OS:** Intel Xeon 8 vCPUs (8 cores), 15 GiB RAM (`16002 MiB` detected), Linux `6.12.115+`, `ext4` on virtio-blk SSD (`ROTA=0`)
- **Toolchain:** `rustc 1.100.1`, `cargo 1.100.1` (`--release` binary `./target/release/tachyk`)
- **Verification:** `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings` (**0 warnings**), `cargo test --workspace` (**36/36 tests passed**), `ps aux` (**0 lingering processes**).

---

## 1. Host Runtime & Isolation Capability Probe (This Machine)

| Runtime / Isolation Capability | Status on This Box | Notes |
| --- | --- | --- |
| OCI Runtimes (`crun`, `runc`, `containerd`, `podman`, `docker`) | **Not installed** | Full OCI bundle (`config.json`) support is compiled in; degrades automatically when absent |
| Unprivileged Linux Namespaces (`unshare -r -p -f --mount-proc -u -i`) | **Active (`linux-ns(user+pid+uts+ipc)`)** | Auto-selected by `--runtime auto` without root! |
| Portable Process Sandbox (`--runtime sandbox`) | **Active** | Per-pod workdir, sanitized env, `setrlimit`, `setsid`, `PR_SET_PDEATHSIG(SIGKILL)`, log capture |
| `cgroups v2` (`/sys/fs/cgroup`) | **Mounted, read-only (`rw=false`)** | Detected non-fatally; degrades gracefully without root |
| `PR_SET_PDEATHSIG(SIGKILL)` | **Active** | Guarantees 0 orphan child processes on agent `SIGKILL` (verified by test) |
| Host CPU / RAM Auto-Detection | **Active** | Detected `8000m` CPU, `16002 MiB` RAM |

*Honest comparison note:* Because `runc`, `crun`, `containerd`, and `kubelet` are not installed on this box, only real, freshly measured `tachyk` numbers are reported below (no fabricated external baseline numbers).

---

## 2. End-to-End Pod Cold-Start & 100-Pod Burst Results (`--release`, `/bin/true`)

Every measurement covers the complete real lifecycle across separate processes (`bench-agent` -> `tachyk serve --scheduler --no-history` -> `tachyk agent` -> real OS process/namespace spawn -> exit -> status `Put` -> `Watch` completion).

### 2.1 Sequential Cold-Start (50 Pods, 1 Pod at a time)

| Transport & Isolation Backend | Throughput | p50 | p95 | p99 | Total Time (50 Pods) |
| --- | --- | --- | --- | --- | --- |
| **UDS + `sandbox`** | **1,073.0 Pods/s** | **0.90 ms** | **1.13 ms** | **1.46 ms** | 0.047 s |
| **TCP + `sandbox`** | **986.7 Pods/s** | **0.98 ms** | **1.18 ms** | **2.22 ms** | 0.051 s |
| **UDS + `linux-ns(user+pid+uts+ipc)`** (`auto`) | **572.0 Pods/s** | **1.68 ms** | **2.08 ms** | **2.94 ms** | 0.087 s |
| **TCP + `linux-ns(user+pid+uts+ipc)`** (`auto`) | **560.0 Pods/s** | **1.73 ms** | **2.07 ms** | **2.95 ms** | 0.089 s |

### 2.2 100-Pod Concurrent Burst + Process Memory (`VmRSS`)

| Transport & Isolation Backend | Burst Throughput | p50 | p95 | p99 | Total Time (100 Pods) | Server `VmRSS` | Agent `VmRSS` | Combined `VmRSS` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **UDS + `linux-ns(user+pid+uts+ipc)`** (`auto`) | **1,006.7 Pods/s** | **96.14 ms** | 97.04 ms | **97.07 ms** | **0.099 s** | 26.78 MiB | **12.85 MiB** | **39.63 MiB** |
| **TCP + `linux-ns(user+pid+uts+ipc)`** (`auto`) | **972.2 Pods/s** | 98.55 ms | 100.04 ms | 100.10 ms | **0.103 s** | **22.77 MiB** | **12.88 MiB** | **35.65 MiB** |
| **UDS + `sandbox`** | 968.2 Pods/s | 99.94 ms | 101.14 ms | 101.19 ms | 0.103 s | 26.81 MiB | **12.79 MiB** | 39.60 MiB |
| **TCP + `sandbox`** | 900.0 Pods/s | 107.24 ms | 107.84 ms | 108.14 ms | 0.111 s | **22.77 MiB** | **12.77 MiB** | **35.54 MiB** |

---

## 3. Key Takeaways

1. **Sub-millisecond cold-start:** Over UDS and TCP with `--runtime sandbox`, a full `Put -> Schedule -> Watch -> Spawn -> Running -> Succeeded` Pod lifecycle completes in **0.90–0.98 ms p50** (~1,073 Pods/s sequentially).
2. **Real Linux Namespace Isolation in 1.68 ms p50:** With `--runtime auto` (`unshare` creating isolated User + PID + UTS + IPC namespaces and mounting a fresh `/proc`), sequential cold-start is only **1.68 ms p50** (2.94 ms p99); and a **100-pod concurrent burst completes in 99 ms (1,006.7 Pods/s)**!
3. **Ultra-lean RAM:** The entire live cluster (`tachyk serve --scheduler` + `tachyk agent`) runs in **35.5–39.6 MiB combined `VmRSS`** (`12.8 MiB` for the Node-Agent alone), with zero polling in idle and verified zero orphan processes on pod deletion or agent `SIGKILL`.