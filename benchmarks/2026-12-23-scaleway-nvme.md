# Real-Hardware Cloud Benchmark: `tachyk` vs. `etcd v3.7.5` & `kube-apiserver v1.38.0` on Scaleway `GP1-S`

- **Date:** 2026-12-23 (Europe/Berlin, UTC+1)
- **Cloud Provider & Instance:** Scaleway `GP1-S`, Zone `fr-par-1` (Paris); ephemeral instance provisioned for benchmarking and **100% terminated immediately after**
- **CPU:** AMD EPYC 7402P (8 dedicated vCPUs, 1 thread/core, single NUMA node)
- **RAM:** 31 GiB (0 B swap)
- **OS & Kernel:** Ubuntu 24.04 LTS (`ubuntu_noble`), Linux `6.8.0-155-generic` (`x86_64`)
- **Storage:** 279.4 GiB `instance_local` virtio volume (`/dev/vda1`, ext4)
  - **Measured `fio` 4K random write + `fsync=1` (QD1):** **98 IOPS**, `sync p50 = 10.29 ms`, `sync p99 = 18.74 ms` (real physical sync barrier; no write-back caching cheat)
- **Privileges & Kernel Capabilities Active (Root `CapEff = 000001ffffffffff`):**
  - `wal=io_uring_sqpoll` (kernel SQPOLL submission thread)
  - `fallocate=true`, `reuseport=true`, `quickack=true`, `timerslack=true`, `mlock=true`
  - `cgroup2` mounted `rw` (`nsdelegate,memory_recursiveprot`), `userns=true`, `crun 1.14.1` detected
  - `tachyk net`: `dataplane=ebpf-capable(userspace-l4)` (`cap_bpf=true`, `cap_net_admin=true`, `bpf_syscall=true`, `splice=true`)
- **Binaries Benchmarked (all on the exact same instance & volume):**
  - `tachyk 0.1.0` (`--release`, LTO, `mimalloc`, single `6.7 MiB` binary)
  - `etcd v3.7.5` (official `etcd-v3.7.5-linux-amd64`)
  - `kube-apiserver v1.38.0` (official `dl.k8s.io/release/v1.38.0`, backed by local `etcd v3.7.5`)

---

## 1. Headline Control-Plane Comparison (Single-Node, 8 Threads, 256 B Values)

| System & Mode | Read 8T (ops/s, p50 / p99) | Hot Write 8T (ops/s, p50 / p99) | Durable Write 8T (`fdatasync`, ops/s, p50 / p99) | Idle RSS | Post-Bench RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| **`tachyk` UDS (`io_uring_sqpoll`)** | **197,306/s** (`38.3 µs` / `86.1 µs`) | **160,473/s** (`48.2 µs` / `111.5 µs`) | **1,037/s** (`8.49 ms` / `18.17 ms`) | **17.8 MiB** | **38.2 MiB** |
| **`tachyk` TCP (`io_uring_sqpoll`)** | **122,692/s** (`61.5 µs` / `136.8 µs`) | **103,375/s** (`76.6 µs` / `172.9 µs`) | **1,125/s** (`8.50 ms` / `13.87 ms`) | **17.8 MiB** | **38.2 MiB** |
| **`tachyk` TCP (`pwrite+fdatasync`)** | 121,159/s (`62.2 µs` / `146.9 µs`) | 115,787/s (`64.9 µs` / `151.9 µs`) | 1,074/s (`8.19 ms` / `16.94 ms`) | 17.8 MiB | 38.2 MiB |
| **`tachyk` TCP + `--mlock`** | 119,183/s (`63.9 µs` / `131.5 µs`) | 102,409/s (`76.2 µs` / `175.2 µs`) | 1,109/s (`8.48 ms` / `13.90 ms`) | 1,055 MiB* | n/a |
| **`tachyk` mTLS TLS 1.3 + RBAC** | **93,990/s** (`69.3 µs` / `267.5 µs`) | **88,284/s** (`75.2 µs` / `235.7 µs`) | **1,184/s** (`8.02 ms` / `13.74 ms`) | ~18 MiB | ~39 MiB |
| **`etcd v3.7.5` (1-node, HTTP/JSON v3)** | 2,031/s (`3.63 ms` / `8.34 ms`) | n/a | 574/s (`10.38 ms` / `138.34 ms`) | 28.2 MiB | 49.9 MiB |
| **`kube-apiserver v1.38.0` + `etcd v3.7.5`** | 184/s (`41.32 ms` / `81.65 ms`) | n/a | 157/s (`49.45 ms` / `84.68 ms`) | **228.3 MiB** | **259.8 MiB** |

**Note on `--mlock`: `mlockall(MCL_CURRENT | MCL_FUTURE)` pins `mimalloc`'s reserved virtual arena (~1 GiB) into physical RAM. Without `--mlock`, `tachyk serve` idles at **17.8 MiB RSS** (**12.8× less RAM** than `kube-apiserver` + `etcd` at 228.3 MiB).*

### Key Speedups on Real Scaleway Storage
- **vs. `kube-apiserver v1.38.0`:**
  - Reads: **510×–1,070× higher throughput**, **600×–1,079× lower p50 latency**
  - Durable Writes: **7.2×–7.5× higher throughput**, **6.1× lower p99 tail latency**
  - Control-Plane RAM: **12.8× less idle RSS** (`17.8 MiB` vs. `228.3 MiB`)
- **vs. `etcd v3.7.5` (1-node):**
  - Reads: **60×–97× higher throughput**
  - Durable Writes: **2.0× higher throughput**, **10.0× lower p99 tail latency** (`13.87 ms` vs. `138.34 ms`)
- **`io_uring_sqpoll` vs. `pwrite+fdatasync` A/B:**
  - **+4.7% durable write throughput** (`1,125/s` vs. `1,074/s`) and **-18.1% p99 tail latency** (`13.87 ms` vs. `16.94 ms`), and **6.3× faster** than unbatched `baseline_sync_fdatasync` (`179/s`).

---

## 2. 3-Node Raft HA Comparison (`tachyk` vs. 3-Node `etcd v3.7.5`, Same Storage)

| Metric (3-Node Cluster, 8 Threads, 256 B Values) | `tachyk` 3-Node Raft HA | `etcd v3.7.5` 3-Node Cluster | Advantage |
| --- | ---: | ---: | --- |
| **Durable Quorum Write 8T** | **281 ops/s** (p50 `29.38 ms`, p99 **`40.46 ms`**) | 284 ops/s (p50 `24.71 ms`, p99 `177.12 ms`) | **4.4× lower p99 tail latency** at parity throughput on 98-IOPS barrier |
| **Hot-Batch Quorum Write 8T** | **12,914 ops/s** (p50 `423.9 µs`, p99 `4.17 ms`) | n/a | Async quorum batching |
| **Quorum-Lease Read 8T** | **84,719 ops/s** (p50 **`86.9 µs`**, p99 **`215.4 µs`**) | 2,003 ops/s (p50 `3.62 ms`, p99 `10.80 ms`) | **42.3× faster reads**, **41.7× lower p50 latency** |
| **Leader `SIGKILL` Failover** | **231 ms** (to first committed durable write) | n/a | Sub-quarter-second automatic HA recovery |
| **Per-Node RSS (Total 3 Nodes)** | **25.3 / 32.2 / 26.1 MiB** (**83.7 MiB** total) | 43.1 / 33.3 / 35.5 MiB (112.0 MiB total) | **25% less cluster RAM** |

---

## 3. Scheduler, Node-Agent, Networking & Security Suite on Scaleway `GP1-S`

### Event-Driven Scheduler (100 Nodes)
| Workload | Throughput | p50 | p99 | Total Time |
| --- | ---: | ---: | ---: | ---: |
| **1,000 Pods / 100 Nodes** | **89,025 pods/s** | `6.26 ms` | `9.42 ms` | **11 ms** |
| **10,000 Pods / 100 Nodes** | **125,855 pods/s** | `49.92 ms` | `65.37 ms` | **79 ms** |

### Node-Agent Pod Cold-Start (`/bin/true`)
| Runtime Backend | Sequential (25 Pods, p50 / p99) | 100-Pod Burst Throughput (Total) | Idle -> Post-Burst RSS |
| --- | ---: | ---: | ---: |
| **`linux-ns` (`user+pid+uts+ipc`)** | **193.5 pods/s** (p50 **`4.32 ms`**, p99 `12.08 ms`) | **625.6 pods/s** (`0.160 s`) | **11.7 MiB -> 14.0 MiB** |
| **`sandbox`** | **246.8 pods/s** (p50 **`2.58 ms`**, p99 `16.05 ms`) | **791.3 pods/s** (`0.126 s`) | **11.6 MiB -> 15.9 MiB** |

*(Note: `--runtime auto` cleanly detected `oci:crun` with `crun 1.14.1`, `userns=true`, `cgroups_v2=true/rw=true` at `11.8 MiB` idle RSS; `crun` container rootfs mount returned exit code 1 for bare `/bin/true` without full rootfs bind-mounts; a great follow-up hardening item for `tachyk-agent`'s OCI bundle generator.)*

### In-Memory Networking (`tachyk net`, `ebpf-capable`)
| Benchmark | Throughput | p50 | p99 |
| --- | ---: | ---: | ---: |
| **UDP DNS (1T)** | **61,317 QPS** | `14.86 µs` | `34.16 µs` |
| **UDP DNS (8T)** | **205,291 QPS** | `33.26 µs` | `101.27 µs` |
| **Endpoint Convergence (Pod Put -> Watch -> DNS A)** | **11,390 updates/s** | **`85.31 µs`** | `134.73 µs` |

### Security (mTLS TLS 1.3 + RBAC) & Bulk Kubernetes YAML Import
| Benchmark | Measured Result |
| --- | --- |
| **Zero-Dependency PKI Init (`rcgen`)** | **0.96 ms** (CA + Server + `admin` + `viewer`) |
| **mTLS TLS 1.3 Read 8T** | **100,295 ops/s** (`-3.6%` vs. plaintext `104,083 ops/s`) |
| **mTLS TLS 1.3 Durable Write 8T** | **1,165 ops/s** (`0%` overhead vs. plaintext `1,086 ops/s`) |
| **In-Memory RBAC Microbench (100 rules, 500k evals)** | **297.8 ns/op** (**3.36M evals/s**) |
| **Bulk K8s YAML `apply` (1,000 manifests)** | Parse `18.57 ms` (**53,849/s**) + Apply `58.75 ms` (**17,021/s**) = **77.32 ms total** (**12,933 manifests/s**) |

---

## 4. Scaleway Resource Cleanup Verification
- Server `bde2f7be-9abc-4db5-8fce-00702a428c71` (`GP1-S`, `fr-par-1`): **Terminated** (confirmed `HTTP 404`)
- Temporary IAM SSH Key `55e0a2ab-d8b5-4fcd-8153-e42f571516f1`: **Deleted** (confirmed `HTTP 204`)
- API Verification (`fr-par-1` & IAM project `44eb3d84-8902-483c-89c4-72bdfceafe39`):
  - `tachyk-bench-*` servers remaining: **0**
  - Unattached volumes remaining: **0**
  - Unattached IPs remaining: **0**
  - Temporary `tachyk-bench-temp-*` SSH keys remaining: **0**
- Local temporary SSH key & scripts (`/tmp/tachyk_scw_*`, `/tmp/scw_*`): **Removed**
