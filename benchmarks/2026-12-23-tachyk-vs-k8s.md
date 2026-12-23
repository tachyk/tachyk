# Benchmark Report: `tachyk` (Module 1) vs. Stock Kubernetes (`etcd v3.5.17` & `kube-apiserver v1.32.0`)

- **Date:** 2026-12-23
- **Commit / Version:**
  - `tachyk v0.1.0` (hardened release build after module 1 hardening: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, 17/17 tests including the 25× `SIGKILL` load test)
  - `etcd v3.5.17` (official Linux amd64 release, Go 1.22.9, single node, default configuration on `ext4`)
  - `kube-apiserver v1.32.0` (official Kubernetes Linux amd64 release, backed by the same `etcd v3.5.17`)
- **Hardware & Kernel:** Intel(R) Xeon(R) Processor (8 vCPUs / 8 Cores, 1 Thread/Core), 15 GiB RAM (0 Swap), virtio-blk SSD (`/dev/vdc`, `ROTA=0`, `ext4`), Kernel `6.12.115+ #1 SMP PREEMPT_DYNAMIC x86_64`, `rustc 1.100.1`
- **Baseline:** Stock `etcd v3.5.17` (native gRPC over loopback `127.0.0.1:2379`, 10.000 keys of 256 B each) and stock `kube-apiserver v1.32.0` (native HTTPS REST over loopback `127.0.0.1:6443`, `ConfigMap` CRUD with a 256 B payload), each measured with a compiled native Go benchmark client, no Python overhead.

---

## Results (same hardware, 256-byte payloads)

### 1. Throughput (ops/s) & Latency (p50 / p95 / p99 in µs)

| Scenario | `kube-apiserver v1.32.0` (HTTPS REST) | `etcd v3.5.17` (native gRPC) | `tachyk` durable group commit (`wait_durable`) | `tachyk` hot path (in-memory + async WAL) | Factor `tachyk` vs. `etcd` / `kube-apiserver` |
| --- | --- | --- | --- | --- | --- |
| **Read 1T**, throughput | 1.870 ops/s | 6.529 ops/s | n/a | **4.561.909 ops/s** | **699×** vs. etcd / **2.440×** vs. apiserver |
| **Read 1T**, p50 / p95 / p99 | 507,89 / 710,50 / 889,89 µs | 143,21 / 216,56 / 280,40 µs | n/a | **0,17 / 0,24 / 0,32 µs** | **842×** / **2.988×** lower p50 |
| **Read 8T**, throughput | 8.722 ops/s | 31.722 ops/s | n/a | **8.587.281 ops/s** | **271×** vs. etcd / **985×** vs. apiserver |
| **Read 8T**, p50 / p95 / p99 | 816,75 / 1.378,00 / 4.105,11 µs | 228,95 / 412,70 / 657,49 µs | n/a | **0,77 / 1,45 / 1,87 µs** | **297×** / **1.061×** lower p50 |
| **Write 1T**, throughput | 1.006 ops/s | 5.753 ops/s | 10.878 ops/s *(sync 1T baseline)* | **2.119.117 ops/s** | **368×** vs. etcd / **2.106×** vs. apiserver (hot path) |
| **Write 1T**, p50 / p95 / p99 | 971,67 / 1.120,19 / 1.300,29 µs | 144,36 / 268,32 / 350,59 µs | 83,89 / 114,57 / 165,31 µs *(sync)* | **0,32 / 0,67 / 2,27 µs** | **451×** / **3.036×** lower p50 (hot path) |
| **Write 8T**, throughput | 5.156 ops/s | 20.743 ops/s | **42.282 ops/s** | **2.877.800 ops/s** | Durable: **2,04×** vs. etcd / **8,20×** vs. apiserver · hot: **139×** / **558×** |
| **Write 8T**, p50 / p95 / p99 | 1.371,46 / 2.214,13 / 5.538,94 µs | 353,90 / 559,61 / 959,16 µs | **188,57 / 242,68 / 276,36 µs** | **1,83 / 3,41 / 10,11 µs** | Durable p99: **3,47×** vs. etcd / **20,0×** vs. apiserver |
| **Prefix list (100 hits)**, throughput | 962 ops/s *(100 ConfigMaps)* | 2.737 ops/s *(100/10k keys)* | n/a | **96.644 ops/s** *(100/10k keys)* | **35,3×** vs. etcd / **100,5×** vs. apiserver |
| **Prefix list**, p50 / p95 / p99 | 975,95 / 1.203,43 / 1.637,82 µs | 332,81 / 514,66 / 641,87 µs | n/a | **10,18 / 10,40 / 12,23 µs** | **32,7×** / **95,9×** lower p50 |

### 2. Memory Usage (RAM / RSS, measured via `/proc/<pid>/status` & `ps -o rss=`)

| Component | `VmRSS` (KiB) | `VmRSS` (MiB) | Factor vs. `tachyk` |
| --- | --- | --- | --- |
| **`tachyk`** (10.000 live keys of 256 B + 204.000 WAL revisions) | 16.368 KiB | **15,98 MiB** | **1,0×** (Baseline) |
| **`etcd v3.5.17`** (10.000 live keys of 256 B) | 77.292 KiB | **75,48 MiB** | **4,7×** more RAM |
| **`kube-apiserver v1.32.0`** (alone) | 251.760 KiB | **245,86 MiB** | **15,4×** more RAM |
| **K8s control plane total (`etcd` + `kube-apiserver`)** | 328.864 KiB | **321,16 MiB** | **20,1×** more RAM |

---

## Reproduction

```bash
# 1. tachyk release benchmark
export PATH="$HOME/.cargo/bin:$PATH"
cd tachyk
cargo build --release -p tachyk-cli
./target/release/tachyk bench \
  --ops 100000 --threads 8 --value-size 256 --durable-ops 4000 --baseline-ops 500

# 2. Stock etcd v3.5.17 & kube-apiserver v1.32.0 (native Go client)
# Binaries: etcd v3.5.17 (GitHub Release) + kube-apiserver v1.32.0 (dl.k8s.io)
# Client: /tmp/k8s-bench/client/main.go (go.etcd.io/etcd/client/v3@v3.5.17 + net/http TLS Keep-Alive)
/tmp/k8s-bench/bin/k8sbench -mode etcd -endpoint 127.0.0.1:2379
/tmp/k8s-bench/bin/k8sbench -mode apiserver -endpoint https://127.0.0.1:6443 -token bench-secret-token
```

---

## Caveats (Apples-to-Oranges Notes) & Next Steps

To read these numbers correctly, module 1 differs from the full Kubernetes control plane in these deliberate ways:

1. **In-process vs. loopback network hop (gRPC / HTTPS):**
   - `tachyk` (module 1) currently measures in-process, in the same address space, with no socket/TLS/Protobuf hop.
   - `etcd` pays a loopback TCP + gRPC/Protobuf round trip on every call; `kube-apiserver` additionally pays HTTPS/TLS, bearer auth, admission/validation, JSON serialization and a second gRPC hop to `etcd`.
   - Once module 3 (**API & binary low-latency protocol over Unix socket/TCP with zero-copy framing**) is built, we will repeat this benchmark **over the socket/network**.
2. **Single-node WAL vs. multi-node Raft:**
   - In module 1 `tachyk` persists locally through the group-commit WAL + `fdatasync` (zero data loss on one node). `etcd` runs its Raft state machine + BoltDB B+tree transactions even as a single-node instance.
   - Notably, even in strict **durable mode (`put` + `wait_durable_blocking`, 8 threads)** `tachyk` delivers **42.282 ops/s** and **276 µs p99**, more than **2× the throughput** and **3,47× lower p99 latency** than `etcd` (**20.743 ops/s**, **959 µs p99**), because `tachyk` avoids BoltDB's B+tree write amplification and writes sequentially to the binary WAL.
3. **Memory footprint:**
   - For 10.000 active keys `tachyk` needs only **15,98 MiB RSS** vs. **75,48 MiB** (`etcd`) or **321,16 MiB** (`etcd` + `kube-apiserver`), a factor of **20×** less RAM overhead for the control plane base.
