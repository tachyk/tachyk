# Benchmark Report: Module 3, Event-Driven In-Memory Scheduler (`tachyk`) vs. Kubernetes `v1.37.4` & `v1.38.0`

- **Date:** 2026-12-23
- **Commit / Version:**
  - `tachyk v0.1.0` (module 3: `tachyk-scheduler` + deployment reconciler + binary API, release build `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, **27/27 tests passing**)
  - **Kubernetes `v1.37.4`** (`kube-apiserver v1.37.4` + `kube-scheduler v1.37.4` + `etcd v3.7.5`, default configuration)
  - **Kubernetes `v1.38.0`** (`kube-apiserver v1.38.0` + `kube-scheduler v1.38.0` + `etcd v3.7.5`, measured both with **stock defaults** `QPS=50/Burst=100` and **fully unthrottled/tuned** with `QPS=5000/Burst=5000` & `--max-requests-inflight=4000`)
- **Hardware & Kernel:** Intel(R) Xeon(R) Processor (8 vCPUs / 8 Cores, 1 Thread/Core), 15 GiB RAM (0 Swap), virtio-blk SSD (`/dev/vdc`, `ROTA=0`, `ext4`), Kernel `6.12.115+ #1 SMP PREEMPT_DYNAMIC x86_64`, `rustc 1.100.1`
- **Scenario:** **100 ready nodes** (64 vCPU / 128 GiB RAM allocatable each), a burst of **1.000 pending pods** (250m CPU, 256 MiB RAM request each) plus an extra **10.000-pod burst** on `tachyk`. Measured: real end-to-end placement time from pod creation to target node assignment (`spec.nodeName` / `PodPhase::Scheduled`) via the live watch stream (no polling).

---

## Results

### 1. End-to-End Scheduling (100 Ready Nodes, 1.000 Pending Pods)

| System & mode | Throughput (pods/s) | Latency p50 | Latency p95 | Latency p99 | Total time (1.000 pods) | Server RAM (`VmRSS`) |
| --- | --- | --- | --- | --- | --- | --- |
| **K8s `v1.37.4`** (default `QPS=50/Burst=100`) | 56 pods/s | 7.813,78 ms | 16.656,19 ms | 17.435,16 ms | 18,013 s | **453,79 MiB** *(sched 100,6 + api 294,6 + etcd 58,5)* |
| **K8s `v1.38.0`** (default `QPS=50/Burst=100`) | 56 pods/s | 7.836,97 ms | 16.665,24 ms | 17.453,63 ms | 18,015 s | **408,84 MiB** *(sched 101,6 + api 249,7 + etcd 57,6)* |
| **K8s `v1.38.0` Tuned** (`QPS=5000/Burst=5000`) | 1.518 pods/s | 197,09 ms | 224,54 ms | 233,87 ms | 0,659 s | **390,49 MiB** *(sched 73,9 + api 259,7 + etcd 56,9)* |
| **`tachyk` TCP Durable** (`FLAG_DURABLE` + `fdatasync`) | **38.291 pods/s** | **0,165 ms** *(164,9 µs)* | **0,264 ms** | **0,326 ms** *(325,8 µs)* | **0,026 s** | **9,61 MiB** *(9.840 KiB)* |
| **`tachyk` UDS Durable** (`FLAG_DURABLE` + `fdatasync`) | **39.517 pods/s** | **0,168 ms** *(168,4 µs)* | **0,268 ms** | **0,473 ms** *(473,1 µs)* | **0,025 s** | **9,60 MiB** *(9.828 KiB)* |
| **`tachyk` TCP Hot Path** (async WAL) | **130.924 pods/s** | **0,056 ms** *(55,7 µs)* | **0,186 ms** | **0,377 ms** | **0,008 s** | **9,78 MiB** *(10.012 KiB)* |
| **`tachyk` UDS Hot Path** (async WAL) | **183.574 pods/s** | **0,070 ms** *(70,0 µs)* | **0,217 ms** | **0,309 ms** | **0,005 s** | **9,65 MiB** *(9.884 KiB)* |
| **`tachyk` In-Process** (Hot / Durable) | **241.010 / 244.523 pods/s** | 2,35 / 2,15 ms *(queue burst)* | 3,17 / 2,81 ms | 3,23 / 2,88 ms | **0,004 s** | n/a |

### 2. `tachyk` (Over-Socket) Factors vs. Kubernetes `v1.38.0`

| Comparison | Throughput factor | p99 latency factor | RAM factor |
| --- | --- | --- | --- |
| `tachyk` TCP Durable vs. **K8s 1.38.0 default** | **684× faster** | **53.515× lower** | **42,5× less RAM** |
| `tachyk` TCP Durable vs. **K8s 1.38.0 Tuned (QPS=5000)** | **25,2× faster** | **718× lower** | **40,6× less RAM** |
| `tachyk` UDS Hot Path vs. **K8s 1.38.0 Tuned (QPS=5000)** | **120,9× faster** | **756× lower** | **40,5× less RAM** |

### 3. 10.000-Pod Burst on `tachyk` (100 Ready Nodes, 0 Overcommits Verified)

| Mode (100 nodes, 10.000 pods) | Throughput (pods/s) | p50 | p95 | p99 | Total time | Server RAM (`VmRSS`) |
| --- | --- | --- | --- | --- | --- | --- |
| **`tachyk` In-Process Hot Path** | **252.500 pods/s** | 21,51 ms | 30,50 ms | 31,23 ms | **0,040 s** | n/a |
| **`tachyk` In-Process Durable** | **235.073 pods/s** | 11,59 ms | 28,33 ms | 28,87 ms | **0,043 s** | n/a |
| **`tachyk` UDS Hot Path** | **168.067 pods/s** | **0,111 ms** | 1,64 ms | **2,16 ms** | **0,060 s** | **23,45 MiB** *(24.008 KiB)* |

---

## Reproduction

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cd tachyk
cargo build --release -p tachyk-cli

# 1. tachyk In-Process (1.000 & 10.000 pods)
./target/release/tachyk bench-scheduler --nodes 100 --pods 1000
./target/release/tachyk bench-scheduler --nodes 100 --pods 1000 --durable
./target/release/tachyk bench-scheduler --nodes 100 --pods 10000 --durable

# 2. tachyk Over-Socket (TCP Durable)
./target/release/tachyk --data-dir /tmp/tsched-tcp serve --listen 127.0.0.1:7446 --scheduler --durable-bindings --no-history &
./target/release/tachyk --addr 127.0.0.1:7446 bench-scheduler --nodes 100 --pods 1000 --durable

# 3. Kubernetes v1.37.4 & v1.38.0 (default & tuned QPS=5000)
# Official binaries: etcd v3.7.5, kube-apiserver + kube-scheduler v1.37.4 & v1.38.0
# Go benchmark client: /tmp/k8s-bench/bin-new/k8s-schedbench -nodes 100 -pods 1000
```

---

## Caveats & Architecture Notes

1. **Why stock K8s 1.37/1.38 caps at 56 pods/s, and why we also measured `QPS=5000`:**
   - Out of the box, `kube-scheduler` rate-limits its own API calls to `QPS=50, Burst=100`. We therefore also measured `kube-scheduler v1.38.0` with `QPS=5000, Burst=5000` and `--max-requests-inflight=4000` (**1.518 pods/s**, **0,659 s**).
   - Even against fully unthrottled K8s `v1.38.0`, `tachyk` over TCP in strict **durable mode (`fdatasync`)** is **25,2× faster** (38.291 pods/s, 26 ms) and uses **40,6× less RAM** (9,61 MiB vs. 390,49 MiB).
2. **Feature scope:**
   - `kube-scheduler` runs the full Kubernetes plugin framework (pod affinity/anti-affinity, TopologySpread, PersistentVolume binding, DRA/ResourceClaims, preemption, TLS/RBAC and a 3-process architecture over HTTPS + gRPC + Raft/BoltDB).
   - `tachyk` module 3 implements the core scheduling pipeline (ready, CPU/RAM fit, `node_selector`, taints/tolerations `NoSchedule`/`NoExecute`, priority queue, least-allocated scoring, zero-overcommit accounting, deployment reconciliation & node failover) in the same process as the in-memory store with its binary WAL. Pod affinity/anti-affinity, container runtime (Linux namespaces/cgroups v2) and multi-node replication follow in later modules.
