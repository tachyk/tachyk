# Benchmark Report: Module 7: mTLS TLS 1.3, In-Memory RBAC & Kubernetes YAML Import

- **Date:** 2026-12-23 (Europe/Berlin, UTC+1)
- **Hardware:** Intel Xeon 8 vCPUs (8 cores), 15 GiB RAM, Linux `6.12.115+`, ext4 on virtio-blk SSD (`ROTA=0`)
- **Build:** `cargo build --release -p tachyk-cli` (`rustc 1.100.1`, LTO enabled, `mimalloc`, single binary `6.7 MiB`)
- **Command:**
  ```bash
  ./target/release/tachyk bench-security --threads 8 --ops-per-thread 8000 --durable-ops-per-thread 1000 --manifests 1000
  ```

---

## 1. Zero-Dependency Cluster PKI Generation (`rcgen`)

| Operation | Latency | Notes |
| --- | ---: | --- |
| `tachyk cert init` (Root CA + Server + `admin` + `viewer`) | **0.45 ms** | Pure Rust (`rcgen`), zero external `openssl` dependency |

---

## 2. Plaintext TCP vs. mTLS TLS 1.3 vs. mTLS + In-Memory RBAC (8 Threads, 256 B Values)

| Workload (8 Threads) | Plaintext TCP | mTLS TLS 1.3 | mTLS Overhead | mTLS + RBAC | RBAC vs. mTLS-Only |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Read 8T** | 116,000 ops/s (p50 `76.4 µs`, p99 `144.2 µs`) | **110,880 ops/s** (p50 `68.0 µs`, p99 `148.1 µs`) | **-4.4%** | **109,780 ops/s** (p50 `68.0 µs`, p99 `154.9 µs`) | **-1.0%** |
| **Hot Write 8T** | 95,592 ops/s (p50 `95.2 µs`, p99 `152.7 µs`) | **92,276 ops/s** (p50 `102.3 µs`, p99 `176.9 µs`) | **-3.5%** | **94,425 ops/s** (p50 `87.6 µs`, p99 `171.2 µs`) | **+2.3%** (noise) |
| **Durable Write 8T (`fdatasync`)** | 57,691 ops/s (p50 `145.2 µs`, p99 `249.3 µs`) | **53,936 ops/s** (p50 `147.1 µs`, p99 `263.7 µs`) | **-6.5%** | **55,053 ops/s** (p50 `145.4 µs`, p99 `248.7 µs`) | **+2.1%** (noise) |

**Key takeaway:** Strict TLS 1.3 mutual authentication (`rustls` + `ring` AES-GCM/ChaCha20) adds only **3.5%–6.5%** throughput overhead at >110k reads/s and >53k durable writes/s, while adding full per-request in-memory RBAC costs **<= 1.0%** (effectively indistinguishable from run-to-run variance).

---

## 3. In-Memory RBAC Evaluation Microbenchmark

| Benchmark | Rules per Subject | Evaluations | Mean Latency | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `RbacEngine::authorize` (50% allow / 50% deny) | **100 rules** | 500,000 | **255.2 ns/op** | **3.92M evals/s** |

- Lock-free read path via immutable compiled `Arc<CompiledRbac>` snapshots; zero heap allocations during evaluation.

---

## 4. Bulk Kubernetes YAML `apply` Throughput (1,000 Multi-Document Manifests)

Dataset: 1,000 real `---`-separated Kubernetes manifests (334 `v1/Pod`, 333 `v1/Service`, 333 `apps/v1/Deployment`) applied over live TCP to `tachyk serve`.

| Phase | Total Time (1,000 Manifests) | Throughput |
| --- | ---: | ---: |
| **YAML Parse & Quantity Conversion** (`serde_yaml` -> `tachyk` models) | **11.24 ms** | **89,004 manifests/s** |
| **Live API Apply** (binary wire encode + TCP `Put` into live `Server`) | **26.59 ms** | **37,605 manifests/s** |
| **End-to-End Total (Parse + Live Apply)** | **37.83 ms** | **26,436 manifests/s** |

---

## 5. Verification Summary

- `cargo check --workspace --all-targets`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo test --workspace`: **PASS (48/48 tests passing, 0 failed)**, including:
  - `mtls_tls13_handshake_accepts_valid_and_rejects_untrusted` (valid CA cert accepted; wrong-CA cert and plaintext client cleanly rejected)
  - `rbac_enforcement_matrix_and_audit_log` (`admin` allowed everywhere; `viewer` allowed Get/List/Watch and denied Put/Delete; `team-a-dev` allowed in `team-a` and denied in `team-b`; JSONL audit entries verified)
  - `k8s_yaml_multi_doc_apply_and_live_scheduler` (multi-doc `Pod` + `Service` + `Deployment` idempotent upsert -> live `DeploymentReconciler` & `Scheduler` bind all 4 pods)
- `ps aux`: **0 lingering `tachyk` processes**
