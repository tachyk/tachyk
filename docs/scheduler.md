# Module Spec: Event-Driven In-Memory Scheduler & Deployment Reconciliation Loop (`scheduler`)

> **Status:** Module 3 (`tachyk-scheduler`, extends `tachyk-cli`)
> **Date:** 2026-12-23

---

## 1. Goal & Target Metrics

- **Scope:**
  The event-driven scheduling and reconciliation layer of `tachyk`. It replaces the standard `kube-scheduler` and `kube-controller-manager` (deployment controller) on the same in-memory storage model:
  1. **In-memory scheduler:** Reacts to new/changed pods and nodes directly via `tachyk-store::Watch` (no polling), evaluates candidate nodes in RAM with hard filters (ready, CPU/RAM fit, `node_selector`, taints/tolerations) plus scoring (least-allocated / spread), and persists pod bindings back to `tachyk-store`.
  2. **Event-driven deployment reconciler:** Watches `deployments/`, `pods/` and `nodes/`, scales replicas up and down, replaces deleted/failed pods (self-healing) and evicts or reschedules pods on node failure (`NotReady` / `NoExecute`).
- **Target latency (p50 / p99 placement latency from pod creation to binding):**
  - In-process hot path (async WAL, 100 nodes, 1.000 pods): p50 < 2 ms, p99 < 10 ms
  - Over-socket UDS/TCP (100 nodes, 1.000 pods): p50 < 15 ms, p99 < 50 ms (vs. stock Kubernetes `kube-scheduler` in the range of hundreds of milliseconds to seconds)
- **Target throughput:**
  - In-process: > 50.000 pods/s (hot path), > 10.000 pods/s (durable group commit)
  - Over-socket (UDS/TCP): > 10.000 pods/s (hot path), > 3.000 pods/s (durable)
- **Memory budget (RAM):**
  - Scheduler + reconciler + store + API server at 100 nodes & 10.000 pods: < 64 MiB RSS (vs. > 400 MiB for `etcd` + `kube-apiserver` + `kube-scheduler`).

---

## 2. Hot Path (In-Memory, No Polling, No Blocking Disk I/O)

- **Data structures & memory layout:**
  - Binary, JSON-free encoding (`bytes::Bytes` / `BytesMut`, little-endian) under clean key prefixes:
    - `nodes/<name>` → `Node` (capacity/allocatable CPU in millicores & RAM in MiB, labels, taints `NoSchedule | NoExecute`, `ready: bool`)
    - `pods/<ns>/<name>` → `Pod` (namespace, name, `owner_deployment`, CPU/RAM requests, `priority: i32`, `node_selector`, `tolerations`, `phase: Pending | Scheduled | Running | Failed`, `node_name`, `created_at_ns`, `scheduled_at_ns`)
    - `deployments/<ns>/<name>` → `Deployment` (namespace, name, `desired_replicas: u32`, `PodTemplate`)
  - **ClusterCache in the scheduler (100 % RAM):**
    - `nodes: HashMap<String, NodeState>` with incremental resource accounting (`used_cpu_millis`, `used_mem_mib`, `bound_pods: HashSet<String>`).
    - `pending_heap: BinaryHeap<PendingItem>` ordered by `(priority DESC, created_at_ns ASC, key ASC)`.
    - `unschedulable: HashSet<String>`: unplaceable pods are only re-activated when a node's capacity/readiness/taints change or a pod frees resources (no polling).
- **Concurrency / locking:**
  - Single-owner event loop in the scheduler task (no mutex on the scheduling hot path).
  - Event-driven `WatchStream::recv().await` with an immediate `try_recv()` batch drain under bursts.
  - **Strict zero-overcommit invariant:** resources (`used_cpu_millis`, `used_mem_mib`) are reserved in the cache right before the binding write, so even 10.000-pod bursts never overbook or double-book a node.
  - **Automatic lag resync:** on `WatchError::Lagged(n)` the scheduler or reconciler runs a consistent full resync from `store.list_prefix()` and schedules all outstanding pending pods.
- **Zero-copy / allocation budget:**
  - No JSON/YAML serialization in the scheduler or store; compact binary codecs.

---

## 3. Durability Path (Async, Zero Data Loss)

- **Persistence via `tachyk-store` + `tachyk-wal`:**
  - Every pod binding (`phase = Scheduled`, `node_name = Some(node)`, `scheduled_at_ns`) and every deployment scale action goes through `store.put()` into the in-memory store and asynchronously into the CRC32-protected WAL.
  - **Configurable durability mode (`SchedulerConfig::durable_bindings`):**
    - *Hot-path mode (`false`):* the binding returns right after the in-memory update + WAL enqueue (group commit runs in the background).
    - *Durable mode (`true`):* the scheduler waits asynchronously via `store.wait_durable(receipt.revision).await` (does not block a Tokio worker) for `fdatasync` before finishing the next batch.
- **Crash recovery:**
  - After a hard `SIGKILL` of `tachyk serve --scheduler`, `Store::open` restores every acknowledged node, deployment and pod binding from snapshot + WAL on restart, without loss.
  - At startup the scheduler loads full state from `tachyk-store`, rebuilds exact per-node CPU/RAM usage from all bound pods and only schedules the remaining `Pending` pods. 0 lost bindings, 0 double bookings, 0 overcommits.

---

## 4. Interfaces & CLI (`tachyk`)

- **Internal Rust API (`tachyk-scheduler`):**
  - `model`: `Node`, `Pod`, `PodPhase`, `PodTemplate`, `Deployment`, `Taint`, `TaintEffect`, `Toleration`, `node_key`, `pod_key`, `deployment_key`, binary `encode()`/`decode()` methods.
  - `Scheduler::new(Arc<Store>, SchedulerConfig)` + `Scheduler::run(shutdown)`
  - `DeploymentReconciler::new(Arc<Store>, ReconcilerConfig)` + `DeploymentReconciler::run(shutdown)`
  - `verify_no_overcommit(&Store) -> Result<ClusterUsageSummary, String>` (invariant checker for tests & benchmarks).
- **CLI commands / flags (`tachyk`):**
  - `tachyk serve --listen <addr> --scheduler [--durable-bindings] [--no-history]`
  - `tachyk node add <name> --cpu <millis> --mem <mib> [--label k=v] [--taint k=v:NoSchedule|NoExecute] [--not-ready]`
  - `tachyk node list` / `tachyk node set-ready <name> <true|false>`
  - `tachyk pod create <name> [--namespace default] --cpu <millis> --mem <mib> [--priority 0] [--selector k=v] [--toleration k=v:Effect]`
  - `tachyk pod list [namespace]` / `tachyk pod delete <name> [--namespace default]`
  - `tachyk deploy apply <name> --replicas <N> [--namespace default] --cpu <millis> --mem <mib> [--priority 0]`
  - `tachyk deploy scale <name> --replicas <N> [--namespace default]`
  - `tachyk deploy list [namespace]` / `tachyk deploy delete <name> [--namespace default]`
  - `tachyk bench-scheduler [--nodes 100] [--pods 1000] [--durable]` (local in-process or remote via `--addr`)

---

## 5. Tests & Acceptance Criteria

- **Unit/integration tests:**
  - Filter & score: CPU/RAM fit, least-allocated spreading, `node_selector`, taints/tolerations (`NoSchedule`/`NoExecute`), priority order, unplaceable pods stay `Pending` until capacity frees up.
  - Deployment reconciliation: create → scale up → scheduled, scale down → surplus pods removed, pod delete → self-healing, node `NotReady` → eviction & rescheduling onto a healthy node.
- **Hardening tests:**
  1. **10.000-pod burst & zero-overcommit invariant:** 100 nodes, 10.000 pending pods in one burst; exact CPU/RAM check on each of the 100 nodes (0 overcommits, 0 double bindings).
  2. **Repeated `SIGKILL` mid-scheduling:** hard-kill `tachyk serve --scheduler --durable-bindings` as a child process several times while pending pods stream in → restart → 0 lost acknowledged bindings, 0 duplicates, 0 overcommits, all remaining pods get scheduled.
  3. **Watch lag resync recovery:** small watch buffer (`watch_capacity = 64`); thousands of fast updates trigger `WatchError::Lagged` → automatic resync schedules 100 % of pending pods without overbooking.
- **Benchmark scenario & baseline:**
  - Direct comparison on the same hardware (100 ready nodes, 1.000 pending pods + a 10.000-pod burst on `tachyk`) against current official Kubernetes releases **`v1.37.4`** and **`v1.38.0`** (`etcd v3.7.5` + `kube-apiserver` + `kube-scheduler`): pods/s, p50/p95/p99 placement latency and server RSS.
