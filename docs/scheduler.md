# Event-Driven In-Memory Scheduler & Reconciler (`tachyk-scheduler`)

## 1. Overview & Target Metrics

`tachyk-scheduler` provides an event-driven, in-memory pod scheduler and deployment reconciler running directly on `tachyk-store::Watch` streams (zero polling).

- **Target placement latency (100 nodes, 1,000 pods):**
  - In-process hot path: p50 < 2 ms, p99 < 10 ms
  - Over-socket UDS/TCP: p50 < 15 ms, p99 < 50 ms
- **Target throughput:** > 50,000 pods/s in-process (hot path), > 10,000 pods/s durable group commit.
- **Memory budget:** Scheduler + reconciler + store + API server at 100 nodes & 10,000 pods < 64 MiB RSS.

## 2. In-Memory `ClusterCache` & Zero-Overcommit Invariant

- **Binary store prefixes:** `nodes/<name>`, `pods/<ns>/<name>`, and `deployments/<ns>/<name>` use compact little-endian binary codecs without JSON overhead.
- **Incremental resource accounting:** `ClusterCache` tracks per-node `used_cpu_millis`, `used_mem_mib`, extended GPU allocations, and `bound_pods`. Resources are reserved in memory before emitting a binding write so concurrent bursts never overbook or double-book a node (verified by `verify_no_overcommit`).
- **Priority queue & unschedulable park set:** Pending pods are ordered in `pending_heap` by `(priority DESC, created_at_ns ASC, key ASC)`. Unschedulable pods stay parked without polling until a node change or pod removal frees resources.
- **Automatic lag recovery:** On `WatchError::Lagged`, the scheduler and reconciler run a full `list_prefix` resync and rebuild exact cluster usage.

## 3. Filtering, Scoring & Advanced Constraints (`constraints.rs`, `scheduler.rs`)

Every candidate node passes hard filters followed by weighted scoring:

- **Core filters:** Node `ready == true`, CPU millicore and RAM MiB fit, `node_selector` label matches, and hard taints (`NoSchedule` / `NoExecute`) matched against pod `tolerations`.
- **Node affinity (`NodeAffinity`):**
  - Required (`requiredDuringSchedulingIgnoredDuringExecution` via `NodeSelectorTerm` + `MatchExpression` with `SelectorOperator`: `In`, `NotIn`, `Exists`, `DoesNotExist`, `Gt`, `Lt`).
  - Preferred (`preferredDuringSchedulingIgnoredDuringExecution` via `PreferredSchedulingTerm` weights added to node score).
- **Pod affinity and anti-affinity (`PodAffinity`, `PodAntiAffinity`):**
  - Evaluates required and weighted (`WeightedPodAffinityTerm`) co-location and separation rules across `topologyKey` domains (`PodAffinityTerm`).
- **Soft taints (`PreferNoSchedule`):** Nodes carrying an untolerated `PreferNoSchedule` taint remain eligible when required, but receive a scoring penalty so pods prefer untainted or tolerating nodes.
- **Topology spread constraints (`TopologySpreadConstraint`):**
  - Enforces `maxSkew` across `topologyKey` failure domains for matching pods, honoring `UnsatisfiableAction` (`DoNotSchedule` hard filter vs. `ScheduleAnyway` soft scoring).
- **Extended GPU resource accounting:**
  - Tracks allocatable and requested extended GPU resources such as `nvidia.com/gpu` and `amd.com/gpu` alongside CPU and memory under the same zero-overcommit invariant.
- **Least-allocated scoring:** Combines balanced CPU/RAM/GPU headroom with preferred affinity, topology spread, and `PreferNoSchedule` scores.

## 4. Deployment Reconciler & Durability

- `DeploymentReconciler` watches `deployments/`, `pods/`, and `nodes/` to scale replicas up/down, replace deleted or failed pods, and evict/reschedule pods on `NotReady` or `NoExecute` node failures.
- `SchedulerConfig::durable_bindings` switches between async WAL hot-path bindings (`false`) and `wait_durable` group-commit bindings (`true`).
- After a hard `SIGKILL`, `Store::open` recovers all acknowledged nodes, deployments, and bindings from snapshot + WAL, and the scheduler rebuilds exact per-node usage before scheduling remaining `Pending` pods.

## 4b. Workload Controller Integration

- Kubernetes Apps and Batch reconciliation loops in `tachyk-compat/src/controllers.rs` materialize owned Pods for `Deployment`, `ReplicaSet`, `ReplicationController`, `StatefulSet`, `DaemonSet`, `Job`, and `CronJob` resources directly in the shared MVCC store.
- `DaemonSet` reconciliation reacts immediately to `Node` registration and removal events while honoring `nodeSelector` constraints; `StatefulSet` materializes ordered ordinals and `volumeClaimTemplates` PVCs.

- Cluster policy and scheduling enforcement in `tachyk-compat/src/policy_resources.rs`: `ResourceQuota` live usage tracking and `403` admission checks, `LimitRange` container defaults and `min`/`max` validation, `PodDisruptionBudget` status calculation with `/pods/{name}/eviction` (`429` when `disruptionsAllowed == 0`), `PriorityClass` priority resolution (`spec.priorityClassName` and `globalDefault`), and `coordination.k8s.io/v1` `Lease`.

## 5. CLI & Verification

- `tachyk serve --listen <addr> --scheduler [--durable-bindings] [--no-history]`
- `tachyk node add|list|set-ready ...`, `tachyk pod create|list|delete ...`, `tachyk deploy apply|scale|list|delete ...`
- `tachyk bench-scheduler [--nodes 100] [--pods 1000] [--durable]`
- Verified by unit and hardening tests in `crates/tachyk-scheduler/` (including 10,000-pod zero-overcommit bursts, repeated `SIGKILL` recovery, watch-lag resync, and full affinity/taint/topology-spread/GPU constraint matrices).
