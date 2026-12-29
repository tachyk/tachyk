# Zero-Downtime Rolling Upgrades

`tachyk upgrade` performs deterministic, zero-downtime rolling upgrades across control-plane (Raft HA or single-node) and worker nodes with operational pre-flight verification, Cell-aware suspension, SHA-256 artifact verification, atomic staged binary swaps, worker cordon/drain/uncordon, and automatic rollback if any node fails health or quorum checks.

## Subcommands

### `tachyk upgrade preflight`

Inspects live cluster state and runs operational pre-flight checks before any binary or node is mutated. Outputs structured findings (`id`, `severity`: `critical`|`warning`|`info`, `resource`, `message`, `remediation`) in human-readable text or JSON and exits non-zero when any `critical` finding is present.

```sh
tachyk upgrade preflight \
  --endpoints 10.0.0.1:7443,10.0.0.2:7443,10.0.0.3:7443 \
  --output json
```

Operational checks performed:

- **Raft quorum health**: verifies control-plane reachability and active leader election.
- **Stateful / node-pinned pods**: flags pods mounting `hostPath` (critical) or `emptyDir` (warning) volumes, or pinned via `nodeSelector["kubernetes.io/hostname"]` (critical), which risk data loss or cannot reschedule during worker drain.
- **Store disk headroom**: inspects available filesystem space on `--data-dir` (configurable via `--min-free-disk-mib`, default `256` MiB critical).
- **Worker drain capacity headroom**: verifies remaining ready workers have sufficient free CPU and memory (+1 node headroom) to absorb pods from each drained worker.
- **Blocking PodDisruptionBudgets**: detects PDBs with `disruptionsAllowed == 0` protecting scheduled pods on workers to be drained.
- **Scheduler leases & custom schedulers**: warns on third-party `kube-scheduler` lease holders or pods specifying a custom `schedulerName`.
- **System-object manual drift**: warns on `kube-system` objects carrying manual override annotations or labels (such as `kubectl.kubernetes.io/last-applied-configuration`, `tachyk.dev/manual-override`, or `app.kubernetes.io/managed-by=manual`).
- **Cell flag validation**: verifies `--exclude-cell` and `--suspend-cell` targets do not conflict and exist under `<data-dir>/cells`.

### `tachyk upgrade plan`

Inspects every control-plane endpoint, detects cluster topology (`multi_node_ha` or `single_node`), checks Raft quorum health and leader status, discovers registered worker nodes, and prints a deterministic step-by-step upgrade plan in human-readable text or JSON.

```sh
tachyk upgrade plan \
  --endpoints 10.0.0.1:7443,10.0.0.2:7443,10.0.0.3:7443 \
  --target-version 0.6.0

# Machine-readable JSON output with Cell pause/exclude controls
tachyk upgrade plan \
  --endpoints 10.0.0.1:7443,10.0.0.2:7443,10.0.0.3:7443 \
  --target-version 0.6.0 \
  --suspend-cell tenant-a \
  --exclude-cell tenant-b \
  --output json
```

Plan ordering guarantees continuous availability:

1. **Pre-flight**: verifies Raft quorum (`healthy >= floor(N/2) + 1` with an active leader), runs operational pre-flight checks, verifies target artifact SHA-256, takes a store snapshot on the leader, and backs up the current binary.
2. **Cell suspension (optional)**: when `--suspend-cell <name>` is passed (repeatable), puts each listed Cell to sleep via Auto-Sleep before mutating nodes.
3. **Control-plane followers**: upgraded one at a time in ascending `node_id` order, waiting for API readiness and Raft log catch-up after each node.
4. **Control-plane leader**: gracefully steps down leadership (`RaftNode::step_down()`) so an already-upgraded follower assumes leadership, then swaps, reloads, and probes the former leader.
5. **Worker nodes**: upgraded one at a time in sorted name order — cordoned (marking both native and Kubernetes Node `spec.unschedulable=true` + taints), drained of non-DaemonSet scheduled pods across both Kubernetes (`k8s/v1/pods/`) and native (`pods/`) stores so controllers reschedule them onto healthy nodes, swapped and reloaded, probed for readiness, and uncordoned.
6. **Cell resume (optional)**: wakes all Cells suspended in step 2 once node rollout finishes (or automatically during rollback).

Scope flags `--control-plane-only` and `--workers-only` restrict the plan or execution to one tier when desired.

#### Single-Node Mode

When `tachyk upgrade plan` or `apply` detects a single-node deployment (1 control-plane node with 0 separate peer workers or a combined single node), it sets `cluster_topology: "single_node"` in JSON output, prints an explicit `single_node_notice` explaining the brief API restart window (no Raft follower failover is possible), and bypasses peer worker drain / `topologySpreadConstraints` evacuation in favor of a safe in-place binary swap so single-node clusters never deadlock on drain.

### `tachyk upgrade apply`

Executes the staged rolling upgrade with fail-closed operational pre-flight, optional Cell suspension/exclusion (`--suspend-cell`, `--exclude-cell`), SHA-256 verification, atomic binary backup and swap (staged temp file + `0755` permissions + `fsync` + `rename`), optional daemon reload hook (`--reload-cmd`), and automatic rollback enabled by default.

```sh
tachyk upgrade apply \
  --endpoints 10.0.0.1:7443,10.0.0.2:7443,10.0.0.3:7443 \
  --target-version 0.6.0 \
  --binary ./tachyk-0.6.0 \
  --sha256 <expected-sha256-hex> \
  --install-path /usr/local/bin/tachyk \
  --reload-cmd "systemctl restart tachyk" \
  --suspend-cell tenant-a \
  --exclude-cell tenant-b \
  --health-timeout-secs 30 \
  --drain-timeout-secs 30
```

Pass `--skip-preflight` or `--force` to override critical operational pre-flight findings when intentional. State, pre-flight findings, excluded/suspended Cells, and backups are persisted atomically under `<data-dir>/upgrade/upgrade-state.json` (overridable via `--state-dir`).

### `tachyk upgrade status`

Displays the current or last upgrade phase (`in_progress`, `completed`, `rolled_back`, or `failed`), detected cluster topology, excluded/suspended Cells, artifact SHA-256 digests, backup location, per-step outcomes, and rollback verification status.

```sh
tachyk upgrade status --output json
```

### `tachyk upgrade rollback`

Manually restores the recorded known-good backup binary (verifying its SHA-256 digest before swapping), runs `--reload-cmd` if provided, and verifies endpoint health and Raft quorum recovery.

```sh
tachyk upgrade rollback \
  --endpoints 10.0.0.1:7443,10.0.0.2:7443,10.0.0.3:7443 \
  --reload-cmd "systemctl restart tachyk"
```

## HA Quorum Guarantees and Automatic Rollback

- **Pre-flight fail-closed**: `tachyk upgrade apply` aborts before mutating any binary or node if Raft quorum is degraded, no leader is elected, or operational pre-flight reports any critical finding (unless `--force` or `--skip-preflight` is passed).
- **Zero-downtime rotation**: Because followers upgrade first and the leader steps down only after followers are healthy, a 3-node Raft cluster maintains quorum throughout every node restart.
- **Automatic rollback**: When `--auto-rollback true` (the default) is set and any node fails its reload or readiness probe within `--health-timeout-secs`, `tachyk upgrade` atomically restores the backed-up binary, re-runs the reload hook, uncordons any cordoned worker, resumes any suspended Cells, verifies health recovery, and records `phase = "rolled_back"` in `upgrade-state.json`.

## Verification

Integration tests in `crates/tachyk-cli/tests/rolling_upgrade.rs` verify:

- Operational pre-flight detection of `hostPath` / `emptyDir` / hostname-pinned pods, low disk space, insufficient worker drain capacity headroom, blocking `PodDisruptionBudget`s, third-party scheduler leases and custom `schedulerName`, and manual `kube-system` drift.
- Fail-closed `tachyk upgrade apply` blocking on critical pre-flight findings without mutating the installed binary, and `--force` override.
- Explicit single-node topology detection (`cluster_topology: "single_node"`), restart-window notice, and deadlock-free in-place worker swap with `topologySpreadConstraints`.
- Cell-aware `--suspend-cell` (Auto-Sleep pause before rollout and wake after completion/rollback) and `--exclude-cell` state recording.
- A 3-node HA Raft cluster rolling upgrade under continuous concurrent API read/write load with zero failed requests across follower rotation, leader step-down, and worker cordon/drain/uncordon.
- Automatic rollback restoring the exact previous binary (SHA-256 verified) and recovering 3-node cluster health when an unhealthy target binary fails its readiness probe.
