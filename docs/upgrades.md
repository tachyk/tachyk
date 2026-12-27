# Zero-Downtime Rolling Upgrades

`tachyk upgrade` performs deterministic, zero-downtime rolling upgrades across control-plane (Raft HA or single-node) and worker nodes with SHA-256 artifact verification, atomic staged binary swaps, worker cordon/drain/uncordon, and automatic rollback if any node fails health or quorum checks.

## Subcommands

### `tachyk upgrade plan`

Inspects every control-plane endpoint, checks Raft quorum health and leader status, discovers registered worker nodes, and prints a deterministic step-by-step upgrade plan in human-readable text or JSON.

```sh
tachyk upgrade plan \
  --endpoints 10.0.0.1:7443,10.0.0.2:7443,10.0.0.3:7443 \
  --target-version 0.4.0

# Machine-readable JSON output for automation
tachyk upgrade plan \
  --endpoints 10.0.0.1:7443,10.0.0.2:7443,10.0.0.3:7443 \
  --target-version 0.4.0 \
  --output json
```

Plan ordering guarantees continuous availability:

1. **Pre-flight**: verifies Raft quorum (`healthy >= floor(N/2) + 1` with an active leader), verifies target artifact SHA-256, takes a store snapshot on the leader, and backs up the current binary.
2. **Control-plane followers**: upgraded one at a time in ascending `node_id` order, waiting for API readiness and Raft log catch-up after each node.
3. **Control-plane leader**: gracefully steps down leadership (`RaftNode::step_down()`) so an already-upgraded follower assumes leadership, then swaps, reloads, and probes the former leader.
4. **Worker nodes**: upgraded one at a time in sorted name order — cordoned with `node.tachyk.dev/unschedulable=true:NoSchedule`, drained of scheduled pods, swapped and reloaded, probed for readiness, and uncordoned.

Scope flags `--control-plane-only` and `--workers-only` restrict the plan or execution to one tier when desired.

### `tachyk upgrade apply`

Executes the staged rolling upgrade with SHA-256 verification, atomic binary backup and swap (staged temp file + `0755` permissions + `fsync` + `rename`), optional daemon reload hook (`--reload-cmd`), and automatic rollback enabled by default.

```sh
tachyk upgrade apply \
  --endpoints 10.0.0.1:7443,10.0.0.2:7443,10.0.0.3:7443 \
  --target-version 0.4.0 \
  --binary ./tachyk-0.4.0 \
  --sha256 <expected-sha256-hex> \
  --install-path /usr/local/bin/tachyk \
  --reload-cmd "systemctl restart tachyk" \
  --health-timeout-secs 30 \
  --drain-timeout-secs 30
```

State and backups are persisted atomically under `<data-dir>/upgrade/upgrade-state.json` (overridable via `--state-dir`).

### `tachyk upgrade status`

Displays the current or last upgrade phase (`in_progress`, `completed`, `rolled_back`, or `failed`), artifact SHA-256 digests, backup location, per-step outcomes, and rollback verification status.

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

- **Pre-flight fail-closed**: `tachyk upgrade apply` aborts before mutating any binary or node if Raft quorum is degraded or no leader is elected.
- **Zero-downtime rotation**: Because followers upgrade first and the leader steps down only after followers are healthy, a 3-node Raft cluster maintains quorum throughout every node restart.
- **Automatic rollback**: When `--auto-rollback true` (the default) is set and any node fails its reload or readiness probe within `--health-timeout-secs`, `tachyk upgrade` atomically restores the backed-up binary, re-runs the reload hook, uncordons any cordoned worker, verifies health recovery, and records `phase = "rolled_back"` in `upgrade-state.json`.

## Verification

Integration tests in `crates/tachyk-cli/tests/rolling_upgrade.rs` verify:

- A 3-node HA Raft cluster rolling upgrade under continuous concurrent API read/write load with zero failed requests across follower rotation, leader step-down, and worker cordon/drain/uncordon.
- Automatic rollback restoring the exact previous binary (SHA-256 verified) and recovering 3-node cluster health when an unhealthy target binary fails its readiness probe.
- End-to-end `tachyk upgrade plan`, `apply`, `status`, and `rollback` CLI execution against a live `tachyk serve` instance.
