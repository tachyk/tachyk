# Zero-Downtime Rolling Upgrades

`tachyk upgrade` performs deterministic, zero-downtime rolling upgrades across control-plane (Raft HA or single-node) and worker nodes with operational pre-flight verification, Cell-aware suspension, Sigstore signature and SHA-256 artifact verification, atomic staged binary swaps, worker cordon/drain/uncordon, and automatic rollback if any node fails health or quorum checks.

## Changes when upgrading to v0.6.0

- **Breaking: node image signature policy enforced by default for `ghcr.io/tachyk/*`.** The node agent now requires a valid Cosign v3 Sigstore bundle v0.3 attached via OCI 1.1 Referrers (with `sha256-<hex>` tag-schema fallback) from `.github/workflows/container.yml` before unpacking or reusing cached `ghcr.io/tachyk/*` images. Unsigned or locally re-tagged images under `ghcr.io/tachyk/*` fail closed unless overridden via `TACHYK_IMAGE_POLICY` or `/etc/tachyk/image-policy.json`. See [Image signature policy](image-signature-policy.md).
- **Breaking: `io_uring` is off by default.** The WAL uses `pwrite+fdatasync` after the upgrade. To keep the previous backend, start the server with `--enable-io-uring` or set `TACHYK_ENABLE_IO_URING=true` (Terraform: `enable_io_uring = true`). `--disable-io-uring` remains accepted.
- **Breaking when enabled: host firewall.** `tachyk serve --host-firewall` installs a default-deny inbound nftables firewall. It is off unless enabled. Before enabling it, verify the SSH port and add any new joining nodes and other clients to `--host-firewall-peers`. See [Host Firewall](kernel-security.md#host-firewall).

## Breaking security defaults

Before upgrading to v0.6.0 or a newer development build from main, check workloads against the new defaults: Pod Security Admission `restricted`, `hostUsers: false` where supported, and audit logging enabled. Migration options are listed in [Secure Product Defaults](security/secure-defaults.md#breaking-changes-when-upgrading).

The mTLS API listener also renews its serving certificate automatically when the cluster CA private key is available. See [Short-Lived Credentials and Join Tokens](security/short-lived-credentials.md).

Before upgrading to v0.6.0, replace secret values on tachyk command lines: use `tachyk serve --k8s-token-file <path>` or `TACHYK_K8S_TOKENS` instead of `--k8s-token`, and `--token-file <path>` or the corresponding environment variable instead of `--token` for `tachyk join`, `tachyk tenant create`, and `tachyk autoscaler run`. Secret arguments are rejected by default. See [Secrets Never on the Command Line](security/secure-defaults.md#secrets-never-on-the-command-line).

For Terraform deployments, the module passes the new security flags only to binaries that support them. The module currently defaults to v0.5.1; set `tachyk_version` to `"0.6.0"` when v0.6.0 is released. All v0.6.0 breaking changes are listed in [CHANGELOG.md](../CHANGELOG.md#060---2026-12-31).

## Raft mutual TLS when upgrading to v0.6.0

Starting with v0.6.0, multi-member Raft clusters refuse plaintext peer RPCs by default. Before upgrading a cluster that currently uses plaintext Raft traffic:

1. Deploy certificates from the same CA to every control-plane member. Each certificate must include `localhost` in its SAN and allow server and client authentication.
2. Configure mutual TLS with `--tls-cert`, `--tls-key`, and `--tls-client-ca` on every member. Enabling TLS on one member while others still use plaintext interrupts communication between them, so coordinate the switch across all members.
3. If certificates are not yet deployed, temporarily add `--insecure-raft-plaintext` (or set `TACHYK_INSECURE_RAFT_PLAINTEXT=true`) to every member on an isolated network. Remove the opt-in after deploying certificates.

Terraform and OpenTofu modules now default `raft_mtls` to `true`. Clusters already using Raft mutual TLS and single-node servers need no changes.

## Recorded live upgrade

The [live recording on tachyk.dev](https://tachyk.dev/#rolling-upgrade) shows a three-node cluster upgraded from `v0.5.0` to `main` (`6d99f963`) on 2026-12-29. All 7 upgrade steps succeeded. In-cluster load generators recorded 0 failed requests out of 4,538 API requests and 0 out of 4,538 Service requests during the upgrade, and 0 out of 586 requests of each type afterwards. After the upgrade, all 3 nodes reported both peers as up.

## Upgrading to v0.5.1

[v0.5.1](https://github.com/tachyk/tachyk/releases/tag/v0.5.1) is a security release published on 2026-12-31. Upgrade from v0.5.0 or earlier. Before upgrading:

- If you use `tachyk serve --k8s-http`, configure TLS and authentication with RBAC or OIDC. Reverse proxies that forward identity headers must use verified mutual TLS.
- Cell API clients must authenticate using the per-Cell admin token or a mutual TLS client certificate. Pods that request host privileges are rejected when a Cell mirrors them to the host cluster.

See the security advisories [GHSA-6x98-7vmx-pg79](https://github.com/tachyk/tachyk/security/advisories/GHSA-6x98-7vmx-pg79), [GHSA-5cc7-76px-x36q](https://github.com/tachyk/tachyk/security/advisories/GHSA-5cc7-76px-x36q), [GHSA-xj57-gv5x-wj4m](https://github.com/tachyk/tachyk/security/advisories/GHSA-xj57-gv5x-wj4m), [GHSA-2v4j-hp5v-4ch7](https://github.com/tachyk/tachyk/security/advisories/GHSA-2v4j-hp5v-4ch7), and the [changelog](../CHANGELOG.md#051---2026-12-31) for details.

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

Before changing any node, `tachyk upgrade apply` verifies the Sigstore signature
of the binary. Use `--bundle` for the binary's bundle (auto-detected as
`<binary>.sigstore.json`), `--checksums` for a checksum manifest with its adjacent
bundle, or both, and optionally `--provenance` for signed SLSA provenance.
The signature must come from the `tachyk/tachyk` release workflow for the
`--target-version` release. Unsigned, tampered, or mismatched binaries are
refused. These checks are available on `main` and in releases built from it;
the published `v0.5.1` binary checks SHA-256 only.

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

## Maintenance Windows and Opt-In Automatic Upgrades

`tachyk maintenance` schedules rolling upgrades inside a recurring maintenance window. Automatic upgrades are disabled by default and only run after an operator opts in with `--auto-upgrade patch` or `--auto-upgrade minor`.

### `tachyk maintenance set`

Stores the maintenance configuration in the cluster store (key `tachyk/system/maintenance/config`). Use `--addr` to write to a running cluster; without `--addr` the local `--data-dir` store is used.

```sh
tachyk --addr 127.0.0.1:7443 maintenance set \
  --window "Sun 02:00-04:00 Europe/Berlin" \
  --auto-upgrade patch \
  --channel stable
```

- `--window "<Day> <HH:MM>-<HH:MM> <IANA time zone>"` accepts `Mon`..`Sun` or `Daily`. When the end time is not later than the start time, the window crosses midnight into the next day, for example `Sat 23:00-01:30 Europe/Berlin`.
- Windows are evaluated in the named time zone, including daylight saving time. The host's IANA time zone database is used when it contains the zone; otherwise tachyk uses the public-domain IANA time zone data (2026f) embedded in the binary, so named time zones also work on minimal and air-gapped hosts. A start time that falls into a spring-forward gap moves to the transition instant. On a fall-back day the window starts at the first occurrence of an ambiguous start time and ends at the last occurrence of an ambiguous end time.
- `--auto-upgrade none|patch|minor`: `patch` applies newer patch releases of the current minor version, `minor` also applies newer minor releases of the current major version. Major version upgrades are never automatic. With `patch`, a newer minor release is reported as a pending upgrade but not installed.
- `--channel stable` follows published, non-prerelease releases. It is the only supported channel.
- `--release-source <source>` overrides where releases are discovered. The default is the GitHub Releases of `tachyk/tachyk`. A local directory, a `file://` directory, or an HTTP base URL that provides `releases.json`, `<tag>/SHA256SUMS`, `<tag>/SHA256SUMS.sigstore.json`, and `<tag>/<archive>` can be used for mirrors and air-gapped environments. On macOS, provide `SHA256SUMS-darwin` and `SHA256SUMS-darwin.sigstore.json` instead. Builds from the current source and releases built from it require the signature bundle.
- Options omitted on a later `set` keep their stored values.

### `tachyk maintenance status`

Shows the window, whether it is currently open, the next window start in the window's time zone and in UTC, the installed version, the pending upgrade, the last run result, and the `MaintenanceCompleted` condition. `--output json` prints the same data as JSON.

### `tachyk maintenance run-now`

Runs one maintenance pass immediately, regardless of the window. It still honors the automatic upgrade policy, so with `auto-upgrade none` it records `skipped` and changes nothing.

### `tachyk maintenance controller`

Runs the controller loop (`--interval-secs`, default 30; `--once` evaluates a single time). On every tick it checks the stored window. Outside the window it does nothing. Inside the window it:

1. Lists releases from the release source and selects the newest release allowed by the policy.
2. Downloads the platform archive, the release `SHA256SUMS` file, and `SHA256SUMS.sigstore.json`. It verifies the checksum file's Sigstore signature against the release workflow and the selected release tag, then rejects the release if the archive digest does not match. A missing or invalid signature stops the upgrade before extraction. The signature check is available on `main` and in releases built from it.
3. Runs the existing staged rolling upgrade (`tachyk upgrade apply` logic): fail-closed operational pre-flight, snapshot, binary backup, control-plane followers first, leader step-down, workers one at a time with cordon, drain, and uncordon, and automatic rollback when a node fails its health or quorum check.
4. Records the result (`succeeded`, `rolled_back`, `blocked`, `failed`, or `up_to_date`) in the cluster store and writes a Kubernetes Event in `kube-system` with reason `MaintenanceSucceeded`, `MaintenanceRolledBack`, `MaintenanceBlocked`, or `MaintenanceFailed`.

A target version that failed, was blocked by pre-flight, or was rolled back is not retried automatically; run `tachyk maintenance run-now` after fixing the cause, or upgrade manually.

Execution flags: `--endpoints` (defaults to `--addr`), `--install-path` (defaults to the running executable), `--reload-cmd` (executed after each binary swap with `TACHYK_UPGRADE_TARGET` set to the node being upgraded), `--health-timeout-secs`, and `--drain-timeout-secs`. As with `tachyk upgrade apply`, the reload command is responsible for restarting the target node, so multi-node clusters need a reload command that restarts the node named in `TACHYK_UPGRADE_TARGET`.

On mTLS clusters, pass the global `--tls-ca`, `--tls-cert`, and `--tls-key` flags. The maintenance commands and the rolling upgrade they run use these certificates for every connection. Maintenance configuration and status are read consistently from the Raft leader, even when the command connects to a follower, so a change to the automatic upgrade policy takes effect on the next controller pass.

The Terraform module `tachyk/terraform-null-tachyk` exposes `maintenance_window` and `auto_upgrade` and runs the controller as `tachyk-maintenance.service` on the first control-plane node.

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
