# Node Problem Detector and Automatic Node Remediation

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

`tachyk` includes a pure-Rust **Node Problem Detector (NPD)** running inside `tachyk-agent` and a control-plane **Automatic Node Remediation & Replacement Controller** inside `tachyk-compat`. Zero external sidecars, DaemonSets, or shell scripts are required.

## Built-in Node Problem Detector

Each Node-Agent continuously evaluates host, kernel, runtime, network, and resource health on a configurable interval (`--npd-interval-secs`, default `30s`) and reports standard Kubernetes `NodeCondition`s and `v1/Event`s to the control plane.

### Monitored Conditions

| Condition | Source | Default Severity |
| --- | --- | --- |
| `KernelDeadlock` | `/dev/kmsg` (hung tasks, soft/hard lockups, RCU stalls, kernel panics) | Critical |
| `ReadonlyFilesystem` | `/proc/mounts` (`ro` remounts on monitored mounts) and `/dev/kmsg` ext4/xfs errors | Critical |
| `FrequentOOM` | `/proc/vmstat` `oom_kill` delta and `/dev/kmsg` OOM kills over a 5-minute sliding window | Warning |
| `ContainerRuntimeUnhealthy` | Runtime backend / CRI probe health check | Critical |
| `NetworkUnavailable` | CNI / route / DNS reachability probe | Critical |
| `DiskPressure` | `statvfs` on root and container image store mounts (default threshold `85%`) | Warning |
| `MemoryPressure` | `/proc/meminfo` utilization (default threshold `90%`) | Warning |
| `PIDPressure` | `/proc/sys/kernel/pid_max` + `/proc/loadavg` entities (default threshold `85%`) | Warning |

When a condition transitions from `False` to `True`, the detector emits a `Warning` Kubernetes `Event` on the `Node` object and increments `tachyk_node_problems_total`. When the underlying issue clears, the condition automatically transitions back to `False`, restores `Ready=True` if no critical problems remain, and emits a `Normal` recovery `Event`.

Custom probes (`FileContains` and `TcpConnect`) can also be configured via `NodeProblemDetectorConfig::custom_probes`.

## Automatic Node Remediation & Replacement Controller

Automatic remediation is **opt-in** (`--auto-remediation` on `tachyk serve`, disabled by default). When enabled, the controller watches `NodeCondition`s and node heartbeat staleness (`--remediation-heartbeat-timeout`, default `60s`) and executes a 4-stage escalating pipeline:

1. **Cordon & Taint**: marks the node `spec.unschedulable = true` and applies `node.kubernetes.io/unschedulable:NoSchedule` and `tachyk.dev/unhealthy:NoSchedule` taints.
2. **Graceful Drain**: evicts non-DaemonSet, non-mirror pods respecting every matching `PodDisruptionBudget` and `--remediation-drain-grace-secs` (default `30s`).
3. **Self-Heal Action**: publishes a signed control-plane self-heal signal (`tachyk/remediation/signals/<node>`) for local runtime/agent restart or node reboot.
4. **Cloud / Provider Node Replacement Hook**: invokes the configured replacement provider (`none`, `webhook`, `hetzner`, `scaleway`, `fly`, or `bare-metal-ipxe`) via `--remediation-webhook` with a structured JSON payload, idempotency key, dry-run support, and persisted audit trail.

### Safety Rails

Before taking any disruptive action, the controller enforces four hard safety rails:

- **Raft Quorum Guard**: control-plane / Raft voter nodes (`node-role.kubernetes.io/control-plane` or `tachyk.dev/raft-voter=true`) are never cordoned, drained, or replaced if doing so would reduce remaining healthy voters below `(total_voters / 2) + 1`.
- **Cluster-wide `max-unavailable`**: limits concurrent unavailable or remediating nodes (`--remediation-max-unavailable`, e.g. `1` or `25%`).
- **Per-node Cooldown**: enforces a minimum delay between escalations on the same node (`--remediation-cooldown`, default `10m`).
- **PodDisruptionBudget Enforcement**: drain refuses to evict pods protected by a PDB with `disruptionsAllowed == 0` and halts escalation until budget permits.

### Remediation Safety Brake

The safety rails above limit how many nodes remediation may touch, but they still let the controller act on the first nodes it sees. When many nodes look unhealthy at the same moment, the usual cause is not node failure but a network partition, a control-plane problem, or a shared infrastructure outage, and cordoning, draining, or replacing those nodes would make the incident worse. The safety brake pauses **all** automatic remediation stages (cordon, drain, self-heal, and replacement) while the cluster view is unreliable.

The brake engages when any of these conditions holds:

- **Too many nodes unhealthy at once**: more than `--remediation-max-unhealthy` of the registered nodes are NotReady (`Ready` is `False` or `Unknown`) or have a stale heartbeat. The default `30%` means more than 30 percent. In percentage mode the brake also engages when three or more nodes are unhealthy at once, and it never engages for a single unhealthy node, so an isolated node failure is still remediated even in small clusters. A plain count (for example `3`) engages the brake when at least that many nodes are unhealthy.
- **Raft has no leader or no quorum**: in Raft HA mode, `tachyk serve` publishes its local Raft view once per second. If no leader is known, or the leader cannot confirm quorum (no valid quorum lease), remediation pauses. Standalone control planes skip this check.
- **The control plane cannot reach the probe target**: when `--remediation-probe-target` is set (`host:port` or an `http(s)://` URL), the control plane opens a TCP connection to that target before each evaluation. If the connection fails, the control plane itself may be partitioned, so remediation pauses. Choose a stable target that is reachable from the control plane in normal operation, such as a network gateway or an internal service endpoint. Without this flag the probe is disabled.

While the brake is engaged:

- Automatic remediation and `POST /tachyk/v1/remediation/trigger` do not change any node; outcomes report `blocked_by: "safety_brake"`.
- A Kubernetes `Event` with reason `RemediationPaused` is emitted, and the persisted `RemediationPaused` condition records `status`, `reason` (`TooManyUnhealthyNodes`, `RaftLeaderMissing`, `RaftQuorumLost`, `ControlPlaneProbeFailed`, or `AwaitingStableRecovery`), the unhealthy node count, and the unhealthy node names.
- The Prometheus gauge `tachyk_remediation_paused{reason}` is `1`.

The brake releases automatically with hysteresis: after every condition has cleared, remediation stays paused until the conditions have remained clear for 60 seconds, so a flapping network does not repeatedly resume and pause remediation. Recovery handling (uncordoning nodes that became healthy again) is never blocked. The brake state is visible in `tachyk status` (local `--data-dir`), in `GET /tachyk/v1/remediation/status` (`brake` field), and in `tachyk node remediation status`. In [tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk), configure the brake with `remediation_max_unhealthy` and the optional `remediation_probe_target`.

~~~bash
tachyk serve \
  --k8s-http 0.0.0.0:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --auto-remediation \
  --remediation-max-unhealthy 30% \
  --remediation-probe-target 10.0.0.1:443

# Show whether the safety brake is engaged
tachyk --data-dir /var/lib/tachyk status
~~~

When a node recovers (all problem conditions `False` and fresh heartbeat), the controller automatically clears `tachyk.dev/unhealthy`, uncordons controller-cordoned nodes, resets the state machine to `healthy`, and emits a `NodeRecovered` event.

## CLI Reference

### Control Plane (`tachyk serve`)

~~~bash
tachyk serve \
  --k8s-http 0.0.0.0:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --node-problem-detector=true \
  --auto-remediation \
  --remediation-max-unavailable 1 \
  --remediation-cooldown 10m \
  --remediation-heartbeat-timeout 60s \
  --remediation-drain-grace-secs 30 \
  --remediation-provider hetzner \
  --remediation-webhook https://ops.example.com/tachyk/replace \
  --remediation-max-unhealthy 30%
~~~

Add `--remediation-dry-run` to plan and audit remediation actions without mutating cluster state.

### Node Agent (`tachyk agent` / `tachyk join`)

~~~bash
tachyk agent \
  --addr 10.0.0.1:7443 \
  --node worker-1 \
  --node-problem-detector=true \
  --npd-interval-secs 30 \
  --npd-disk-pressure-pct 85 \
  --npd-memory-pressure-pct 90 \
  --npd-pid-pressure-pct 85 \
  --npd-oom-burst-threshold 3
~~~

### Operator Subcommands

~~~bash
# Inspect Node Problem Detector reports
tachyk node health
tachyk node health --node worker-1 --json

# Dry-run or execute node remediation manually
tachyk node remediate worker-1 --dry-run
tachyk node remediate worker-1 --max-stage drain --json

# Inspect remediation states and audit trail
tachyk node remediation status
tachyk node remediation status --json

# Show the remediation safety-brake state
tachyk --data-dir /var/lib/tachyk status
~~~

## HTTP API and Prometheus Metrics

Control-plane endpoints:

- `GET /tachyk/v1/node-health` and `GET /tachyk/v1/node-health/{node}`
- `POST /tachyk/v1/node-health/{node}`
- `GET /tachyk/v1/remediation/status`
- `POST /tachyk/v1/remediation/trigger`

Prometheus metrics exposed on `GET /metrics`:

- `tachyk_node_problems_total{node,condition,severity}`
- `tachyk_node_remediations_total{node,stage,result}`
- `tachyk_node_remediation_blocked_total{node,reason}`
- `tachyk_remediation_paused{reason}`
