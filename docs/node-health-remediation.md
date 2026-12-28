# Node Problem Detector and Automatic Node Remediation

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

When a node recovers (all problem conditions `False` and fresh heartbeat), the controller automatically clears `tachyk.dev/unhealthy`, uncordons controller-cordoned nodes, resets the state machine to `healthy`, and emits a `NodeRecovered` event.

## CLI Reference

### Control Plane (`tachyk serve`)

~~~bash
tachyk serve \
  --k8s-http 0.0.0.0:6443 \
  --node-problem-detector=true \
  --auto-remediation \
  --remediation-max-unavailable 1 \
  --remediation-cooldown 10m \
  --remediation-heartbeat-timeout 60s \
  --remediation-drain-grace-secs 30 \
  --remediation-provider hetzner \
  --remediation-webhook https://ops.example.com/tachyk/replace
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
