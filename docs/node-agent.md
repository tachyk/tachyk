# Container Runtime & Node Agent (`tachyk-agent`)

## 1. Overview & Target Metrics

`tachyk-agent` is the event-driven node agent for `tachyk`. It registers host capacity (CPU/RAM) with `tachyk serve`, sends periodic heartbeats, watches `pods/` over `tachyk-api` (UDS or TCP, zero polling), manages container rootfs/volumes/probes/streams, reports lifecycle transitions (`Scheduled -> Starting -> Running -> Succeeded | Failed`), and reaps all child process groups cleanly on deletion or eviction.

- **Target cold start:** p50 < 10 ms (sandbox) / < 25 ms (Linux namespaces), p99 < 50 ms; >= 100 pods/s in a 100-pod burst.
- **Memory budget:** Steady-state agent `VmRSS` < 30 MiB.

## 2. Runtime Backends & `overlayfs` Rootfs (`runtime.rs`, `oci_image.rs`)

At startup `RuntimeCapabilities::probe()` selects the strongest working backend when `--runtime auto` is set:
1. **`oci` (`crun`):** Generates an OCI runtime bundle (`config.json` + rootfs + volume bind mounts) and manages container lifecycle through `crun`. The agent does not fall back to a host `runc` binary; without `crun`, automatic selection uses one of the built-in backends below. Unprivileged runs use rootless user namespaces and automatically map `/etc/subuid` and `/etc/subgid` ranges when `newuidmap`/`newgidmap` are installed (so multi-UID images such as `nginx` can `chown`/`setuid`, falling back to single-UID mapping when unavailable) while skipping kernel netns/NAT setup. Isolated per-pod Linux network namespaces (`tachyk-br0` + veth), cgroups v2 limits, and built-in ClusterIP/NodePort Service NAT (`TACHYK-SERVICES`) require Linux root privileges (`sudo`); set `TACHYK_AGENT_BUILTIN_NETNS=0` or `TACHYK_AGENT_SERVICE_PROXY=0` to disable either built-in networking component when delegating to an external CNI or standalone `tachyk net`.
2. **`linux-ns`:** Runs pods in unprivileged user/PID/UTS/IPC namespaces via `unshare -r -p -f --mount-proc` with sanitized environment, `setrlimit` (`RLIMIT_AS`/`RLIMIT_NOFILE`), `PR_SET_PDEATHSIG(SIGKILL)`, and dedicated process groups (`setsid`).
3. **`sandbox`:** Portable process-group fallback with per-pod workdir and resource limits for hosts without user namespaces.

- **OCI images & `overlayfs` rootfs:** `oci_image.rs` handles OCI registry pulls and local image layer caching (`tachyk image pull`). `runtime.rs` (`probe_overlayfs_supported`) prepares shared read-only rootfs templates and builds Linux `overlayfs` mount specs (lowerdir/upperdir/workdir/merged) so multiple pods share read-only image layers without copying.

## 3. Volumes & CSI Driver Interface (`volumes.rs`, `csi.rs`)

- **Standard volume mounts (`VolumeMounter`):** Prepares and binds per-pod volumes from `VolumeSource`:
  - `emptyDir` (disk or `EmptyDirMedium` memory-backed, with size tracking via `dir_size_bytes`)
  - `hostPath` (with `HostPathType` validation)
  - `configMap` and `secret` (materialized files with `KeyToPath` item mapping)
  - `projected` and `downwardAPI` volume sources
- **Symlink handling:** Projected Secret and ConfigMap files are written only through directories that contain no symlinks. A symlink at the destination file is removed and replaced. Configure the node data directory as a path without symlinks. Deferred permission changes during OCI image extraction skip symlinks.
- **CSI driver lifecycle (`csi.rs`):**
  - Models `PersistentVolume` and `PersistentVolumeClaim` (`AccessMode`, `ReclaimPolicy`, `VolumePhase`).
  - Defines the `CsiDriver` trait (`NodeStageRequest`, `NodePublishRequest`, `NodeUnpublishRequest`, `NodeUnstageRequest`) with `LocalPathCsiDriver` and `VolumeManager` managing bind, stage, publish, unpublish, and unstage transitions.

## 4. `initContainers` & Pod Probes (`probes.rs`)

- **`initContainers`:** `InitContainerSpec` executes ordered initialization containers before main containers start, capturing exit status and output in `InitContainerResult` and halting pod startup on failure.
- **Startup, readiness, and liveness probes (`ProbeRunner`, `PodReadinessRegistry`):**
  - Supports `ProbeAction` for HTTP/HTTPS (`HttpScheme`), TCP socket, and Exec command probes with configurable initial delay, period, timeout, success threshold, and failure threshold (`ProbeSpec`, `PodProbeConfig`).
  - Tracks per-pod readiness transitions in `PodReadinessState` / `PodProbeSnapshot`.
  - HTTPS `httpGet` probes skip certificate verification by default, matching the kubelet. Pod annotations `probes.tachyk.dev/<probe>-tls-verify`, `-tls-ca`, and `-tls-server-name` enable verification per probe. See [Container Probes and HTTPS Certificate Verification](probes.md).

## 5. Streaming Backends: `logs`, `exec`, and `port-forward` (`streams.rs`)

- **Logs (`PodLogBuffer`, `PodLogRegistry`):** Bounded ring-buffer capture of stdout and stderr (`LogStreamKind`, `LogEntry`) supporting tail, timestamp, and follow queries (`LogQuery`).
- **Exec (`PodExecSession`, `ExecRequest`):** Runs commands inside a pod context and streams stdout/stderr chunks (`ExecOutputChunk`) plus exit code (`ExecResult`).
- **Port-forward (`LocalPortForwarder`, `PortForwardTunnel`):** Bidirectional TCP tunneling to pod endpoints with byte/connection counters (`PortForwardStats`).
- **Kubernetes HTTP shim integration:** `PodLogRegistry` and `PodExecSession` are wired directly into `tachyk-compat` for `/pods/{name}/log`, `/exec`, `/attach`, and `/portforward` (including K8s 1.38 WebSocket `v5.channel.k8s.io`).

## 6. Graceful Termination, CLI & Tests

- Pod deletion, eviction, or agent shutdown sends `SIGTERM` to the process group (`-pgid`), waits for the grace period, then sends `SIGKILL` and reaps every child (0 zombies/orphans).
- **CLI:**
  - `tachyk agent --addr <uds|tcp> --node <name> [--cpu-m <n>] [--mem-mib <n>] [--runtime auto|sandbox|linux-ns|oci] [--work-dir <dir>] [--heartbeat-ms <ms>]`
  - `tachyk image pull <ref>`
  - `tachyk bench-agent --addr <uds|tcp> [--pods 100] [--runtime auto|sandbox|linux-ns|oci]`
- **Projected & Downward API Volumes + Env Expansion:** Standalone `downwardAPI` volumes (`fieldRef` and `resourceFieldRef` with `divisor`), combined `projected` volumes (`configMap`, `secret`, `downwardAPI`, `serviceAccountToken`) using atomic `..data` symlink swaps, and `env.rs` resolving `envFrom`, `valueFrom`, and Kubernetes `$(VAR_NAME)` / `$(LITERAL)` expansion across container `env`, `command`, and `args`.
- **Tests:** `crates/tachyk-agent/tests/agent_e2e.rs` plus unit tests across `volumes.rs`, `env.rs`, `csi.rs`, `probes.rs`, `streams.rs`, `runtime.rs`, and `oci_image.rs`.

## Workload directory permissions

The agent gives its work directory and the pod, container, root filesystem, and volume parent directories below it read and execute permissions for group and other users, even when the agent runs with a restrictive umask such as `077`. It adds no write permissions and does not follow symbolic links inside the work directory. The process umask remains unchanged. Directories above the agent's work directory keep their permissions, and private Secret volumes and projected secret files keep their restricted modes.

## Workload file descriptor limits and pod addresses

OCI workload containers start with a soft `RLIMIT_NOFILE` of 4096 and a hard limit of 1048576, so workloads such as Memcached can raise their own open-file limit.

A graceful pod deletion removes the native pod record before the `preStop` hook finishes. The agent keeps that pod's network namespace and work directory until shutdown completes, so the hook can still reach other pods and a concurrent orphan sweep or a second stop does not delete them early.

When the agent restarts, it reserves pod addresses that existing `tachyk-*` pod network namespaces still hold. If a stored pod address is held by another pod namespace, the agent allocates a new address instead of reusing it.

When a root agent starts a pod with `hostUsers: false` and the kernel cannot idmap the overlay mount itself, the agent idmaps the overlay lower layers and leaves the upper and work directories unmapped so the overlay remains writable. It then copies that merged tree into the pod work directory, restores owners that the idmapped view had already shifted, and idmaps the copy. The rebuilt overlay root directory is otherwise not writable from inside the pod user namespace, even when `readOnlyRootFilesystem` is false. It creates missing bind-mount targets in that root filesystem before the container starts.
