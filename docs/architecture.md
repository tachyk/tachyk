# Architecture

`tachyk` is a single Rust binary. The same executable runs the control plane
(`tachyk serve`), the node agent (`tachyk agent`), the networking process
(`tachyk net`), and the client commands. All control-plane components share an
in-memory store; no etcd or external database is required.

```mermaid
flowchart TD
    kube["kubectl / Helm"] -->|HTTP: JSON or Kubernetes Protobuf| http["Kubernetes HTTP API (tachyk-compat)"]
    cli["tachyk CLI"] -->|Binary protocol| bin["Binary API (tachyk-api)"]
    http --> store["In-memory MVCC store (tachyk-store)"]
    bin --> store
    store <-->|HA only| raft["Raft replication (tachyk-raft)"]
    store --> wal["Group-commit WAL and snapshots (tachyk-wal)"]
    sched["Scheduler and controllers"] <-->|Watch and write state| store
    agent["Node agent (tachyk-agent)"] <-->|Binary protocol| bin
    net["Networking (tachyk-net)"] <-->|Watch services and pods| bin
    agent -->|crun / runc, network namespaces| pods["Pods"]
    net --> pods
```

## Request paths

- **Kubernetes HTTP API.** `tachyk serve --k8s-http <addr>` starts a separate
  HTTP/1.1 and HTTP/2 listener. `kubectl` normally sends create requests as
  Kubernetes Protobuf; the same listener also accepts JSON and the four Kubernetes
  patch formats, and returns JSON. The listener performs
  authentication, Kubernetes RBAC, and admission (webhooks and CEL), and then
  reads from and writes to the shared store directly. It does not forward
  requests through the binary API server.
  See [API Protocol](api-protocol.md) and
  [Security and Kubernetes Compatibility](security-and-compat.md).
- **Binary API.** The `tachyk` CLI, node agents, and networking process use a
  length-prefixed binary protocol over a Unix domain socket or TCP, optionally
  protected by TLS 1.3 mutual authentication. The binary API server can enforce
  its own RBAC rules. Some CLI commands run locally against the data directory
  without contacting a server.

## Storage and replication

The store keeps current state and MVCC history in memory and notifies watchers
of changes. A background writer appends changes to the WAL in batches and
periodically writes snapshots. By default it uses `pwrite` with `fdatasync`.
With `--enable-io-uring` on Linux, it first tries `io_uring` with `SQPOLL`,
then plain `io_uring`, and falls back to `pwrite` with `fdatasync`.
See [Store and WAL](store-and-wal.md), [Secrets Encryption](secrets-encryption.md),
[Backup and Restore](backup-restore.md), and [Migrations](migrations.md).

A single-node server writes to its local store and WAL. In a high-availability
cluster, typically three or five voters, Raft registers itself as the store's
replicator. Writes from every component then go through Raft, which persists
its own log and applies committed entries to the store. The leader serves
linearizable reads while it holds a quorum lease. Members change with
`tachyk join` and `tachyk leave`. See [Raft High Availability](raft-ha.md).

## Scheduling, nodes, and networking

- The scheduler and the deployment reconciler watch the store directly and
  write pod bindings and workload changes back to it. The control plane does
  not send requests to the scheduler for individual workloads.
  See [Scheduler](scheduler.md).
- Each node agent watches pods through the binary API, runs the pods assigned
  to its node with `crun` or `runc` (or a fallback runtime), and reports
  status back through the same API. See [Node Agent](node-agent.md).
- Pod networking uses per-pod Linux network namespaces, a host bridge, and
  optional VXLAN or WireGuard overlays. External CNI plugins are also
  supported. `tachyk net` and the node agent watch services and pods to keep
  service proxying, DNS, and network policies up to date.
  See [Networking](networking.md).

## Cells

Each Cell is an isolated Kubernetes control plane with its own store, WAL,
certificate authority, kubeconfig, and Kubernetes HTTP API server. A front-door
proxy wakes a sleeping Cell when a request arrives. Pods created in a Cell can
be synchronized into a dedicated namespace on the host cluster.
See [Cells](cells.md).

## Workspace crates

| Crate | Responsibility |
| --- | --- |
| `tachyk-wal` | WAL, I/O backends, snapshots, point-in-time recovery, replay |
| `tachyk-store` | In-memory MVCC store, watches, backups |
| `tachyk-raft` | Raft consensus and replicated writes |
| `tachyk-api` | Binary API server and client |
| `tachyk-compat` | Kubernetes HTTP API, admission, controllers, Cells |
| `tachyk-scheduler` | Pod scheduling and deployment reconciliation |
| `tachyk-agent` | Node agent, OCI runtimes, images, volumes, CSI |
| `tachyk-net` | Pod networking, overlays, service proxy, DNS, network policies, Gateway API |
| `tachyk-security` | Certificates, RBAC, encryption, audit, SPIFFE |
| `tachyk-cli` | The `tachyk` binary and all of its commands |
| `xtask` | Repository checks and maintenance tasks (`cargo xtask`) |

`fuzz/` is a separate Cargo workspace containing the `cargo-fuzz` targets.
`appliance/` builds the read-only tachyk OS appliance around the binary.
