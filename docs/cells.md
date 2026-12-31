# Virtual Sub-Clusters (`tachyk cell` / "Cells")

**Cells** provide lightweight, fully isolated virtual Kubernetes control planes on a single host cluster or workstation. Each Cell runs its own dedicated `tachyk_store::Store`, Write-Ahead Log (WAL), CA/mTLS certificates, and Kubernetes HTTP/1.1 + HTTP/2 API server, booting in sub-second time and syncing workloads into a scoped host namespace.

## Why Cells?

- **Sub-second provisioning**: Spin up an isolated Kubernetes API server with its own namespaces, CRDs, RBAC, ConfigMaps, Secrets, and kubeconfig in milliseconds.
- **Complete control-plane isolation**: Objects created in Cell `alpha` are invisible to Cell `beta`; each Cell maintains its own store directory and CA trust root.
- **Auto-sleep and transparent wake-on-request**: Idle Cells flush WAL state, stop their inner API server and reconcilers, and drop their in-memory store to near-zero RAM/CPU while keeping a lightweight front-door TCP listener bound. The first incoming `kubectl` or HTTP/HTTPS request transparently wakes the Cell without dropping the client connection.
- **Instant copy-on-write / hardlink snapshot and clone**: Snapshot a Cell's atomic `snapshot.bin` via O(1) filesystem hardlinks and clone an entire Kubernetes control plane into a brand-new isolated Cell in milliseconds. Mutating a clone never affects its source Cell.
- **Host-namespace workload syncing**: Pods scheduled inside a Cell can be mirrored into a scoped host namespace (`--host-namespace`, defaulting to `tachyk-cell-<name>`) with deterministic names (`<cell>--<cell-ns>--<pod>`) and `tachyk.dev/cell` labels.

## Quick Start

```bash
# 1. Create a Cell with automatic idle sleep after 5 minutes
tachyk cell create alpha --idle-timeout 5m

# 2. Export its standalone kubeconfig and use standard kubectl
tachyk cell kubeconfig alpha > /tmp/alpha.kubeconfig
KUBECONFIG=/tmp/alpha.kubeconfig kubectl get namespaces

# 3. Inspect running Cells
tachyk cell ls
tachyk cell status alpha

# 4. Suspend and wake on demand (or let an incoming API request wake it automatically)
tachyk cell sleep alpha
KUBECONFIG=/tmp/alpha.kubeconfig kubectl get namespaces   # transparently wakes alpha!
tachyk cell wake alpha

# 5. Instant snapshot and clone
tachyk cell snapshot alpha pre-migration
tachyk cell clone alpha@pre-migration alpha-staging

# 6. Cleanly destroy a Cell
tachyk cell rm alpha-staging
tachyk cell rm alpha
```

## CLI Reference

| Command | Description |
| --- | --- |
| `tachyk cell create <name> [flags]` | Create and start a new isolated Cell (`--idle-timeout`, `--host-namespace`, `--kubeconfig`, `--port`, `--no-tls`). |
| `tachyk cell ls [--json]` | List all Cells with state (`Running`, `Sleeping`, `Stopped`), endpoint, uptime, last-request timestamp, and pod count. |
| `tachyk cell status <name> [--json]` | Show detailed status, sleep/wake counters, and paths for a single Cell. |
| `tachyk cell sleep <name>` | Flush WAL state and suspend a running Cell to `Sleeping` (near-zero RAM/CPU). |
| `tachyk cell wake <name>` | Wake a sleeping or stopped Cell immediately. |
| `tachyk cell snapshot <name> <snapshot-id>` | Persist an atomic store snapshot and create an O(1) hardlinked snapshot manifest. |
| `tachyk cell clone <source> <new-name> [flags]` | Clone a live Cell (`<cell>`), named snapshot (`<cell>@<snapshot-id>`), or unique snapshot ID into a brand-new isolated Cell. |
| `tachyk cell kubeconfig <name>` | Print the standalone kubeconfig YAML for a Cell to stdout. |
| `tachyk cell rm <name>` | Stop the Cell daemon, remove host-mirrored pods, and delete local Cell state. |

## Architecture

### Directory Layout

Each Cell is stored under `<data-dir>/cells/<name>/`:

- `cell.json`: Persisted Cell metadata (endpoint, port, host namespace, idle timeout, kubeconfig path).
- `store/`: Isolated `tachyk-store` directory (`snapshot.bin` and `wal.log`).
- `pki/`: Dedicated ECDSA P-256 CA, server, and admin mTLS certificates.
- `kubeconfig.yaml`: Standalone kubeconfig referencing the Cell's endpoint and CA.
- `control.sock` / `daemon.json`: Local Unix domain socket and PID file for live daemon control.

Snapshots are stored under `<data-dir>/cells/.snapshots/<cell>/<snapshot-id>/`:

- `snapshot.json`: Snapshot manifest (source Cell, revision, hardlinked/copied file counts, byte size).
- `store/snapshot.bin`: O(1) hardlink to the immutable point-in-time snapshot inode (never modified in place; future snapshots replace `snapshot.bin` via atomic rename).
- `store/wal.log`: Independent copy of any active WAL frames so source and clones never alias writes.

### Auto-Sleep and Transparent Wake-on-Request Proxy

Each Cell binds a lightweight front-door TCP listener on `127.0.0.1:<port>`. While `Running`, the Cell's `tachyk-compat` Kubernetes HTTP/1.1 + HTTP/2 server runs on an internal ephemeral loopback socket. When `--idle-timeout` elapses with no API traffic (or when `tachyk cell sleep <name>` is called):

1. Active proxied connections are closed so keep-alive tasks exit cleanly.
2. The Cell flushes its WAL, stops the inner HTTP server and workload syncer, and drops its `Arc<Store>` completely.
3. The front-door TCP listener stays open. On the next incoming TCP connection, the proxy transparently reopens the store, boots the inner server, and relays the stream bidirectionally without dropping the client connection.

### Per-Cell Two-Phase CA Rotation

Each Cell uses a dedicated ECDSA P-256 Root CA under `<data-dir>/cells/<name>/pki/` and hot-reloads both leaf certificates and its CA trust bundle without restarting the Cell:

```bash
tachyk cert rotate-ca start    --cell alpha   # dual-CA bundle (old + new), reissued leafs, refreshed kubeconfig
tachyk cert rotate-ca status   --cell alpha   # inspect phase, bundle fingerprints, and leaf issuers
tachyk cert rotate-ca complete --cell alpha   # drop old CA once all clients have refreshed kubeconfig
tachyk kubeconfig              --cell alpha   # print or write the refreshed Cell kubeconfig
```

## Security Defaults

In builds from the current source, every Cell API server requires authentication and enforces RBAC. Each Cell has its own randomly generated admin token, stored in `pki/admin.token` with mode `0600`. A token for one Cell is not accepted by another Cell. Cells started with TLS require mutual TLS; use the kubeconfig exported by the Cell to connect.

Before mirroring a Pod from a Cell into the host namespace, tachyk rejects Pods that violate the restricted Pod Security Standards. This includes host namespaces, host paths and other non-restricted volumes, privileged containers, privilege escalation, running as root, disallowed capabilities, host ports, and unsafe sysctls or SELinux options. If an existing mirrored Pod becomes invalid, tachyk removes its host copy.

tachyk removes fields that target host nodes or use host identities, such as `nodeName`, `serviceAccountName`, and `hostAliases`. Mirrored containers cannot escalate privileges, all capabilities are dropped, and service account tokens are not mounted automatically. Managed host namespaces enforce `pod-security.kubernetes.io/enforce=restricted`.

## Enterprise Dedicated-Node Cells

For regulated multi-tenant environments requiring hardware-level isolation, `tachyk Enterprise` extends Community Cells with **Dedicated-Node Cells** (`tachyk-cell-enterprise`):

- Dedicated node pools enforced via `tachyk.dev/cell=<name>:NoSchedule` taints and matching toleration injection.
- Hard per-Cell CPU, memory, pod, and network egress quota policies.
- Default-deny cross-Cell network traffic enforcement.
- Cryptographic enterprise license gate verification.
