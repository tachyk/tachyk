# Multi-Node High Availability & Raft Consensus (`tachyk-raft`)

## 1. Overview & Target Metrics

`tachyk-raft` provides multi-node Raft consensus for `tachyk`: deterministic replication of `Put`/`Delete` mutations, monotonic leader-lease linearizable reads, sub-second leader failover with zero lost acknowledged writes, pre-vote split-brain protection, `InstallSnapshot` catch-up, transparent follower-to-leader forwarding, and dynamic cluster membership changes.

- **Target metrics:**
  - 3-node leader-lease read (8T): sub-100 µs p50, > 80,000 ops/s
  - Leader `SIGKILL` failover: median < 400 ms, 0 lost acknowledged commits
  - Per-node steady-state `VmRSS`: < 40 MiB

## 2. Consensus Engine, Leader-Lease Reads & Pipelined Replication (`node.rs`, `rpc.rs`)

- **Roles & pre-vote:** `Follower`, `Candidate`, `Leader` with a pre-vote phase before real elections so partitioned minority nodes do not bump `current_term` or disrupt a healthy leader upon heal. Fast heartbeats (default `40 ms`) and randomized election timeouts (`150-300 ms`).
- **Group-commit batching & pipelined `AppendEntries`:**
  - Proposals are batched over an `mpsc` channel (up to `max_batch_size = 256`), persisted once to the leader's Raft WAL, and replicated in parallel with pipelined `AppendEntries` RPCs over persistent `TCP_NODELAY` + `TCP_QUICKACK` binary connections (`PeerTransport`).
  - Once a strict majority (`N/2 + 1`) acknowledges, `commit_index` advances, entries apply deterministically to `tachyk-store` (notifying local `Watch` streams immediately), and client waiters resolve.
- **0-RTT Leader-Lease linearizable reads:**
  - While the leader holds a valid monotonic quorum lease refreshed by majority heartbeat acknowledgements, linearizable reads are served directly from local `tachyk-store` in RAM with zero network round trips (0-RTT).
  - If the leader loses majority contact for `2 * election_timeout_min`, the lease expires and the leader steps down (`StepDown -> Follower`), preventing stale reads or split-brain writes.
- **Follower forwarding:** A follower receiving a client `Put`/`Delete` forwards it to the current leader over the Raft peer channel, or returns an explicit no-leader/no-quorum error.

## 3. Dynamic Cluster Membership Changes (`add_voter` / `remove_voter`)

- Supports live voting membership updates without restarting the cluster via Raft single-server membership change safety (one membership change committed at a time):
  - `add_voter(node_id, raft_addr)`: commits a membership entry adding a voting peer, updates the active peer set and quorum calculation, and replicates log/snapshot state to the new node.
  - If a replication round fails while the leader remains in the same term, the leader retransmits the same log entries until a quorum commits them or the 1,500 ms retry deadline expires. It also succeeds if a concurrent heartbeat has already committed those entries. A write is never acknowledged without a quorum, and persistent quorum loss still returns `NoQuorum`.
  - `remove_voter(node_id)`: commits a membership entry removing a voting peer (stepping down cleanly if the leader removes itself).
- Updated peer lists are persisted durably in `RaftStorage` so restarted nodes rejoin with the latest cluster configuration.
- When `tachyk serve` runs with `--tls-cert`, `--tls-key` and `--tls-client-ca`, all Raft connections (replication, forwarding, peer health probes and membership changes) require mTLS. Use global `--tls-ca`, `--tls-cert` and `--tls-key` with `tachyk join` and `tachyk leave` for such a cluster.

## 4. Durability & `InstallSnapshot` (`storage.rs`)

- **Hard state (`raft_hard_state.bin`):** Atomic `tmp -> sync_all -> rename -> dir fsync` persistence of `(current_term, voted_for, crc32)` before every vote or term increment.
- **Shared `WalIoBackend` & pre-zeroed log segments (`raft_log.wal`):** Uses the same `pwrite+fdatasync` (default) / opt-in `io_uring` `WalIoBackend` and pre-zeroed segment strategy as `tachyk-wal`, with CRC32 framing and torn-tail truncation on recovery.
- **`InstallSnapshot`:** Brings lagging or fresh followers up to `snapshot_index` atomically before resuming incremental `AppendEntries`.

## 5. CLI Flags & Subcommands

- Bootstrap a 3-node cluster:
  `tachyk serve --listen <addr> --node-id <u64> --raft-addr <host:port> --peers <id=host:port,...> --tls-cert <cert> --tls-key <key> --tls-client-ca <ca>`
- Peer transport security:
  - A server that has other Raft members (listed in `--peers` or restored from persisted membership) refuses to start with plaintext peer RPCs. Configure mutual TLS with `--tls-cert`, `--tls-key`, and `--tls-client-ca`; `--raft-mtls` is then enabled for peer connections.
  - `--insecure-raft-plaintext` (environment `TACHYK_INSECURE_RAFT_PLAINTEXT`) allows plaintext peer RPCs on an isolated network. It prints a startup warning, and `tachyk doctor` reports `cluster.raft_peer_transport` as a warning while such a server is running.
  - Single-node servers without peers keep working without TLS. Their Raft port rejects peer RPCs unless mutual TLS or the explicit plaintext opt-in is configured. To add the first peer dynamically with `tachyk join`, start every member with mutual TLS.
  - Migration from earlier releases: this is a breaking change in v0.6.0. Configure TLS on every control-plane member before upgrading, or start members with `--insecure-raft-plaintext` until certificates are deployed. See [Upgrades](upgrades.md#raft-mutual-tls-when-upgrading-to-v060).
  - Terraform and OpenTofu: the [tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk) modules default `raft_mtls` to `true`. The root module's `insecure_raft_plaintext` defaults to `false` and passes `--insecure-raft-plaintext` only when explicitly enabled.

- Dynamic membership changes:
  - `tachyk join --peer <existing-raft-addr> --node-id <u64> [--raft-addr <host:port>]`
  - `tachyk leave --node-id <u64> [--peer <existing-raft-addr>]`
  - Add `--raft-mtls`, `--tls-ca`, `--tls-cert`, and `--tls-key` to these commands to use mutual TLS. See [Raft Peer mTLS](ktls-offload.md#raft-peer-mtls).
- Inspection and benchmarks:
  - `tachyk cluster status --addr <uds|tcp>`
    - The leader reports a peer as `up` when it has recently received a response from that peer. Followers periodically probe their peers with read-only PreVote requests, which older releases also understand, so the status is accurate from any node. A peer is reported as `down` when no recent contact has been recorded (within `2 * election_timeout_max`, 600 ms by default). These probes do not affect elections, replication, or leader leases.
  - `tachyk bench-raft --addrs <addr1,addr2,addr3> [--write-ops 4000] [--read-ops 40000] [--threads 8]`

`tachyk serve` binds the Raft peer address before binding the client API. If the
Raft address cannot be bound, the server exits with an error instead of starting
a node that cannot communicate with its peers. If the Raft task stops
unexpectedly while the server is running, the server also shuts down and returns
an error, allowing a service manager to restart it.

Before binding, the server checks the configured Raft peer transport. A
multi-member cluster without mutual TLS still refuses to start unless
`--insecure-raft-plaintext` is explicitly set. A bind failure never causes the
server to use another address or change its peer transport.

## 6. Verification

- Multi-node E2E and hardening tests in `crates/tachyk-raft/tests/raft_e2e.rs` and `crates/tachyk-cli/tests/cli_e2e.rs`: 3-node election/replication, leader `SIGKILL` failover under active load, `InstallSnapshot` catch-up, minority partition rejection and heal convergence, and live `add_voter`/`remove_voter` membership changes.

## 7. Failure Domains and Voter Placement

A Raft cluster keeps quorum while a majority of its voters are reachable. If
several voters share one failure domain (a zone, site, rack, power feed, or any
other boundary that can fail as a unit), losing that domain can remove the
quorum even though the cluster has multiple nodes. tachyk records the failure
domain of each node and checks the placement of Raft voters.

### Declaring a failure domain

| Command | Effect |
| --- | --- |
| `tachyk serve --node-id <id> --raft-addr <addr> --failure-domain <domain>` | Records the domain of this control-plane voter in the replicated Raft member metadata (`tachyk/raft/members/<node-id>`). |
| `tachyk serve --failure-domain <domain>` (without `--node-id`) | Saves the domain and labels the node registered under this host's name. |
| `tachyk join --url <control-plane> --failure-domain <domain>` | Stores the domain as the node label `topology.kubernetes.io/zone` on the joining worker. |
| `tachyk agent --node <name> --failure-domain <domain>` | Stores the domain as the node label `topology.kubernetes.io/zone`. |
| `tachyk join --peer <addr> --node-id <id> --failure-domain <domain>` | Saves the domain to `<data-dir>/failure-domain`; the server started later with the same `--data-dir` publishes it as member metadata. |

When `--failure-domain` is omitted, tachyk reads `TACHYK_FAILURE_DOMAIN`, then
`<data-dir>/failure-domain` written by an earlier start. tachyk never queries a
cloud metadata service to discover the domain, so the same configuration works
on any cloud, on-premises, bare metal, edge, or air-gapped infrastructure.

A domain must be a valid Kubernetes label value: at most 63 characters, letters,
digits, `-`, `_` and `.`, starting and ending with a letter or digit.

Example for a 3-voter cluster:

```bash
tachyk serve --listen 10.0.0.11:7443 --node-id 1 --raft-addr 10.0.0.11:7501 --peers 1=10.0.0.11:7501,2=10.0.0.12:7501,3=10.0.0.13:7501 --failure-domain zone-a --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt
tachyk serve --listen 10.0.0.12:7443 --node-id 2 --raft-addr 10.0.0.12:7501 --peers 1=10.0.0.11:7501,2=10.0.0.12:7501,3=10.0.0.13:7501 --failure-domain zone-b --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt
tachyk serve --listen 10.0.0.13:7443 --node-id 3 --raft-addr 10.0.0.13:7501 --peers 1=10.0.0.11:7501,2=10.0.0.12:7501,3=10.0.0.13:7501 --failure-domain zone-c --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt
```

### Terraform and OpenTofu

The root module and provider modules in [tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk)
accept `control_plane_failure_domains`, a list with one domain per control-plane
server, and `worker_failure_domain` for the worker pool. The
`cloud-init-worker-join` module accepts `failure_domain`, which it passes to
`tachyk join --failure-domain`.

### Placement rule

With `n` voters, the quorum is `floor(n / 2) + 1`. Losing `k` voters removes the
quorum when `k >= n - quorum + 1`. tachyk warns when any single failure domain
contains at least that many voters:

| Voters | Quorum | Voters in one domain that put quorum at risk |
| --- | --- | --- |
| 3 | 2 | 2 |
| 4 | 3 | 2 |
| 5 | 3 | 3 |

For 3 or 5 voters, place each voter in its own failure domain. Recommended
placement for any infrastructure: one voter per zone, site, or rack, with an odd
voter count.

### `tachyk doctor`

`tachyk doctor --addr <endpoint>` reports the check `cluster.failure_domains`:

| Result | Meaning |
| --- | --- |
| `PASS` | No failure domain holds enough voters to remove the quorum, or the server has a single voter. |
| `WARN` | All voters share one failure domain, or one domain holds enough voters that losing it loses quorum. The remediation names the recommended placement. |
| `SKIP` | At least one voter has not declared a domain and no domain is known to hold a quorum-critical share, or the server runs in single-node mode. |

### `tachyk status --format json`

`tachyk status --format json [--addr <endpoint>]` prints a JSON document with
named conditions. Without `--format json`, the text output is unchanged.

```json
{
  "schemaVersion": 1,
  "kind": "TachykStatus",
  "tachykVersion": "0.5.1",
  "target": "127.0.0.1:7443",
  "store": {
    "revision": 42,
    "durableRevision": 42,
    "liveKeys": 17,
    "shards": 64,
    "walBytes": 8192,
    "snapshotRevision": 0
  },
  "raft": { "mode": "raft", "nodeId": 1, "role": "leader", "leaderId": 1 },
  "voters": [
    { "node_id": 1, "failure_domain": "zone-a" },
    { "node_id": 2, "failure_domain": "zone-b" },
    { "node_id": 3, "failure_domain": "zone-c" }
  ],
  "nodes": [
    { "name": "worker-1", "ready": true, "failureDomain": "zone-a" }
  ],
  "conditions": [
    { "type": "RaftQuorum", "status": "True", "reason": "LeaderElected", "message": "leader 1 elected; 3 voter(s), quorum 2" },
    { "type": "VotersSpreadAcrossFailureDomains", "status": "True", "reason": "VotersSpread", "message": "Raft voters are spread across 3 failure domains; losing any one domain keeps the quorum of 2 (zone-a=[1] zone-b=[2] zone-c=[3])" },
    { "type": "NodesReady", "status": "True", "reason": "AllNodesReady", "message": "1 node(s) ready" },
    { "type": "CertificatesValid", "status": "Unknown", "reason": "CertificateDirectoryUnavailable", "message": "no certificate directory found (pass --data-dir <dir> with a pki/ subdirectory)" }
  ]
}
```

Schema stability (`schemaVersion` 1):

- Top-level fields: `schemaVersion`, `kind`, `tachykVersion`, `target`, `store`,
  `raft` (null when read from a local data directory), `voters`, `nodes`,
  `conditions`.
- Every condition has `type`, `status` (`True`, `False`, or `Unknown`),
  `reason` (CamelCase, stable identifier), and `message` (human-readable, not
  stable).
- Conditions are emitted in this order: `RaftQuorum`,
  `VotersSpreadAcrossFailureDomains`, `NodesReady`, `CertificatesValid`.
- Future versions may add fields, conditions, and reasons. Existing field names
  and condition types stay stable within a schema version.

| Condition | `True` reasons | `False` reasons | `Unknown` reasons |
| --- | --- | --- | --- |
| `RaftQuorum` | `LeaderElected`, `SingleNode` | `NoLeader` | `ClusterStatusUnavailable` |
| `VotersSpreadAcrossFailureDomains` | `VotersSpread`, `SingleVoter`, `SingleNode` | `AllVotersInOneFailureDomain`, `FailureDomainHoldsQuorum` | `FailureDomainsIncomplete`, `VotersUnknown` |
| `NodesReady` | `AllNodesReady` | `NodesNotReady` | `NoNodesRegistered` |
| `CertificatesValid` | `CertificatesValid`, `CertificateExpiringSoon` | `CertificateExpired`, `CertificateUnreadable` | `CertificateDirectoryUnavailable` |

`tachyk doctor` and `tachyk status --format json` use mTLS when the global
`--tls-ca`, `--tls-cert`, and `--tls-key` options are given (optionally with
`--tls-server-name`). Servers publish failure-domain metadata directly to their
replicated store, including when the native API requires mTLS or RBAC.

`CertificatesValid` inspects `<data-dir>/pki` of the local data directory. When
`--addr` is used without an explicit `--data-dir`, it reports `Unknown`.
