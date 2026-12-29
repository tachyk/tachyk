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
  - `remove_voter(node_id)`: commits a membership entry removing a voting peer (stepping down cleanly if the leader removes itself).
- Updated peer lists are persisted durably in `RaftStorage` so restarted nodes rejoin with the latest cluster configuration.

## 4. Durability & `InstallSnapshot` (`storage.rs`)

- **Hard state (`raft_hard_state.bin`):** Atomic `tmp -> sync_all -> rename -> dir fsync` persistence of `(current_term, voted_for, crc32)` before every vote or term increment.
- **Shared `WalIoBackend` & pre-zeroed log segments (`raft_log.wal`):** Uses the same `io_uring` / `pwrite+fdatasync` `WalIoBackend` and pre-zeroed segment strategy as `tachyk-wal`, with CRC32 framing and torn-tail truncation on recovery.
- **`InstallSnapshot`:** Brings lagging or fresh followers up to `snapshot_index` atomically before resuming incremental `AppendEntries`.

## 5. CLI Flags & Subcommands

- Bootstrap a 3-node cluster:
  `tachyk serve --listen <addr> --node-id <u64> --raft-addr <host:port> --peers <id=host:port,...>`
- Dynamic membership changes:
  - `tachyk join --peer <existing-raft-addr> --node-id <u64> [--raft-addr <host:port>]`
  - `tachyk leave --node-id <u64> [--peer <existing-raft-addr>]`
- Inspection and benchmarks:
  - `tachyk cluster status --addr <uds|tcp>`
    - The leader reports a peer as `up` when it has recently received a response from that peer. Followers periodically probe their peers with read-only PreVote requests, which older releases also understand, so the status is accurate from any node. A peer is reported as `down` when no recent contact has been recorded (within `2 * election_timeout_max`, 600 ms by default). These probes do not affect elections, replication, or leader leases.
  - `tachyk bench-raft --addrs <addr1,addr2,addr3> [--write-ops 4000] [--read-ops 40000] [--threads 8]`

## 6. Verification

- Multi-node E2E and hardening tests in `crates/tachyk-raft/tests/raft_e2e.rs` and `crates/tachyk-cli/tests/cli_e2e.rs`: 3-node election/replication, leader `SIGKILL` failover under active load, `InstallSnapshot` catch-up, minority partition rejection and heal convergence, and live `add_voter`/`remove_voter` membership changes.
