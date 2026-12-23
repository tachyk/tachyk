# Module Spec: Multi-Node High Availability & Raft Replication (`tachyk-raft`)

## 1. Goal & Target Metrics
- **Scope:** Multi-node high-availability consensus (Raft) for `tachyk`: deterministic replication of all `Put`/`Delete` mutations across cluster nodes, zero data loss on leader `SIGKILL`, split-brain protection (pre-vote + quorum check), automatic `InstallSnapshot` catch-up and transparent follower-to-leader write forwarding.
- **Target latency (p50 / p99):**
  - 3-node quorum write (durable): p50 < 2 ms (1T) / < 3 ms (8T group commit).
  - Leader failover time (`SIGKILL` leader -> new leader elected & first post-failover write committed): median < 400 ms.
- **Target throughput:**
  - 3-node quorum write (8T group commit): > 10,000 ops/s.
  - 3-node read (8T): > 150,000 ops/s.
- **Memory budget (RAM):** Per node steady-state `VmRSS` < 40 MiB (including `tachyk-store`, `tachyk-api`, `tachyk-raft`, `mimalloc`).

## 2. Hot Path (In-Memory & Group-Commit Batching)
- **Raft state machine:**
  - Roles: `Follower`, `Candidate`, `Leader`.
  - Pre-vote phase before every real election: an isolated minority node does not bump `current_term` and does not disrupt the healthy leader when the partition heals.
  - Fast heartbeats (default `40 ms`) and randomized election timeouts (`150–300 ms`) give fast failover with minimal CPU overhead.
- **Group-commit batching & parallel replication:**
  - Incoming client proposals are batched over an `mpsc` channel (up to `max_batch_size = 256` per batch).
  - The leader writes the whole batch to the local Raft WAL with a single `fdatasync` and replicates `AppendEntries` in parallel to all peers over persistent `TCP_NODELAY` + `TCP_QUICKACK` binary connections.
  - Once a strict majority (`quorum = N/2 + 1`) acknowledges the batch, `commit_index` advances, entries are applied deterministically to `tachyk-store` (so `Watch` subscribers on every node are notified immediately) and all client promises resolve.
- **Follower forwarding & split-brain protection:**
  - A follower that receives a client `Put`/`Delete` forwards it to the current leader over the existing Raft peer channel (or returns an explicit `no quorum / no leader` error).
  - A leader that has not had majority acknowledgements for `2 × election_timeout_min` steps down (`StepDown -> Follower`). An isolated node never acknowledges writes.

## 3. Durability Path (Zero Data Loss & `InstallSnapshot`)
- **Hard state (`raft_hard_state.bin`):** Atomic write of `(current_term, voted_for, crc32)` via `tmp -> sync_all -> rename -> dir fsync` before every vote or term change.
- **Raft WAL (`raft_log.wal`):** CRC32-framed append-only log with one `fdatasync` per group-commit batch and automatic torn-tail truncation during crash recovery.
- **`InstallSnapshot`:** When a follower falls behind `snapshot_index` (e.g. after data loss or log compaction), the leader sends a consistent store snapshot (`last_included_index`, `last_included_term`, KV entries). The follower installs it atomically and continues replicating via `AppendEntries`.

## 4. Interfaces & CLI (`tachyk`)
- **New crate `crates/tachyk-raft`:** `model`, `storage`, `rpc`, `node`.
- **Integration in `tachyk-api`:** `WriteBackend` trait + `Server::bind_with_backend(...)` (single-node mode stays 100% backward compatible) + `Opcode::ClusterStatus`.
- **CLI flags & commands:**
  - `tachyk serve --listen <addr> --node-id <u64> --raft-addr <host:port> --peers <id=host:port,...>`
  - `tachyk cluster status --addr <uds|tcp>`
  - `tachyk bench-raft --addrs <addr1,addr2,addr3> [--ops 10000] [--threads 8]`

## 5. Tests & Acceptance Criteria
- **Multi-node hardening tests (`crates/tachyk-raft/tests/raft_e2e.rs`):**
  1. 3-node election & replication: one leader elected, parallel `Put`/`Delete` writes, identical state on all 3 nodes.
  2. Leader `SIGKILL` under live load (subprocesses + external oracle): automatic re-election, 0 lost acknowledged writes, restarted old leader catches up.
  3. `InstallSnapshot` catch-up: a compacted leader brings an empty/lagging follower to identical state.
  4. Split brain / minority partition: a 1-of-3 node rejects writes explicitly (no false ACK), the 2-of-3 majority keeps committing; after healing all 3 nodes converge without divergence.
- **Required checks:** `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `cargo test --workspace` (100% passing), `ps aux` (0 leftover processes).
- **Benchmark:** Real release-build measurements across 3 live `tachyk serve` processes (1T/8T quorum writes, 8T reads, leader failover time, per-node `VmRSS`) + a 3-node `etcd v3.7.5` comparison on the same machine in `./benchmarks/2026-12-23-raft-ha.md`.
