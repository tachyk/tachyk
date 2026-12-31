# Multi-Cluster Disaster Recovery (DR) Federation

`tachyk` provides built-in, pure-Rust active-passive Multi-Cluster Disaster Recovery (DR) Federation (`tachyk dr ...`) to continuously replicate cluster state across regions or failure domains, prevent split-brain divergence with monotonic fencing epochs, monitor RPO/revision lag, and execute controlled failover and failback.

## Architecture

The DR federation design combines proven active-passive distributed storage patterns:

- **Cluster Roles & Monotonic Fencing Epochs**: Each federated cluster tracks its role (`primary`, `standby`, or `fenced`) and a monotonically increasing `epoch` token persisted in both the MVCC store (`_tachyk/dr/state`) and `<data-dir>/dr-state.json`. Every replication batch and shared stream manifest carries the producing primary's `epoch`. Any incoming batch or publish carrying `epoch < local.epoch` is rejected with a split-brain fence error (`StaleEpoch`), and any former primary that observes a strictly higher `epoch` automatically transitions to `fenced`.
- **Incremental & Snapshot Replication**: Primary clusters publish integrity-verified (`CRC32` + `SHA-256`) replication batches containing either full snapshots or incremental MVCC deltas (including key deletions). Internal `_tachyk/dr/` metadata keys are excluded from cross-cluster replication so local roles never collide.
- **Dual Transport Support**:
  - **S3-Compatible & Local-Directory Object Streams**: Reuses `tachyk-store::backup` SigV4 signing (AWS S3, Cloudflare R2, Hetzner Object Storage, Scaleway, MinIO) and optional client-side AEAD encryption (`AES-256-GCM` or `ChaCha20-Poly1305` in the authenticated `TKBK0001` container format).
  - **Direct Binary API / mTLS Replication**: Standby clusters can pull state directly from a live primary `tachyk serve` endpoint over TCP or Unix sockets with optional mTLS (`--tls-ca`, `--tls-cert`, `--tls-key`).
- **Controlled Failover & Zero-Data-Loss Failback**: `tachyk dr failover` validates standby state, blocks accidental promotion when the primary is still reachable (unless `--force` is passed), advances `epoch = prev_epoch + 1`, fences the former primary in the shared stream manifest, promotes the standby atomically with strictly monotonic local MVCC revisions, and takes a durable snapshot. `tachyk dr failback` rejoins a recovered former primary as a standby under the active primary's epoch, replays all post-failover writes, and optionally executes a clean planned `--switchback` at `epoch + 1`.
- **Replication inside each cluster**: When the primary or standby cluster has several Raft members, those members communicate over mutual TLS by default. Configure `--tls-cert`, `--tls-key`, and `--tls-client-ca` on every Raft member; see [Raft High Availability](raft-ha.md#5-cli-flags--subcommands). This is separate from the transport between the federated clusters.

## Quick Start

### 1. Initialize Primary and Standby Clusters

```sh
# Generate a shared 256-bit AEAD encryption key (reusing tachyk backup keygen)
tachyk backup keygen --out /etc/tachyk/dr.key

# Primary cluster (eu-west-1)
tachyk --data-dir /var/lib/tachyk-west dr init \
  --role primary \
  --cluster-id eu-west-1 \
  --federation-id prod-eu \
  --peer s3://my-dr-bucket/prod-eu/

# Standby cluster (eu-central-1)
tachyk --data-dir /var/lib/tachyk-central dr init \
  --role standby \
  --cluster-id eu-central-1 \
  --federation-id prod-eu \
  --peer s3://my-dr-bucket/prod-eu/
```

### 2. Continuous Encrypted Replication

Run on the primary to publish encrypted incremental deltas every 5 seconds:

```sh
tachyk --data-dir /var/lib/tachyk-west dr replicate \
  --target s3://my-dr-bucket/prod-eu/ \
  --encrypt-key-file /etc/tachyk/dr.key \
  --cipher aes-256-gcm \
  --interval 5s
```

Run on the standby to continuously pull and apply verified batches:

```sh
tachyk --data-dir /var/lib/tachyk-central dr replicate \
  --source s3://my-dr-bucket/prod-eu/ \
  --encrypt-key-file /etc/tachyk/dr.key \
  --interval 5s
```

For direct cluster-to-cluster replication over mTLS without S3:

```sh
tachyk --data-dir /var/lib/tachyk-central \
  --tls-ca /etc/tachyk/ca.pem \
  --tls-cert /etc/tachyk/client.pem \
  --tls-key /etc/tachyk/client-key.pem \
  dr replicate --source 10.0.1.10:7443 --interval 5s
```

### 3. Monitor Health and RPO Lag

```sh
tachyk --data-dir /var/lib/tachyk-central dr status
tachyk --data-dir /var/lib/tachyk-central dr status --format json
```

### 4. Controlled Failover

Preview the promotion plan without modifying state:

```sh
tachyk --data-dir /var/lib/tachyk-central dr failover --dry-run
```

Execute failover when the primary is unreachable (use `--force` only if overriding a reachable primary or fenced state):

```sh
tachyk --data-dir /var/lib/tachyk-central dr failover \
  --reason "eu-west-1 region outage"
```

### 5. Controlled Failback and Planned Switchback

Once the former primary recovers, rejoin it as a standby so it receives all writes created on the promoted cluster after failover:

```sh
tachyk --data-dir /var/lib/tachyk-west dr failback \
  --primary s3://my-dr-bucket/prod-eu/ \
  --encrypt-key-file /etc/tachyk/dr.key
```

Add `--switchback` to converge state and atomically restore `primary` role at `epoch + 1` in a single controlled workflow:

```sh
tachyk --data-dir /var/lib/tachyk-west dr failback \
  --primary s3://my-dr-bucket/prod-eu/ \
  --encrypt-key-file /etc/tachyk/dr.key \
  --switchback
```

### 6. Manual Emergency Fencing

```sh
tachyk --data-dir /var/lib/tachyk-west dr fence --reason "network partition isolation"
```

## Prometheus Metrics

`tachyk serve` exposes DR federation metrics directly on `/metrics`:

| Metric | Type | Description |
| --- | --- | --- |
| `tachyk_dr_role{role="primary|standby|fenced"}` | Gauge | Active DR role indicator (`1` for current role, `0` otherwise) |
| `tachyk_dr_epoch` | Gauge | Current monotonic DR fencing epoch |
| `tachyk_dr_rpo_lag_seconds` | Gauge | Estimated Recovery Point Objective (RPO) lag in seconds |
| `tachyk_dr_revision_lag` | Gauge | MVCC revision lag between primary and standby |
| `tachyk_dr_replications_total{result="success|error"}` | Counter | Cumulative replication batch operations by outcome |
| `tachyk_dr_replicated_entries_total` | Counter | Cumulative key-value entries replicated across clusters |
| `tachyk_dr_failovers_total{result="success|error"}` | Counter | Cumulative DR failover operations by outcome |
| `tachyk_dr_failbacks_total{result="success|error"}` | Counter | Cumulative DR failback operations by outcome |
| `tachyk_dr_fenced_rejections_total` | Counter | Cumulative split-brain stale-epoch operations rejected by fencing |
