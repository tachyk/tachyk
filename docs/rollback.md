# Named Snapshots, Diff, and Atomic Rollback (`tachyk rollback`)

`tachyk rollback` provides instant, point-in-time named cluster state snapshots, live-vs-snapshot diffing, and atomic rollback over either a running `tachyk serve` daemon (`--addr`) or an offline data directory (`--data-dir`).

## Design Properties

- **Strictly monotonic MVCC revisions**: Applying a rollback never rewinds the store revision counter. Every restored put and delete advances the revision monotonically, preserving MVCC history and preventing `410 Gone` / stale-revision desynchronization in active Kubernetes controllers.
- **Accurate watch event emission**: Rollback applies only the exact delta between live state and the target snapshot through the standard `Store::put` and `Store::delete` paths, emitting `WatchEventKind::Put` (`ADDED`/`MODIFIED`) and `WatchEventKind::Delete` (`DELETED`) events in revision order.
- **CRC32 + SHA-256 integrity verification**: Every named snapshot is serialized with magic `TKSN`, format version, header metadata, sorted key/value entries, and a 36-byte integrity trailer (`CRC32` + `SHA-256`). Both `inspect`, `diff`, and `apply` verify the full payload before reading or mutating state, rejecting corrupted or tampered snapshots.
- **Automatic safety snapshot**: Before applying a rollback, `tachyk` captures a `pre-rollback-<unix_ms>` safety snapshot (matching the snapshot's prefix or namespace scope) unless `--no-backup` is passed. Operators can undo a rollback by applying the safety snapshot.
- **Isolated snapshot storage**: Named snapshots are stored under the reserved `snapshots/` key prefix, which is always excluded from capture, diff, and restore so snapshot history is never overwritten or deleted by a rollback.
- **Flexible scoping**: Snapshots can cover the entire cluster state, an arbitrary key prefix (`--prefix <pfx>`), or a single Kubernetes namespace (`--namespace <ns>`, matching both core `k8s/v1/<resource>/<ns>/<name>` and API-group `k8s/<group>/<version>/<resource>/<ns>/<name>` keys).

## CLI Subcommands

### Save a named snapshot

```bash
# Full cluster state
tachyk --addr 127.0.0.1:7443 rollback save pre-upgrade-v2 --note "known good before v2 rollout"

# Scoped to a Kubernetes namespace
tachyk --addr 127.0.0.1:7443 rollback save payments-v1 --namespace payments --note "before schema change"

# Scoped to a key prefix (with JSON output)
tachyk --addr 127.0.0.1:7443 rollback save cfg-baseline --prefix config/ --json
```

### List and inspect (verify) snapshots

```bash
tachyk --addr 127.0.0.1:7443 rollback list
tachyk --addr 127.0.0.1:7443 rollback list --json

# Re-verifies CRC32 and SHA-256 digests and prints metadata
tachyk --addr 127.0.0.1:7443 rollback inspect pre-upgrade-v2
tachyk --addr 127.0.0.1:7443 rollback inspect pre-upgrade-v2 --json
```

### Diff live state against a snapshot

```bash
tachyk --addr 127.0.0.1:7443 rollback diff pre-upgrade-v2
tachyk --addr 127.0.0.1:7443 rollback diff pre-upgrade-v2 --json
```

Output classifies keys into:
- `added` (`+`): keys created since the snapshot (rollback will delete them)
- `modified` (`~`): keys whose value changed since the snapshot (rollback will restore the snapshot value)
- `deleted` (`-`): keys removed since the snapshot (rollback will recreate them)
- `unchanged`: keys already identical to the snapshot (untouched during rollback)

### Dry-run and atomic rollback (`apply` / `restore`)

```bash
# Preview the exact delta without mutating state or creating a safety snapshot
tachyk --addr 127.0.0.1:7443 rollback apply pre-upgrade-v2 --dry-run

# Atomically restore live state (creates an automatic pre-rollback-<ts> safety snapshot)
tachyk --addr 127.0.0.1:7443 rollback apply pre-upgrade-v2 -y

# Alias: restore
tachyk --addr 127.0.0.1:7443 rollback restore pre-rollback-1766934000000 --no-backup -y
```

### Delete a snapshot

```bash
tachyk --addr 127.0.0.1:7443 rollback delete pre-upgrade-v2
```

## RBAC and Binary API Opcodes

When `tachyk serve --rbac` is enabled, rollback RPCs enforce RBAC on resource `cluster/rollback`:

| Subcommand | Binary API Opcode | Required RBAC Verb |
| --- | --- | --- |
| `save` | `RollbackSave` (`10`) | `Put` |
| `list` | `RollbackList` (`11`) | `Get` |
| `diff` | `RollbackDiff` (`12`) | `Get` |
| `apply` / `restore` | `RollbackApply` (`13`) | `Put` |
| `delete` | `RollbackDelete` (`14`) | `Delete` |
| `inspect` | `RollbackInspect` (`15`) | `Get` |

## Prometheus Metrics

Exposed on the Kubernetes HTTP shim `/metrics` endpoint:

- `tachyk_rollback_snapshots_stored` (gauge): number of named rollback snapshots currently stored.
- `tachyk_rollback_snapshots_saved_total` (counter): cumulative named rollback snapshots saved.
- `tachyk_rollback_snapshots_deleted_total` (counter): cumulative named rollback snapshots deleted.
- `tachyk_rollback_applies_total{result="success|dry_run|error"}` (counter): cumulative rollback apply operations by outcome.
- `tachyk_rollback_keys_restored_total{op="put|delete"}` (counter): cumulative keys mutated during rollback applies by operation.
- `tachyk_rollback_integrity_failures_total` (counter): cumulative snapshot CRC32/SHA-256 integrity verification failures.

## Related Documentation

- [Numbered, Resumable Store Migrations](migrations.md) — automatic `pre-upgrade-*` / `pre-migration-*` rollback snapshots before Raft store schema migrations.
