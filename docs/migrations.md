# Numbered, Resumable Store Migrations (`tachyk migrate schema`)

`tachyk` tracks Raft store schema evolution through a monotonic, numbered migration sequence (`1..=N`) stored directly inside the MVCC store. Every migration is idempotent, runs strictly in order, and is automatically protected by a verified rollback snapshot before any state changes occur.

## Design Properties

- **Monotonic schema counter (`system/schema_version`)**: The store persists the highest completed migration ID under `system/schema_version` (starting at `0` on a fresh store) alongside per-migration execution records under `system/schema_migrations/<id:06>`.
- **Strict sequential execution & resumability**: Pending migrations `(current + 1)..=target` execute one by one. `system/schema_version` advances immediately after each step commits. If migration `k` fails, execution halts immediately with the counter preserved at `k - 1`; retrying resumes cleanly at `k` without re-running `1..=(k - 1)`.
- **Automatic pre-migration safety snapshot**: Before running any pending migration, `tachyk` captures a full-cluster rollback snapshot via the [named snapshot engine](rollback.md) (`pre-migration-v<target>-<unix_ms>`, or `pre-upgrade-<label>` when `--label` is supplied) and immediately re-verifies its CRC32 + SHA-256 digests. Rolling back to that snapshot atomically restores both cluster data and `system/schema_version`.
- **Double-execution protection**: If `current >= target`, `tachyk migrate schema apply` exits cleanly as a no-op without mutating keys or creating redundant snapshots.
- **Namespace-safe isolation**: Namespace-scoped rollbacks (`tachyk rollback apply --namespace ...`) only touch `k8s/...` keys in that namespace and never overwrite `system/schema_version`.

## Built-in Migrations

| ID | Name | Purpose |
| --- | --- | --- |
| `1` | `init-schema-metadata` | Initializes and normalizes the reserved `system/schema_metadata` descriptor. |
| `2` | `verify-snapshot-and-system-hygiene` | Verifies CRC32 + SHA-256 integrity of every stored rollback snapshot under `snapshots/` and records a hygiene summary in `system/hygiene_state`. |
| `3` | `normalize-k8s-resource-metadata` | Normalizes non-canonical `k8s/` key paths (e.g. duplicate slashes) and records an API group/version inventory in `system/k8s_schema_index`. |

## CLI Usage

```bash
# Inspect current schema version, applied history, and pending steps
tachyk --data-dir /var/lib/tachyk migrate schema status
tachyk --data-dir /var/lib/tachyk migrate schema status --json

# Preview pending migrations without modifying the store
tachyk --data-dir /var/lib/tachyk migrate schema plan
tachyk --data-dir /var/lib/tachyk migrate schema plan --target 2 --json

# Dry-run apply (no snapshot, no mutations)
tachyk --data-dir /var/lib/tachyk migrate schema apply --dry-run

# Apply all pending migrations with an explicit upgrade snapshot label
tachyk --data-dir /var/lib/tachyk migrate schema apply --label v0.6.0

# Apply without creating an automatic safety snapshot (not recommended in production)
tachyk --data-dir /var/lib/tachyk migrate schema apply --no-snapshot
```

## Recovery & Rollback

If a migration fails at step `k`:

1. Inspect the error and confirm the counter stayed at `k - 1` with `tachyk --data-dir <dir> migrate schema status`.
2. Fix the underlying condition and re-run `tachyk --data-dir <dir> migrate schema apply` — execution resumes directly at step `k`.
3. Or roll back atomically to the automatic pre-migration safety snapshot:

```bash
tachyk --data-dir /var/lib/tachyk rollback apply pre-upgrade-v0.6.0
```

## Rust API (`tachyk-store`)

Custom or embedded callers can invoke the migration engine directly through `tachyk_store`:

- `Store::schema_version()`
- `Store::migration_status()` / `Store::migration_status_with_registry(&registry)`
- `Store::plan_migrations(target)` / `Store::plan_migrations_with_registry(&registry, target)`
- `Store::run_migrations(opts)` / `Store::run_migrations_with_registry(&registry, opts)`
- `StoreMigration` trait and `MigrationRegistry`
