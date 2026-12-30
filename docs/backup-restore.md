# Encrypted S3 Backup and Disaster Recovery

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

`tachyk` provides built-in, zero-dependency, pure-Rust cluster backup and disaster recovery (`tachyk backup` / `tachyk restore`) as well as an automatic scheduled backup controller inside `tachyk serve`.

## Architecture and Security Model

- **Pure-Rust S3-Compatible SigV4 Client**: Uses AWS Signature Version 4 (`AWS4-HMAC-SHA256`) over HTTPS with both path-style and virtual-hosted-style addressing. Works with AWS S3, Cloudflare R2, Hetzner Object Storage, Scaleway Object Storage, and MinIO without external CLI tools or heavy SDKs.
- **Client-Side AEAD Encryption**: Backup archives are encrypted locally before upload using `AES-256-GCM` (default) or `ChaCha20-Poly1305` via `aws-lc-rs` with a fresh random 96-bit nonce per archive.
- **Authenticated Container Format (`TKBK0001`)**:
  - Binary magic (`TKBK0001`) + length-prefixed JSON header (`version`, `cipher`, `key_id`, `nonce_b64`, `plaintext_sha256`, `plaintext_len`) + AEAD ciphertext and 16-byte authentication tag.
  - The entire header prefix is bound as AEAD Associated Data (AAD), so tampering with either the header metadata or ciphertext fails authentication immediately.
  - Inside the compressed tar archive, `manifest.json` records the SHA-256 digest and byte size of every archived file (`snapshot.bin`, `wal.log`, Raft state files, and included PKI/config files).
- **Zeroized Key Material & Secret Hygiene**: Encryption keys and S3 secret keys are zeroized in memory on drop and redacted in debug output and logs.

## Encryption Key Management

Generate a dedicated 256-bit backup encryption key (written with `0600` permissions on Unix):

```bash
tachyk backup keygen --out /etc/tachyk/backup.key --key-id prod-dr-2026
```

Accepted key file formats for `--encrypt-key-file` / `--s3-backup-encryption-key-file`:
- `<key_id>:<base64-or-hex>` (produced by `tachyk backup keygen`)
- Raw 32-byte binary file
- 64-character hex string or standard Base64 encoding of 32 bytes

Store the backup encryption key in a separate secrets vault or offline break-glass location—never in the same S3 bucket as the backups.

## S3 Credentials

S3 credentials are resolved in the following order:

1. `--s3-credentials-file <path>` (or `TACHYK_S3_CREDENTIALS_FILE`) supporting either JSON:
   ```json
   {
     "access_key_id": "...",
     "secret_access_key": "...",
     "session_token": "..."
   }
   ```
   or INI / `KEY=VALUE` format (`aws_access_key_id`, `aws_secret_access_key`, optional `aws_session_token`).
2. `TACHYK_S3_ACCESS_KEY_ID` / `TACHYK_S3_SECRET_ACCESS_KEY` (optional `TACHYK_S3_SESSION_TOKEN`).
3. `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (optional `AWS_SESSION_TOKEN`).

## TLS and Private Certificate Authorities

HTTPS connections to S3 endpoints always verify the server certificate and host name. There is no option to skip verification.

The client trusts three sources of CA certificates:

1. The built-in Mozilla webpki root certificates.
2. The operating system trust store: `SSL_CERT_FILE` (a PEM bundle) and `SSL_CERT_DIR` when set, otherwise the first existing bundle from `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem`, `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, or `/etc/ssl/cert.pem`. A private CA installed with the system tools (for example `update-ca-certificates`) is therefore trusted automatically.
3. An explicit PEM bundle passed with `--s3-ca-file <PEM>` (or `TACHYK_S3_CA_FILE`) on `tachyk backup create`, `tachyk backup list`, `tachyk backup prune`, `tachyk restore`, and the `tachyk dr` commands. Scheduled backups in `tachyk serve` use `--s3-backup-ca-file <PEM>` (or `TACHYK_S3_BACKUP_CA_FILE`).

A missing CA file, or a file without any PEM certificate, is rejected before any request is sent.

```sh
tachyk backup create s3://tenant-backups/cluster-a/ \
  --s3-endpoint https://seaweedfs-s3.example.internal \
  --s3-ca-file /etc/tachyk/s3-private-ca.pem

tachyk restore s3://tenant-backups/cluster-a/backup.tar.gz \
  --s3-endpoint https://seaweedfs-s3.example.internal \
  --s3-ca-file /etc/tachyk/s3-private-ca.pem
```

## Provider Examples

### AWS S3

```bash
export AWS_ACCESS_KEY_ID="AKIA..."
export AWS_SECRET_ACCESS_KEY="..."

tachyk --data-dir /var/lib/tachyk backup create \
  s3://my-cluster-dr/prod/ \
  --s3-region eu-central-1 \
  --encrypt-key-file /etc/tachyk/backup.key
```

### Cloudflare R2

```bash
export TACHYK_S3_ACCESS_KEY_ID="..."
export TACHYK_S3_SECRET_ACCESS_KEY="..."

tachyk --data-dir /var/lib/tachyk backup create \
  s3://tachyk-dr/prod/ \
  --s3-endpoint https://<ACCOUNT_ID>.r2.cloudflarestorage.com \
  --s3-region auto \
  --encrypt-key-file /etc/tachyk/backup.key
```

### Hetzner Object Storage

```bash
tachyk --data-dir /var/lib/tachyk backup create \
  s3://tachyk-dr/prod/ \
  --s3-endpoint https://fsn1.your-objectstorage.com \
  --s3-region fsn1 \
  --s3-credentials-file /etc/tachyk/s3-creds.json \
  --encrypt-key-file /etc/tachyk/backup.key
```

### Scaleway Object Storage

```bash
tachyk --data-dir /var/lib/tachyk backup create \
  s3://tachyk-dr/prod/ \
  --s3-endpoint https://s3.fr-par.scw.cloud \
  --s3-region fr-par \
  --s3-credentials-file /etc/tachyk/s3-creds.json \
  --encrypt-key-file /etc/tachyk/backup.key
```

### MinIO (Self-Hosted / Air-Gapped)

```bash
tachyk --data-dir /var/lib/tachyk backup create \
  s3://tachyk-dr/prod/ \
  --s3-endpoint http://127.0.0.1:9000 \
  --s3-region us-east-1 \
  --s3-path-style \
  --encrypt-key-file /etc/tachyk/backup.key
```

## Managing Backups (List and Retention Pruning)

List backups (sorted newest-first):

```bash
tachyk backup list s3://tachyk-dr/prod/ \
  --s3-endpoint https://fsn1.your-objectstorage.com \
  --s3-region fsn1
```

Retain only the 24 newest backups and delete older archives:

```bash
tachyk backup prune s3://tachyk-dr/prod/ \
  --keep 24 \
  --s3-endpoint https://fsn1.your-objectstorage.com \
  --s3-region fsn1
```

Local filesystem backups are also supported by passing a local file or directory path instead of `s3://...`.

### Tiered Retention (Hourly, Daily, Weekly)

Instead of a fixed count, `tachyk backup prune` can apply a tiered retention policy. A backup is kept when at least one rule keeps it:

| Flag | Rule |
| --- | --- |
| `--keep-last N` | Always keep the N newest backups (same as `--keep N`). |
| `--keep-hourly N` | Keep the newest backup in each of the N most recent UTC hours that contain a backup. |
| `--keep-daily N` | Keep the newest backup in each of the N most recent UTC days that contain a backup. |
| `--keep-weekly N` | Keep the newest backup in each of the N most recent ISO weeks (Monday 00:00 UTC) that contain a backup. |

Periods without backups are skipped, so a gap in the schedule does not consume retention slots. Buckets are computed in UTC, so daylight-saving changes never split or merge them. `--dry-run` prints which backups would be kept (with the rule that keeps them) and which would be deleted, without deleting anything.

```bash
tachyk backup prune s3://tachyk-dr/prod/ \
  --keep-last 3 --keep-hourly 24 --keep-daily 7 --keep-weekly 4 \
  --dry-run \
  --s3-endpoint https://fsn1.your-objectstorage.com
```

When the location is a PITR archive (`manifest.json` next to `snapshots/` and `segments/`), the policy selects snapshots, and every WAL segment that a retained snapshot needs to replay forward is kept, including segments archived after the newest snapshot. Point-in-time restore to any moment at or after the oldest retained snapshot therefore keeps working.

### Immutable Backups with S3 Object Lock

`tachyk backup create --object-lock-days N [--object-lock-mode GOVERNANCE|COMPLIANCE]` uploads the backup with S3 Object Lock retention for N days (default mode `GOVERNANCE`). In `GOVERNANCE` mode, users with special permission can shorten or remove the retention; in `COMPLIANCE` mode nobody can, until it expires. The bucket must have been created with Object Lock enabled; otherwise the upload is refused before anything is written:

```text
bucket 'tachyk-dr' does not have S3 Object Lock enabled; ...
```

```bash
tachyk backup create s3://tachyk-dr/prod/ \
  --object-lock-days 30 --object-lock-mode COMPLIANCE \
  --s3-endpoint https://fsn1.your-objectstorage.com
```

Object Lock uses the standard S3 API and works with any S3-compatible object store that implements it. Pruning never deletes a backup that is still locked (retention not expired or legal hold on): on versioned buckets a plain delete would add a delete marker that hides the backup. Locked backups are skipped and listed as `locked` in the text output and in `skipped_locked` in the JSON output.

## Scheduled Backups in `tachyk serve`

Configure the built-in background backup controller directly on `tachyk serve`:

```bash
tachyk serve \
  --data-dir /var/lib/tachyk \
  --listen 0.0.0.0:7443 \
  --k8s-http 0.0.0.0:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --s3-backup-endpoint https://fsn1.your-objectstorage.com \
  --s3-backup-bucket tachyk-dr \
  --s3-backup-region fsn1 \
  --s3-backup-prefix prod-cluster \
  --s3-backup-interval 1h \
  --s3-backup-retention 48 \
  --s3-backup-encryption-key-file /etc/tachyk/backup.key \
  --s3-credentials-file /etc/tachyk/s3-creds.json
```

On every tick, the controller:
1. Triggers an atomic point-in-time `Store::snapshot()` on the live control plane.
2. Packs the durable store snapshot, WAL, Raft state, and PKI files with a SHA-256 `manifest.json`.
3. Encrypts the archive client-side with `AES-256-GCM`.
4. Uploads the ciphertext to S3 via SigV4 `PUT`.
5. Prunes archives exceeding `--s3-backup-retention`.

Scheduled backups accept the same tiered policy through `--s3-backup-keep-last`, `--s3-backup-keep-hourly`, `--s3-backup-keep-daily`, and `--s3-backup-keep-weekly`. When any of these is set, it replaces the count-based `--s3-backup-retention`. `--s3-backup-object-lock-days N` with `--s3-backup-object-lock-mode GOVERNANCE|COMPLIANCE` protects every scheduled upload with Object Lock retention, and the scheduled prune skips locked objects. All of these flags can also be set through the matching `TACHYK_S3_BACKUP_*` environment variables. The root module and all 18 provider modules in [tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk) expose `s3_backup_keep_last`, `s3_backup_keep_hourly`, `s3_backup_keep_daily`, `s3_backup_keep_weekly`, `s3_backup_object_lock_days`, `s3_backup_object_lock_mode`, and `s3_backup_ca_file`.

### Prometheus Metrics

The Kubernetes API shim `/metrics` endpoint exposes:

| Metric | Type | Description |
| --- | --- | --- |
| `tachyk_backup_runs_total{result="success"|"error"}` | Counter | Cumulative scheduled cluster backup runs by outcome. |
| `tachyk_backup_last_success_timestamp_seconds` | Gauge | Unix timestamp of the last successful scheduled backup. |
| `tachyk_backup_last_size_bytes` | Gauge | Size in bytes of the last successful backup archive. |

## Disaster Recovery Restore Procedure

1. Stop the `tachyk serve` process on the target control-plane node.
2. Identify the desired backup object using `tachyk backup list`.
3. Restore into a clean `--data-dir` (or pass `--force` to intentionally overwrite an existing non-empty directory):

```bash
tachyk --data-dir /var/lib/tachyk restore \
  s3://tachyk-dr/prod/tachyk-backup-20261228T000000Z.tar.gz.enc \
  --s3-endpoint https://fsn1.your-objectstorage.com \
  --s3-region fsn1 \
  --s3-credentials-file /etc/tachyk/s3-creds.json \
  --encrypt-key-file /etc/tachyk/backup.key
```

`tachyk restore` verifies the AEAD tag, authenticated header, plaintext SHA-256, and every per-file SHA-256 in `manifest.json` inside a staging directory before modifying `--data-dir`. If the key is wrong or any byte was tampered with, the restore aborts without touching `--data-dir`.

4. Start `tachyk serve --data-dir /var/lib/tachyk ...` and verify cluster health via `tachyk status` or `kubectl get nodes,pods -A`.
