# Encrypted S3 Backup and Disaster Recovery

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

## Scheduled Backups in `tachyk serve`

Configure the built-in background backup controller directly on `tachyk serve`:

```bash
tachyk serve \
  --data-dir /var/lib/tachyk \
  --listen 0.0.0.0:7443 \
  --k8s-http 0.0.0.0:6443 \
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
