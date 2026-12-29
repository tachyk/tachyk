section: Added

- **S3 private CA support**: `tachyk backup`, `tachyk restore`, and `tachyk dr` accept `--s3-ca-file <PEM>` (or `TACHYK_S3_CA_FILE`), and scheduled backups in `tachyk serve` accept `--s3-backup-ca-file <PEM>` (or `TACHYK_S3_BACKUP_CA_FILE`), to trust S3 endpoints signed by a private CA. The S3 client also honors the operating system trust store. Certificate verification cannot be disabled. See [Backup and restore](docs/backup-restore.md).
