# Secure Product Defaults

tachyk enforces hardened security defaults out of the box on `tachyk serve`.

## Pod Security Admission (`restricted` by default)

- **Cluster-wide default**: `--pod-security-default-level` defaults to `restricted` (configurable via `--pod-security-default-level <restricted|baseline|privileged>` or `TACHYK_POD_SECURITY_DEFAULT_LEVEL`).
- **System namespace exemptions**: `kube-system`, `kube-public`, `kube-node-lease`, and `tachyk-system` are exempted by default (`--pod-security-exempt-namespaces` / `TACHYK_POD_SECURITY_EXEMPT_NAMESPACES`).
- **Per-namespace override**: An explicit `pod-security.kubernetes.io/enforce` label on any namespace takes precedence over the cluster default.

## Automatic Seccomp `RuntimeDefault`

When a pod omits `spec.securityContext.seccompProfile`, tachyk admission automatically sets `seccompProfile.type = "RuntimeDefault"` before Pod Security validation (`--default-seccomp-runtime-default=true`). Explicit `Localhost` profiles are preserved, while `Unconfined` continues to be rejected under `baseline` and `restricted`.

## Automatic User Namespaces (`hostUsers: false`)

When `--default-user-namespaces=auto` (the default) and the Linux kernel supports unprivileged user namespaces (`/proc/sys/user/max_user_namespaces > 0`), tachyk automatically sets `spec.hostUsers = false` on non-exempt pods that do not request host namespaces (`hostNetwork`, `hostPID`, `hostIPC`). Set `--default-user-namespaces=always` or `never` to override auto-detection.

## Audit Logging On By Default

`tachyk serve` writes a `0600` JSONL security audit log to `<data-dir>/audit.jsonl` by default with automatic size-based rotation and retention:

| Flag | Env | Default | Purpose |
| --- | --- | --- | --- |
| `--audit-log <path>` | `TACHYK_AUDIT_LOG` | `<data-dir>/audit.jsonl` | Audit log file path |
| `--no-audit-log` | `TACHYK_NO_AUDIT_LOG` | `false` | Explicitly disable audit logging |
| `--audit-policy-level` | `TACHYK_AUDIT_POLICY_LEVEL` | `metadata` | Policy level (`none`, `metadata`, `request`, `request-response`) |
| `--audit-log-max-size` | `TACHYK_AUDIT_LOG_MAX_SIZE` | `100` | Max file size in MiB before rotation |
| `--audit-log-max-backups` | `TACHYK_AUDIT_LOG_MAX_BACKUPS` | `10` | Max rotated backup files retained |
| `--audit-log-max-age` | `TACHYK_AUDIT_LOG_MAX_AGE` | `30` | Max age in days for rotated backups |
