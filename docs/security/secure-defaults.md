# Secure Product Defaults

tachyk enforces hardened security defaults out of the box on `tachyk serve`.

## Pod Security Admission (`restricted` by default)

- **Cluster-wide default**: `--pod-security-default-level` defaults to `restricted` (configurable via `--pod-security-default-level <restricted|baseline|privileged>` or `TACHYK_POD_SECURITY_DEFAULT_LEVEL`).
- **System namespace exemptions**: `kube-system`, `kube-public`, `kube-node-lease`, and `tachyk-system` are exempted by default (`--pod-security-exempt-namespaces` / `TACHYK_POD_SECURITY_EXEMPT_NAMESPACES`). These four namespaces remain exempt from the cluster-wide Pod Security default even if the list changes; set an explicit `pod-security.kubernetes.io/enforce` label on a namespace to enforce a policy there.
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


## Raft mutual TLS

Multi-member Raft clusters require mutual TLS for peer traffic. Configure `--tls-cert`, `--tls-key`, and `--tls-client-ca` on every control-plane member. Plaintext peer RPCs, including membership changes that add the first peer, are refused unless `--insecure-raft-plaintext` (or `TACHYK_INSECURE_RAFT_PLAINTEXT`) is explicitly set. Single-node servers without peers are unchanged.

## Runtime enforcement

Admission writes the defaults into the pod spec. The node agent applies them when it starts the container:

- `seccompProfile.type=RuntimeDefault` installs a default-allow seccomp filter that returns `EPERM` for kernel module loading, `kexec`, `reboot`, `ptrace`, `bpf`, `mount`, namespace changes, keyring calls, and related dangerous syscalls. Privileged containers are not filtered. OCI runtimes receive the filter in `config.json`; the sandbox and linux-ns backends install the same denylist before exec.
- `hostUsers: false` starts the container in a user namespace that maps container uid 0 to host uid 100000 for 65536 ids, and serves the root filesystem through an idmapped mount so image files owned by root remain readable. A rootful agent refuses to start the OCI container if it cannot create that idmapped mount. The idmapped mount is removed when the container stops. Secret, configMap, projected, and emptyDir volumes use the same idmapped view. Refreshing those volumes replaces the view without changing the host ownership of the pod-private files. Missing subPath directories are created on the underlying pod-private volume, because creating them through the idmapped view from the host fails. A subPath that is a symlink or contains `..` is not followed or created outside the volume. If idmapped mounts are unavailable, ownership is shifted only for tachyk-created pod-private volume directories, never for hostPath or persistent volume claims. A rootless agent uses its own user namespace. Direct process workloads using the sandbox and linux-ns backends do not create this OCI user namespace.

## Secrets Never on the Command Line

Process arguments are visible to every local user through `ps` and
`/proc/<pid>/cmdline`. tachyk therefore loads secrets from files or environment
variables and rejects secret values passed as arguments:

| Command | Rejected by default | Use instead |
| --- | --- | --- |
| `tachyk serve` | `--k8s-token <token=subject>` | `--k8s-token-file <path>` or `TACHYK_K8S_TOKENS` |
| `tachyk join` | `--token <token>` | `--token-file <path>` or `TACHYK_JOIN_TOKEN` |
| `tachyk tenant create` | `--token <token>` | `--token-file <path>` or `TACHYK_K8S_TOKEN` |
| `tachyk autoscaler run` | `--token <token>` | `--token-file <path>` or `TACHYK_API_TOKEN` |

Token files must be regular files with mode `0600` or stricter; a file that is
readable or writable by group or others is refused unless
`--allow-insecure-token-file-permissions` is set. Trailing newlines are
stripped. `--k8s-token-file` holds one `token=subject` pair per line.

`--allow-insecure-token-arg` accepts the deprecated argument during migration
and prints a warning. Supplying the same secret through more than one source is
an error.

## Terraform

The root module of [tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk) provides the same defaults through `pod_security_default_level`, `pod_security_exempt_namespaces`, `default_seccomp_runtime_default`, `default_user_namespaces`, `enable_audit_log`, `audit_policy_level`, `audit_log_max_size`, `audit_log_max_backups`, and `audit_log_max_age`. Its bootstrap script passes each new flag only when the installed tachyk binary lists it. The module currently defaults to v0.5.1; set `tachyk_version` to `"0.6.0"` when v0.6.0 is released.

## Breaking changes when upgrading

Starting with v0.6.0, the restricted Pod Security default, the default `hostUsers: false`, and default audit logging change behavior for existing deployments.

- Before upgrading, give non-system workloads a non-root user, set `allowPrivilegeEscalation: false`, and drop all capabilities. During a migration, a namespace can use the label `pod-security.kubernetes.io/enforce: baseline` or `privileged`, or the server can be started with `--pod-security-default-level baseline` or `privileged`.
- If a workload must share the host user namespace, set `spec.hostUsers: true` for that pod, or start the server with `--default-user-namespaces never`.
- Make sure the data directory has space for `audit.jsonl` and its rotated files. Use `--no-audit-log` only if audit logging must be disabled.
- Multi-member Raft clusters now require mutual TLS by default. Before upgrading, follow the [Raft mutual TLS upgrade steps](../upgrades.md#raft-mutual-tls-when-upgrading-to-v060).
- Secrets passed directly on the command line are rejected. Migrate `--k8s-token` to `--k8s-token-file` or `TACHYK_K8S_TOKENS`, and `--token` to `--token-file` or the corresponding environment variable. See [Secrets Never on the Command Line](#secrets-never-on-the-command-line).
