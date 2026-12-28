# Diagnostics: `tachyk doctor` and `tachyk support-bundle`

`tachyk doctor` runs structured host and cluster preflight and health checks with
a remediation hint for every check that does not pass. `tachyk support-bundle`
packages the same diagnostics, sanitized host information, certificate metadata,
and optional live API snapshots into an anonymized, deterministic `.tar.gz`
archive that is safe to attach to a support request.

Both commands are implemented in pure Rust and never modify the data directory.

## `tachyk doctor`

```sh
tachyk doctor                                   # host preflight, text table
tachyk doctor --format json                     # machine-readable report
tachyk doctor --data-dir /var/lib/tachyk        # add local cluster checks
tachyk doctor --api https://127.0.0.1:6443 \     # add live API checks
  --tls-ca /var/lib/tachyk/pki/ca.crt \
  --tls-cert /var/lib/tachyk/pki/admin.crt \
  --tls-key /var/lib/tachyk/pki/admin.key
tachyk doctor --data-dir /var/lib/tachyk --strict
```

| Flag | Description |
| --- | --- |
| `--format text\|json` | Output format (default `text`). Piped text output is never colorized; set `NO_COLOR` to disable colors on a terminal. |
| `--data-dir <path>` | Data directory used by `tachyk serve` (or `tachyk dev`). Cluster checks run only when `--data-dir` or `TACHYK_DATA_DIR` is set explicitly. The `store/` subdirectory used by `tachyk dev` is detected automatically. |
| `--api <url>` | Kubernetes-compatible API base URL (the HTTP shim, default port 6443) for live checks. A bare `host:port` is treated as `https://`. Use the global `--tls-ca`, `--tls-cert`, and `--tls-key` flags for TLS and mTLS. |
| `--strict` | Treat warnings as failures. |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No failures (and no warnings in `--strict` mode). |
| 1 | At least one check failed. |
| 2 | `--strict` was set and at least one check produced a warning. |

Each check reports one of `PASS`, `WARN`, `FAIL`, or `SKIP`. `SKIP` means the
check does not apply, for example no NVIDIA GPU is present or Raft is not
configured.

### Host and kernel checks

| Check | What is verified |
| --- | --- |
| `host.kernel` | Linux kernel release from `/proc/sys/kernel/osrelease` (5.13 or newer passes). |
| `host.cgroups_v2` | Unified hierarchy via `/sys/fs/cgroup/cgroup.controllers`, including the `cpu`, `memory`, and `pids` controllers. |
| `host.landlock` | Landlock listed in `/sys/kernel/security/lsm`. |
| `host.seccomp` | Seccomp availability via `/proc/sys/kernel/seccomp/actions_avail` or `/proc/self/status`. |
| `host.ebpf` | bpffs mounted at `/sys/fs/bpf` or the BPF sysctl present. |
| `host.overlay`, `host.erofs` | Filesystems registered in `/proc/filesystems` or loaded as modules. |
| `host.ip_forward` | `net.ipv4.ip_forward=1`. |
| `host.disk` | Free space on the data directory filesystem (`statvfs`); warns below 2 GiB, fails below 512 MiB. |
| `host.memory` | `MemAvailable` from `/proc/meminfo`; warns below 512 MiB, fails below 128 MiB. |
| `host.port_*` | TCP 6443 and 2379, UDP 51820 (WireGuard) and 53 (DNS): reports whether each port is bound by a listener or available. |
| `host.wireguard` | WireGuard kernel module loaded or installed, or `wireguard-go` present. |
| `host.nvidia_cdi` | When an NVIDIA GPU is present, an NVIDIA CDI specification in `/etc/cdi` or `/var/run/cdi`. |

### Cluster and runtime checks

With `--data-dir`:

| Check | What is verified |
| --- | --- |
| `cluster.certificate.<file>` | Subject, expiry date, and days remaining for every certificate in `<data-dir>/pki` (`*.crt`, `*.pem`). Warns when fewer than 30 days remain, fails when expired or not yet valid. Private key files are never read. |
| `cluster.wal_integrity` | Read-only WAL replay and CRC verification, including torn-tail detection. |
| `cluster.raft_integrity` | Read-only CRC verification of `raft_log.wal`, `raft_hard_state.bin`, `raft_meta.bin`, and `raft_peers.bin`. |

With `--api`:

| Check | What is verified |
| --- | --- |
| `api.healthz`, `api.readyz`, `api.metrics` | Endpoint reachability and HTTP status. |
| `cluster.raft_quorum` | Raft leader metrics when the endpoint exports them; otherwise skipped with a pointer to `tachyk cluster status --addr`. |
| `network.wireguard_peers` | Registered auto-mesh peers from `/tachyk/v1/wg-mesh/peers`, combined with local WireGuard handshake timestamps read through generic netlink. Warns when local peers have no handshake in the last 3 minutes. |
| `network.cluster_dns` | Resolves `kubernetes.default.svc.cluster.local` over UDP against the API host and `127.0.0.1` on port 53. |

### JSON output

```json
{
  "schema_version": 1,
  "tachyk_version": "0.3.0",
  "strict": false,
  "healthy": true,
  "summary": { "pass": 15, "warn": 0, "fail": 0, "skip": 1 },
  "checks": [
    {
      "id": "host.kernel",
      "category": "host",
      "status": "pass",
      "summary": "Linux kernel 6.12.115+ (>= 5.13)"
    }
  ]
}
```

## `tachyk support-bundle`

```sh
tachyk support-bundle --data-dir /var/lib/tachyk --output ./bundle.tar.gz
tachyk support-bundle --data-dir /var/lib/tachyk --api https://127.0.0.1:6443 \
  --tls-ca /var/lib/tachyk/pki/ca.crt --since 2h --mask-ips
```

| Flag | Description |
| --- | --- |
| `--output <path>`, `-o` | Output archive path (default `./tachyk-support-bundle.tar.gz`). The archive is written atomically. |
| `--data-dir <path>` | Data directory to inspect (only when set explicitly or via `TACHYK_DATA_DIR`). |
| `--api <url>` | Collect sanitized cluster snapshots from the Kubernetes-compatible API. |
| `--since <duration>` | Only include log files modified within this window (`30s`, `15m`, `2h`, `7d`). |
| `--no-redact` | Explicit opt-in to disable textual secret redaction. Private keys are still removed. |
| `--mask-ips` | Mask the last octet of every IPv4 address as `A.B.C.xxx`. |

### Bundle contents

| File | Contents |
| --- | --- |
| `doctor.json` | Full `tachyk doctor` report for the same inputs. |
| `host.json` | `/proc/version`, kernel release, cgroup controllers, LSM list, `ip_forward`, memory summary, CPU count, hostname. |
| `cluster.json` | tachyk version and detected data directory features. |
| `certificates.json` | Subject, issuer, validity, and days remaining for certificates in `<data-dir>/pki`. |
| `storage.json` | Sizes of WAL, snapshot, and Raft files plus Raft log CRC verification results. |
| `logs/` | Sanitized `*.log`, `*.jsonl`, and `*.out` files from the data directory (never `wal.log` or key files). |
| `excluded-files.json` | List of private key files that were deliberately excluded. |
| `api/*.json`, `api/metrics.txt` | With `--api`: `/version`, nodes, pods, services, events, Secrets (redacted), WireGuard mesh peers, and Prometheus metrics. |
| `manifest.json` | Schema version, redaction settings, and the size and SHA-256 of every other file in the bundle. |

Archives are deterministic for identical inputs: entries are sorted, and tar
mtimes, uid, and gid are fixed at zero. Live resource counters such as available
memory naturally vary between runs.

### Redaction

Redaction is always on unless `--no-redact` is passed explicitly. The engine:

- removes every PEM private key block (`PRIVATE KEY`, `EC PRIVATE KEY`,
  `RSA PRIVATE KEY`, `OPENSSH PRIVATE KEY`, encrypted keys), even with
  `--no-redact`, and never includes `*.key` files from `<data-dir>/pki`;
- replaces all `data` and `stringData` values of Kubernetes `Secret` objects and
  `SecretList` items, in JSON and YAML;
- redacts `Authorization:` headers, `Bearer` and `Basic` credentials, and values
  of sensitive keys such as passwords, tokens, API keys, AWS/S3 secret access
  keys, OIDC client secrets, webhook HMAC secrets, and encryption keys;
- redacts Pod environment variable values whose name looks sensitive;
- optionally masks IPv4 addresses with `--mask-ips`.

Review a bundle before sharing it, especially when `--no-redact` was used.

## Verification

`crates/tachyk-cli/tests/diagnostics_e2e.rs` runs the compiled `tachyk` binary
and verifies JSON doctor output, certificate expiry warnings, `--strict` exit
behavior, corrupt WAL detection, bundle creation, manifest SHA-256 integrity,
deterministic archive metadata, and that private keys, Bearer tokens, and
Kubernetes Secret payloads never appear in the generated archive, including
Secrets collected from a live API shim.
