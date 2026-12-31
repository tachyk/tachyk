# Security Posture Check (`tachyk doctor --security`)

`tachyk doctor --security` evaluates a running tachyk cluster against tachyk's secure-default rules and outputs findings with severity ratings (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) in text or JSON (`--format json`).

## Checks Performed

| Check ID | Severity | What It Verifies |
| --- | --- | --- |
| `sec.insecure-flags` | `CRITICAL` | Rejects `--insecure-cleartext-http`, `--no-audit-log`, `--allow-plaintext-raft`, `--insecure-raft-plaintext`, and unauthenticated proxy header trust |
| `sec.k8s-http-tls` | `CRITICAL` | Verifies `--k8s-http` uses TLS and authentication (RBAC/OIDC/tokens) |
| `sec.raft-mtls` | `CRITICAL` | Verifies Raft peer transport requires mTLS |
| `sec.privileged-cells` | `CRITICAL` | Verifies Cells enforce Pod Security `restricted` and mTLS |
| `sec.psa-level` | `HIGH` | Verifies cluster-wide Pod Security Admission defaults to `restricted` |
| `sec.audit-log` | `HIGH` | Verifies security audit logging is enabled and `0600` |
| `sec.secrets-encryption` | `HIGH` | Verifies Secrets encryption at rest is configured |
| `sec.certs-and-keys` | `HIGH` | Verifies TLS certificate presence and `0600` private key permissions |

## Usage

```sh
tachyk doctor --security --data-dir /var/lib/tachyk --api https://127.0.0.1:6443
tachyk doctor --security --format json --strict
```
