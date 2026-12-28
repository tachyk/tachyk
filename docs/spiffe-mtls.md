# Zero-Config Pod-to-Pod mTLS and SPIFFE Workload Identity

`tachyk` includes a built-in pure-Rust **SPIFFE Trust Domain Certificate Authority** and automatic projected workload credential mounts so pods can establish mutual-TLS 1.3 connections and verify JWT-SVIDs with zero external service-mesh sidecar bloat.

## Architecture

1. **Built-in SPIFFE CA (`tachyk-security::spiffe::SpiffeCa`)**
   - Persists or initializes a cluster ECDSA P-256 Root CA (`spiffe-ca.crt`, `spiffe-ca.key` with `0600` permissions) and ES256 JWT-SVID signing key (`spiffe-jwt.key`, `0600`) under `<data-dir>/spiffe/`.
   - Issues short-lived **X.509-SVIDs** carrying the normative URI SAN `spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>` (ECDSA P-256, `ServerAuth` + `ClientAuth` EKU).
   - Issues short-lived **JWT-SVIDs** signed with ES256 (`sub`, `iss`, `aud`, `iat`, `exp`).
   - Publishes the cluster SPIFFE Trust Bundle (JWKS + `x5c` + PEM) at `GET /.well-known/spiffe-bundle` and `GET /api/v1/spiffe/bundle` (add `?format=pem` or `Accept: application/x-pem-file` for raw `bundle.crt`).

2. **Automatic Projected Workload Mounts & Atomic Rotation**
   - Enable cluster-wide with `tachyk serve --enable-pod-mtls`, or opt individual pods in via the annotation:
     ```yaml
     metadata:
       annotations:
         tachyk.dev/spiffe-identity: "true"
     ```
   - Projects a read-only `spiffe-svid` volume at `/var/run/secrets/spiffe.io/`:
     - `svid.crt` (`0644`) — Workload X.509-SVID certificate PEM
     - `svid.key` (`0600`) — Workload ECDSA P-256 private key PEM
     - `bundle.crt` (`0644`) — Cluster SPIFFE Trust Domain root CA PEM
     - `svid.jwt` (`0600`) — Short-lived ES256 JWT-SVID token
   - `SpiffeMountManager` rotates projected SVIDs before half-TTL expiry (at 45% of TTL) using an atomic generation directory and `..data` symlink rename swap so workloads never observe a mismatched certificate/key pair.
   - Private keys and raw JWT-SVID tokens are redacted from all `Debug` representations and CLI outputs.

## Control-Plane Flags

| Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--spiffe-trust-domain` | `TACHYK_SPIFFE_TRUST_DOMAIN` | `cluster.local` | SPIFFE trust domain for workload identities and trust bundles. |
| `--spiffe-svid-ttl` | `TACHYK_SPIFFE_SVID_TTL` | `1h` | Default lifetime for issued X.509-SVIDs and JWT-SVIDs (e.g. `30m`, `1h`, `24h`). |
| `--enable-pod-mtls` | `TACHYK_ENABLE_POD_MTLS` | `false` | Automatically project SPIFFE SVIDs into all pods cluster-wide. |

## CLI Helpers

Inspect a workload's SPIFFE identity metadata and JWT-SVID claims (never prints private keys or raw tokens):

```sh
tachyk spiffe inspect --namespace payments --service-account checkout-api --trust-domain cluster.local --ttl 1h
```

Export the cluster SPIFFE trust bundle in SPIFFE JWKS JSON or PEM format:

```sh
tachyk spiffe bundle --format json
tachyk spiffe bundle --format pem > bundle.crt
```

## Prometheus Metrics

Exposed on `GET /metrics`:

- `tachyk_spiffe_svids_issued_total` — Total SPIFFE workload SVIDs issued by the built-in CA.
- `tachyk_spiffe_svids_rotated_total` — Total projected SPIFFE workload SVID rotations completed.
