# Gateway API L7 Ingress and Automatic ACME TLS

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

`tachyk` includes a built-in, pure-Rust Kubernetes Gateway API (`gateway.networking.k8s.io/v1`) L7 reverse proxy and an RFC 8555 ACME v2 client for automatic TLS certificate issuance and renewal (Let's Encrypt production, Let's Encrypt staging, or any custom ACME v2 directory).

## Supported Gateway API v1 Resources

The core Gateway API resources are registered in the Kubernetes HTTP API shim (`/apis/gateway.networking.k8s.io/v1`), stored in `tachyk-store`, and reloaded live with zero downtime:

| Resource | Scope | Capabilities |
| --- | --- | --- |
| `GatewayClass` | Cluster | Controller discovery (`tachyk.dev/gateway-controller`), automatic `Accepted` status |
| `Gateway` | Namespaced | HTTP/HTTPS listeners, exact & wildcard hostnames, `tls.certificateRefs` (Kubernetes TLS `Secret`s), automatic `Accepted`/`Programmed` status reconciliation |
| `HTTPRoute` | Namespaced | Exact/wildcard hostname matching, `Exact`/`PathPrefix`/`RegularExpression` (bounded ReDoS-safe Thompson NFA) path matching, header & query parameter matching, weighted backend splitting, `RequestHeaderModifier`, `ResponseHeaderModifier`, `RequestRedirect` (e.g., HTTP-to-HTTPS 301/302), `URLRewrite`, per-route timeouts, and WebSocket upgrades |
| `TLSRoute` | Namespaced | SNI hostname matching and weighted backend selection |
| `GRPCRoute` | Namespaced | HTTP/2 gRPC `/{service}/{method}` matching, header matching, and weighted backend splitting |
| `ReferenceGrant` | Namespaced | Authorizes `HTTPRoute`, `TLSRoute`, and `GRPCRoute` backends in another namespace; registered for `gateway.networking.k8s.io/v1` and `v1beta1` and loaded from the store. Cross-namespace backends without a matching grant are not routed |

## Enabling the Built-in L7 Proxy and ACME TLS

Both listeners are opt-in and default to disabled so they never conflict with existing ports on a host.

```bash
tachyk serve \
  --listen 0.0.0.0:7443 \
  --k8s-http 0.0.0.0:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --gateway-bind 0.0.0.0:80 \
  --gateway-https-bind 0.0.0.0:443 \
  --acme-email ops@example.com \
  --acme-domains app.example.com,api.example.com
```

### CLI Flags on `tachyk serve`

| Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--gateway-bind <addr>` | `TACHYK_GATEWAY_BIND` | disabled | L7 HTTP reverse proxy listener (also serves `/.well-known/acme-challenge/<token>` for `HTTP-01`). |
| `--gateway-https-bind <addr>` | `TACHYK_GATEWAY_HTTPS_BIND` | disabled | L7 HTTPS (HTTP/1.1 + HTTP/2 + TLS SNI + `acme-tls/1`) reverse proxy listener. |
| `--acme-email <email>` | `TACHYK_ACME_EMAIL` | none | Contact email registered on the ACME v2 account. |
| `--acme-directory <url>` | `TACHYK_ACME_DIRECTORY` | Let's Encrypt production | Custom ACME v2 directory URL (overrides `--acme-staging`). |
| `--acme-staging` | `TACHYK_ACME_STAGING` | `false` | Use Let's Encrypt staging directory for testing without production rate limits. |
| `--acme-domains <list>` | `TACHYK_ACME_DOMAINS` | empty | Comma-separated domains for automatic ACME provisioning in addition to HTTPS hostnames discovered from `Gateway` resources. |

## Automatic ACME v2 (RFC 8555) Architecture

- **Cryptography:** Pure-Rust ECDSA P-256 account and leaf keys (`aws-lc-rs` + `rcgen`), RFC 7638 SHA-256 JWK thumbprints, and RFC 7515 ES256 flattened JSON JWS signing with automatic `Replay-Nonce` tracking and `badNonce` retry.
- **Challenges:**
  - `HTTP-01`: served automatically on the `--gateway-bind` listener at `/.well-known/acme-challenge/<token>`.
  - `TLS-ALPN-01`: generates a critical `id-pe-acmeIdentifier` (`1.3.6.1.5.5.7.1.31`) challenge certificate served automatically on `--gateway-https-bind` when the verifier offers ALPN `acme-tls/1`.
  - `DNS-01`: extensible `Dns01Provider` trait for automated `_acme-challenge.<domain>` TXT records.
- **Cluster-Replicated Storage & HA Renewal:** Issued certificates and account keys are stored under `tachyk/acme/certs/` and `tachyk/acme/accounts/` in `tachyk-store` (with optional AES-256-GCM envelope encryption), automatically replicated across Raft HA control-plane nodes. Distributed leases under `tachyk/acme/leases/` coordinate issuance and automatic renewal (30 days before `notAfter`) so HA replicas share certificates without hitting ACME rate limits.
- **Zero-Downtime Reload:** `SniCertResolver` hot-swaps `rustls::sign::CertifiedKey` entries and Kubernetes TLS `Secret`s without dropping active connections.

## Prometheus Metrics

The Kubernetes API shim `/metrics` endpoint exports Gateway API and ACME telemetry automatically:

- `tachyk_gateway_requests_total{route,method,status}` — total HTTP/HTTPS requests handled by the L7 proxy.
- `tachyk_gateway_request_duration_seconds_{sum,count}` — L7 proxy request latency summary.
- `tachyk_acme_cert_expiry_seconds{domain}` — remaining lifetime in seconds until TLS certificate expiration.
