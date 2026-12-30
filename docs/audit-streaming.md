# SIEM Audit Log Streaming

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

`tachyk` ships a pure-Rust Kubernetes `audit.k8s.io/v1` audit event pipeline and non-blocking SIEM streaming dispatcher built directly into the API server (`tachyk serve`).

## Architecture

1. **Audit Event Pipeline (`audit.k8s.io/v1`)**: Every Kubernetes HTTP API request produces a structured `audit.k8s.io/v1` `Event` containing `verb`, `user` (`username` and `groups`), `sourceIPs`, `userAgent`, `objectRef`, `requestURI`, `responseStatus`, `stage` (`ResponseComplete`), `requestReceivedTimestamp`, and `stageTimestamp`.
2. **AuditPolicy Engine**: Evaluates rules in order (`None`, `Metadata`, `Request`, `RequestResponse`) using standard Kubernetes `audit.k8s.io/v1` `Policy` YAML/JSON files (`--audit-policy-file`).
3. **Automatic Secret & Token Redaction**:
   - `Authorization` and `Cookie` headers are never recorded.
   - Sensitive query parameters (`token`, `access_token`, `secret`, `password`, `sig`, `X-Amz-Signature`, etc.) are replaced with `[REDACTED]`.
   - Kubernetes `Secret` and `SecretList` `data`, `stringData`, and `kubectl.kubernetes.io/last-applied-configuration` annotations are automatically replaced with `[REDACTED]`.
   - `TokenRequest` and `TokenReview` `spec.token` / `status.token` values and any inline `Bearer ...` / `Basic ...` strings are replaced with `[REDACTED]`.
4. **Non-Blocking Bounded Async Dispatcher**:
   - Uses a bounded async channel (default capacity `8192`) with `try_send` so slow or unreachable SIEM backends never add latency to or block Kubernetes API requests.
   - Batches events by size (default `100`) or flush interval (default `1s`), dispatches concurrently to all enabled sinks, retries failed deliveries with exponential backoff, and tracks drops and errors in Prometheus metrics.

## Built-in SIEM Sinks

### 1. Webhook (`--audit-webhook-url`)

Sends batched `audit.k8s.io/v1` `EventList` JSON payloads via HTTP `POST`.

```bash
TACHYK_AUDIT_WEBHOOK_HMAC_KEY="replace-with-hmac-key" \
TACHYK_AUDIT_WEBHOOK_BEARER_TOKEN="replace-with-ingest-token" \
tachyk serve \
  --k8s-http 0.0.0.0:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --audit-webhook-url https://siem.example.com/k8s/audit
```

- Optional HMAC-SHA256 signature header: when `TACHYK_AUDIT_WEBHOOK_HMAC_KEY` (or `TACHYK_AUDIT_WEBHOOK_HMAC_KEY_FILE`) is set, each POST includes `X-Tachyk-Signature-256: sha256=<lowercase-hex>`.
- Optional Bearer auth: read from `TACHYK_AUDIT_WEBHOOK_BEARER_TOKEN` or `TACHYK_AUDIT_WEBHOOK_BEARER_TOKEN_FILE`.

### 2. OpenTelemetry OTLP/HTTP JSON (`--audit-otlp-endpoint`)

Sends standard OTLP `/v1/logs` `ExportLogsServiceRequest` JSON payloads compatible with **Datadog**, **Splunk**, **Grafana Alloy / Loki**, and **Elastic**.

```bash
TACHYK_AUDIT_OTLP_BEARER_TOKEN="replace-with-otlp-token" \
tachyk serve \
  --k8s-http 0.0.0.0:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --audit-otlp-endpoint https://otel-collector.example.com:4318
```

If the endpoint does not already end with `/v1/logs`, `tachyk` appends `/v1/logs` automatically. Optional Bearer authentication is read from `TACHYK_AUDIT_OTLP_BEARER_TOKEN` or `TACHYK_AUDIT_OTLP_BEARER_TOKEN_FILE`.

### 3. S3 JSONL Archival (`--audit-s3-bucket`)

Streams gzipped newline-delimited JSON (`.jsonl.gz`) batches to any S3-compatible object store using a pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signer.

Objects are partitioned by UTC hour:
`<prefix>/<YYYY>/<MM>/<DD>/<HH>/audit-<unix_ms>-<seq>.jsonl.gz`

```bash
AWS_ACCESS_KEY_ID="..." \
AWS_SECRET_ACCESS_KEY="..." \
tachyk serve \
  --k8s-http 0.0.0.0:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --audit-s3-bucket cluster-audit-logs \
  --audit-s3-region eu-central-1 \
  --audit-s3-prefix prod-eu/audit \
  --audit-s3-endpoint https://s3.fr-par.scw.cloud
```

Works with **AWS S3** (omit `--audit-s3-endpoint` for virtual-hosted style), **Cloudflare R2**, **Hetzner Object Storage**, **Scaleway S3**, and **MinIO** (path-style when `--audit-s3-endpoint` is set).

## AuditPolicy Configuration (`--audit-policy-file`)

When `--audit-policy-file` is omitted, `tachyk` uses a safe production default policy:
- Omits `/healthz*`, `/livez*`, `/readyz*`, and `/metrics` (`None`)
- Logs `secrets`, `tokenreviews`, and `subjectaccessreviews` at `Metadata`
- Logs mutating verbs (`create`, `update`, `patch`, `delete`, `deletecollection`) at `Request`
- Logs all other API calls at `Metadata`

Example custom policy YAML:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: None
    nonResourceURLs: ["/healthz*", "/livez*", "/readyz*", "/metrics"]
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets"]
  - level: RequestResponse
    verbs: ["create", "update", "patch", "delete"]
    resources:
      - group: ""
        resources: ["configmaps", "pods", "services"]
  - level: Metadata
```

## CLI Flags and Environment Variables

| Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--audit-webhook-url` | `TACHYK_AUDIT_WEBHOOK_URL` | none | Webhook URL for batched `audit.k8s.io/v1` `EventList` JSON POSTs |
| `--audit-otlp-endpoint` | `TACHYK_AUDIT_OTLP_ENDPOINT` | none | OpenTelemetry OTLP/HTTP JSON endpoint (`/v1/logs`) |
| `--audit-s3-bucket` | `TACHYK_AUDIT_S3_BUCKET` | none | S3 bucket name for partitioned JSONL audit archival |
| `--audit-s3-endpoint` | `TACHYK_AUDIT_S3_ENDPOINT` | none | Custom S3-compatible endpoint URL (R2, MinIO, Hetzner, Scaleway) |
| `--audit-s3-region` | `TACHYK_AUDIT_S3_REGION` | `us-east-1` | AWS/S3 region for SigV4 signing |
| `--audit-s3-prefix` | `TACHYK_AUDIT_S3_PREFIX` | `tachyk-audit` | Object key prefix for partitioned S3 uploads |
| `--audit-policy-file` | `TACHYK_AUDIT_POLICY_FILE` | built-in default | Path to Kubernetes `audit.k8s.io/v1` `Policy` YAML/JSON file |

## Prometheus Metrics

Exposed on the API server `/metrics` endpoint:

- `tachyk_audit_events_total{level="Metadata|Request|RequestResponse"}`: Total `audit.k8s.io/v1` events emitted by policy level.
- `tachyk_audit_sink_batches_total{sink="webhook|otlp|s3"}`: Total audit event batches successfully delivered by sink.
- `tachyk_audit_sink_errors_total{sink="webhook|otlp|s3"}`: Total failed audit batch delivery attempts by sink.
- `tachyk_audit_dropped_events_total`: Total audit events dropped because the bounded async ring buffer was full.
