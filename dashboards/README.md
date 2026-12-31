# Grafana dashboards

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](../docs/security-and-compat.md#kubernetes-api-defaults).

Grafana dashboards for the Prometheus series exported by `tachyk`.

| File | Dashboard | Source |
| --- | --- | --- |
| `control-plane-api-latency.json` | Control plane and API latency: request rate by resource, status, and method, 5xx ratio, mean request latency, watch streams, MVCC revisions, process memory, and file descriptors. | `tachyk serve --k8s-http` `/metrics` |
| `raft-io-uring-wal.json` | Raft and io_uring WAL: active WAL backend, `io_uring` probe, WAL size and growth, and the lag between the logical and the WAL-durable revision. | `tachyk serve --k8s-http` `/metrics` |
| `node-cgroup-v2-psi.json` | Node cgroup v2 and PSI: pressure stall averages and stall time, CPU throttling, memory usage and events, block I/O, workload enforcement, Landlock and Seccomp status. | `tachyk agent` `/metrics` |
| `networking-dns-ebpf-cni.json` | Networking, DNS, eBPF, and CNI: CNI operations and errors for built-in and external CNI modes, L4 proxy forwarded bytes, sockmap redirects and fallbacks, service dataplane mode. | `tachyk serve --k8s-http` `/metrics` |
| `node-autoscaler.json` | Node autoscaler: managed and provisioning nodes, scale-up and scale-down actions, and errors. | `tachyk autoscaler run --print-metrics` |

Every dashboard has a `datasource` variable of type Prometheus, so it works
with any Prometheus data source name.

## Import

In Grafana, open **Dashboards**, choose **New**, then **Import**, and upload
one of the JSON files. Select the Prometheus data source that scrapes
`tachyk`.

With the Grafana HTTP API:

```sh
curl -fsS -X POST -H "Authorization: Bearer $GRAFANA_TOKEN" \
  -H 'Content-Type: application/json' \
  --data "{\"dashboard\": $(cat dashboards/control-plane-api-latency.json), \"overwrite\": true}" \
  "$GRAFANA_URL/api/dashboards/db"
```

## Scrape configuration

The Kubernetes HTTP shim serves `/metrics` on its listen address:

```sh
tachyk serve --data-dir /var/lib/tachyk --k8s-http 127.0.0.1:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt
curl -fsS --cacert /var/lib/tachyk/pki/ca.crt --cert /var/lib/tachyk/pki/admin.crt --key /var/lib/tachyk/pki/admin.key https://127.0.0.1:6443/metrics
```

```yaml
scrape_configs:
  - job_name: tachyk-control-plane
    scheme: https
    tls_config:
      ca_file: /var/lib/tachyk/pki/ca.crt
      cert_file: /var/lib/tachyk/pki/admin.crt
      key_file: /var/lib/tachyk/pki/admin.key
      server_name: localhost
    static_configs:
      - targets: ['127.0.0.1:6443']
  - job_name: tachyk-agent
    static_configs:
      - targets: ['10.0.0.11:9101']
```

## Validation

```sh
cargo xtask dashboards-check
```

The check parses every `dashboards/*.json` file, validates the Grafana
structure (title, uid, schema version, panels, unique panel ids, query
expressions), and fails when a query references a `tachyk_*` metric that is
not declared in the Rust sources under `crates/`. It also runs as part of
`cargo xtask check`.

See [Observability](../docs/observability.md) for the metric reference.

## Internal development dashboards

Separate private dashboards for development, CI runners, security, releases, costs, service availability, and CRM analytics are maintained in [`deploy/observability/dashboards/`](../deploy/observability/dashboards/). They are provisioned automatically by `.github/workflows/dev-metrics.yml` on persistent self-hosted runners with the `tachyk-metrics-writer` label. See [Engineering and CI dashboards](../docs/observability.md#engineering-and-ci-dashboards).

A systemd timer on `tachyk-metrics` collects the engineering metrics every five minutes; see [Independent engineering metrics timer](../docs/observability.md#independent-engineering-metrics-timer).

Both development provisioning commands require an HTTPS `GRAFANA_URL` and reject link-local and cloud metadata destinations. See [Engineering and CI dashboards](../docs/observability.md#engineering-and-ci-dashboards).
