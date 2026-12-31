# Observability

`tachyk` exports Prometheus metrics directly. `tachyk serve --k8s-http`
serves `/metrics` on the Kubernetes HTTP shim address, and `tachyk agent`
serves `/metrics` from its built-in metrics server. The node autoscaler
prints its series with `tachyk autoscaler run --print-metrics`.

Ready-made Grafana dashboards built on these series are published in
[`dashboards/`](../dashboards/README.md).

## Grafana dashboards

| Dashboard | File | Contents |
| --- | --- | --- |
| Control plane and API latency | `dashboards/control-plane-api-latency.json` | API request rate by resource, status, and method, 5xx ratio, mean latency from the request duration summary, active watch streams, broadcast watch events, MVCC revisions and live keys, resident memory, open file descriptors. |
| Raft and io_uring WAL | `dashboards/raft-io-uring-wal.json` | Active WAL backend (`io_uring_sqpoll`, `io_uring`, `pwrite_fdatasync`), `io_uring` kernel probe, WAL size and growth, logical revision versus WAL-durable revision. |
| Node cgroup v2 and PSI | `dashboards/node-cgroup-v2-psi.json` | PSI CPU, memory, and I/O averages and stall time, cgroup v2 CPU throttling, memory usage and events, block I/O, cgroup and Landlock enforcement, idmapped volume operations, pidfd exits, sandbox status. |
| Networking, DNS, eBPF, and CNI | `dashboards/networking-dns-ebpf-cni.json` | CNI operations and errors by mode, command, and result, L4 proxy forwarded bytes by dataplane mode, sockmap redirects and fallbacks, service dataplane mode, networking kernel probes. |
| Node autoscaler | `dashboards/node-autoscaler.json` | Managed and provisioning nodes, scale-up and scale-down totals and rates, autoscaler errors. |

Known gaps, stated so dashboards are not misread:

- Raft consensus state (term, votes, elections, replication progress) is not exported on `/metrics`. The Raft and io_uring WAL dashboard uses the WAL and durability series instead.
- The built-in in-memory DNS server does not export query counters on `/metrics` yet. The networking dashboard covers the CNI, proxy, and sockmap series.
- `tachyk_http_request_duration_seconds` is a summary without quantiles, so latency panels show the mean (`_sum` divided by `_count`).

## Metric reference

### Control plane (`tachyk serve --k8s-http`)

| Metric | Type | Labels |
| --- | --- | --- |
| `tachyk_http_requests_total` | counter | `method`, `resource`, `status` |
| `tachyk_http_request_duration_seconds_sum`, `tachyk_http_request_duration_seconds_count` | summary | none |
| `tachyk_watch_active_streams` | gauge | none |
| `tachyk_watch_events_broadcast_total` | counter | none |
| `tachyk_store_live_keys` | gauge | none |
| `tachyk_store_revision` | gauge | none |
| `tachyk_store_durable_revision` | gauge | none |
| `tachyk_wal_bytes_total` | gauge | none |
| `tachyk_wal_backend_info` | gauge | `backend` |
| `tachyk_kernel_feature_enabled` | gauge | `feature` |
| `tachyk_landlock_abi_version` | gauge | none |
| `tachyk_landlock_enforced`, `tachyk_seccomp_enforced` | gauge | `component` |
| `tachyk_process_resident_memory_bytes`, `tachyk_process_open_fds` | gauge | none |
| `tachyk_proxy_forward_bytes_total` | counter | `mode` (`splice`, `userspace`) |
| `tachyk_sockmap_redirects_total`, `tachyk_sockmap_fallback_total` | counter | none |
| `tachyk_service_dataplane_info` | gauge | `mode` |
| `tachyk_volume_idmap_total` | counter | `result` (`idmap`, `chown`) |
| `tachyk_landlock_enforcements_total`, `tachyk_cgroup_enforcements_total` | counter | `result` (`enforced`, `fallback`) |
| `tachyk_cni_operations_total` | counter | `mode` (`builtin`, `external`), `command`, `result` (`ok`, `error`) |

### Node agent (`tachyk agent`)

| Metric | Type | Labels |
| --- | --- | --- |
| `tachyk_kernel_feature_enabled` | gauge | `feature` |
| `tachyk_landlock_abi_version`, `tachyk_landlock_enforced`, `tachyk_seccomp_enforced` | gauge | `component` on the enforcement gauges |
| `tachyk_landlock_enforcements_total`, `tachyk_cgroup_enforcements_total`, `tachyk_volume_idmap_total` | counter | `result` |
| `tachyk_process_resident_memory_bytes`, `tachyk_process_open_fds` | gauge | none |
| `tachyk_pidfd_exits_total` | counter | none |
| `tachyk_node_pressure_{cpu,memory,io}_{some,full}_avg10` | gauge | none |
| `tachyk_node_pressure_{cpu,memory,io}_{some,full}_total_usec` | counter | none |
| `tachyk_cgroup_cpu_throttled_seconds_total`, `tachyk_cgroup_cpu_periods_total`, `tachyk_cgroup_cpu_throttled_periods_total` | counter | none |
| `tachyk_cgroup_memory_events_total` | counter | `event` (`low`, `high`, `max`, `oom`, `oom_kill`) |
| `tachyk_cgroup_memory_bytes` | gauge | `kind` (`current`, `working_set`) |
| `tachyk_cgroup_io_bytes_total` | counter | `op` (`read`, `write`) |
| `tachyk_agent_tracked_nodes`, `tachyk_agent_tracked_pods` | gauge | none |

The cgroup v2 series are exported when the agent knows its cgroup directory.
PSI series are exported when the kernel provides `/proc/pressure`.

### Node autoscaler

| Metric | Type |
| --- | --- |
| `tachyk_autoscaler_scale_up_total`, `tachyk_autoscaler_scale_down_total`, `tachyk_autoscaler_errors_total` | counter |
| `tachyk_autoscaler_managed_nodes`, `tachyk_autoscaler_provisioning_nodes` | gauge |

## Dashboard validation

`cargo xtask dashboards-check` validates every file in `dashboards/`:

- the file is valid JSON and has `title`, `uid`, `schemaVersion`, `panels`, and `templating.list`;
- dashboard `uid`s are unique, and panel `id`s are unique within a dashboard;
- every panel has a `type`, a `title`, and a `gridPos`, and every query target has an `expr`;
- every `tachyk_*` metric referenced in a query is declared by a Prometheus `# HELP` or `# TYPE` line or emitted as a sample in the Rust sources under `crates/`.

The check is part of `cargo xtask check`, so CI rejects dashboards that
reference metrics `tachyk` does not export. Unit tests in `xtask` cover
invalid JSON, unknown metrics, and duplicate uids.

## CI/CD templates

- `.github/ISSUE_TEMPLATE/bug_report.yml` and `.github/ISSUE_TEMPLATE/feature_request.yml` are issue forms; `.github/ISSUE_TEMPLATE/config.yml` points security reports to the private reporting process.
- `.github/PULL_REQUEST_TEMPLATE.md` is the pull request checklist.
- `.github/workflows/reusable-deploy-tachyk.yml` is a reusable workflow (`workflow_call`) for projects that deploy `tachyk`. It installs a release, verifies the Cosign signature of `SHA256SUMS` and the tarball checksum, starts `tachyk serve --k8s-http`, and checks `/healthz`, `/readyz`, and `/metrics`.
- `templates/ci/deploy-tachyk.yml` and `templates/ci/deploy-tachyk-manifests.yml` are caller workflows. See [templates/ci/README.md](../templates/ci/README.md).

## Engineering and CI dashboards

Internal development dashboards live as JSON under `deploy/observability/dashboards/` and are provisioned into the private Grafana instance (`obs.tachyk.dev`, behind login) by `.github/workflows/dev-metrics.yml` on self-hosted Hetzner runners (`[self-hosted, Linux, X64, hetzner, tachyk, tachyk-metrics-writer]`, environment `observability`, protected `main` branch only):

- **Overview** (`deploy/observability/dashboards/overview.json`): the home dashboard of `obs.tachyk.dev`. It shows endpoint availability, queued CI jobs and runs, ephemeral runner VMs, Hetzner shared cores compared with the project limit of 240, main branch CI status, collector data freshness, and the internal conformance history.
- **Runner Load** (`deploy/observability/dashboards/runner-load.json`): 30-second live runner busy/idle state (`hetzner-1..8`, ephemeral `eph-*`), queue depth, queue wait time, ephemeral VM counts by architecture, Hetzner shared cores compared with the project limit of 240, and read-only Hetzner Cloud API host CPU, disk, and network metrics.
- **CI & Runners** (`deploy/observability/dashboards/ci-runners.json`): workflow durations, historical queue wait times, conclusion rates, rerun counts, and self-hosted vs GitHub-hosted runner minutes.
- **Code & PRs** (`deploy/observability/dashboards/code-prs.json`): daily commits and merged PRs across organization repositories, open PR counts, PR lead time to merge, Rust LOC and test counts per crate, `Cargo.lock` package count, and release archive sizes.
- **Security** (`deploy/observability/dashboards/security.json`): open code-scanning, Dependabot, and secret-scanning alert counts by severity, upstream CVE coverage matrix (`security/cve-coverage/*.json`), and OpenSSF Scorecard score.
- **Quality & Releases** (`deploy/observability/dashboards/quality-releases.json`): internal Kubernetes conformance run history (`docs/conformance-history.json`), published releases, Cosign signature presence, and archive size trend.

- **Costs** (`deploy/observability/dashboards/costs.json`): derived Hetzner monthly run rate, month-to-date cost, and ephemeral PR VM hourly burn rate from `/v1/pricing` + `/v1/servers`, Scaleway billing consumptions, and GitHub organization billing usage by SKU. The per-server Hetzner panels look back 10 minutes, so a server drops off the list within 10 minutes after it is deleted.
- **Services & Uptime** (`deploy/observability/dashboards/services-uptime.json`): external HTTP availability and latency for `tachyk.dev`, `tachyk.com`, `play.tachyk.dev`, `crm.tachyk.com`, `install.sh`, and latest release artifacts/`SHA256SUMS`, plus Fly.io Playground HTTP responses (including 429/403), Cloudflare requests and 5xx, 403, and 429 responses for `crm.tachyk.com`, and main-branch CI status.
- **CRM Analytics** (`deploy/observability/dashboards/crm-analytics.json`): Cloudflare traffic, cache, status codes, countries, paths, user agents, ASNs, and firewall events for `crm.tachyk.com`, plus invocations, errors, and CPU time of the `tachyk-crm` Worker.
- **Alert Rules** (`deploy/observability/alerts/rules.json`): Grafana Unified Alerting rules for persistent runner offline, CI queue wait > 15m, main branch CI failure, open critical/high code-scanning alerts, open upstream CVE findings, a stale development metrics source (no collector heartbeat for more than 10 minutes, with email notification), and Hetzner shared cores above 90 percent of the limit.

The `tachyk-full-collector.timer` on `tachyk-metrics` collects CI, code, security, and quality metrics every five minutes, independently of GitHub Actions. The `Dev Metrics & Dashboards` workflow runs on changes to the collector or dashboards on `main`, manually, and after `ci`, `release`, or `defensive-security` completes for a trusted run (not a pull request). Before building the collector, the workflow installs the pinned Rust toolchain and restores the build cache, because some self-hosted runners do not have Cargo on their default path. It provisions the dashboards and alert rules. A manual run with the `collect` input set to `true` also performs fallback collection. On the `tachyk-metrics` server, `tachyk-runner-load-collector.service` collects runner and host data every 30 seconds after each completed cycle, `tachyk-costs-uptime-collector.timer` collects costs and availability every minute, and `tachyk-crm-analytics-collector.timer` collects CRM analytics every five minutes. Each collector writes the heartbeat series `tachyk_dev_metrics_collector_up` with a `collector` label (`runner_load`, `costs_uptime`, `crm_analytics`, or `full`). The runner load collector also lists every page of `GET /v1/servers` and writes `tachyk_hetzner_shared_cores` by group (`ephemeral`, `persistent`, `other`) and `tachyk_hetzner_shared_cores_limit`. The Grafana organization home dashboard is `tachyk-overview`. The older file-provisioned dashboards "1." to "5." on the Grafana server describe retired test clusters and benchmark batches; they cannot be changed through the Grafana API.

The workflow requires the custom organization runner label `tachyk-metrics-writer`. Assign it only to persistent trusted runners whose public IPv4 addresses the `tachyk-metrics-fw` firewall allows to reach `tachyk-metrics` on TCP 443. Currently these are `hetzner-4` through `hetzner-8`. The runners on shared hosts (`hetzner-1` through `hetzner-3` and `kogge-runner-2-tachyk-9` through `kogge-runner-2-tachyk-11`) and ephemeral pull request runners must not receive this label. When registering a replacement for an allowed runner, restore the label, either with `--labels` during registration or with `POST /orgs/tachyk/actions/runners/{runner_id}/labels`. If no runner has the label, the job stays queued; do not widen the firewall to unknown addresses. A failed metrics push fails the workflow and reports the underlying error chain with the endpoint URL and credentials redacted.

These dashboards are private and must remain behind the Grafana login. Their JSON files contain no credentials. When adding a metric source, add or update the corresponding dashboard panels, any alert rules, and this page in the same pull request, as listed in the [documentation update matrix](maintenance/docs-update-matrix.md).

The pure-Rust collector `cargo xtask dev-metrics` supports `runner-load [--daemon] [--interval-secs 30]`, `costs-uptime`, `crm-analytics`, `collect [--backfill-days 30] [--root <dir>] [--engineering-only]`, `provision-dashboards [--dir deploy/observability/dashboards]`, and `provision-alerts [--file deploy/observability/alerts/rules.json]`. Metrics are pushed over TLS with a pinned CA and separate write-only Basic Auth credentials to the dedicated `tachyk-metrics` VictoriaMetrics instance. Only the dedicated runners `hetzner-4` through `hetzner-8` carry the `tachyk-metrics-writer` label, and the `tachyk-metrics-fw` firewall allows HTTPS from their IP addresses and from `tachyk-obs`. Shared hosts cannot reach the metrics endpoint. When adding or replacing a dedicated runner for this workflow, add its IP address to the firewall and add the same label to the runner.

Both provisioning commands read `GRAFANA_URL` (default `https://obs.tachyk.dev`). The value must be an absolute `https://` URL without credentials, a query, or a fragment; a base path is supported. Provisioning stops before sending any request if the URL is invalid. The provisioning client rejects link-local and cloud metadata addresses, including host names that resolve to them, connects directly without a proxy, and does not follow redirects. Alert rule UIDs may contain up to 40 ASCII letters, digits, hyphens, and underscores; an absent, null, or empty UID is accepted so that Grafana can assign one. Provisioning logs and errors redact the Grafana token and endpoint URL.

The release signing panels report whether a GitHub release contains a signature file (`.sig`, `.bundle`, or `.sigstore.json`). They do not verify the signature itself. Conformance and release panels show individual points and use `max_over_time` across each graph interval so that isolated historical samples remain visible.

### Independent engineering metrics timer

GitHub does not guarantee that scheduled workflows run on time, and workflow jobs can wait for a free runner. The primary engineering collector therefore runs on `tachyk-metrics`:

- `deploy/observability/systemd/tachyk-full-collector.timer` starts the collector every five minutes on a fixed calendar schedule. A run has a four-minute timeout, and systemd does not start overlapping runs of the same service.
- `deploy/observability/tachyk-full-collector.sh` updates a sparse checkout of the public `tachyk` repository over anonymous HTTPS without executing anything from that checkout. If the update fails, it uses the previous checkout; the first run fails if no checkout exists.
- The collector runs with `--engineering-only --root <checkout> --backfill-days 7`. This mode collects only CI, code, security, and quality metrics. Runner load, costs, service uptime, and CRM analytics remain with their existing collectors. The run fails without writing a `full` heartbeat if the GitHub check fails, the checkout is incomplete, or required metrics are missing.

The service runs as the separate unprivileged user `tachyk-full-collector` with systemd sandboxing, its own private state and cache directories, and no new listeners or firewall openings. Its root-owned `/etc/tachyk-full-collector/collector.env` (mode 0600) contains only `GITHUB_TOKEN` and `METRICS_WRITE_URL` pointing to VictoriaMetrics on `127.0.0.1`. It does not receive Hetzner, Scaleway, Fly.io, Cloudflare, or Grafana credentials. Use a dedicated read-only fine-grained GitHub token with read access to Actions, contents, pull requests, code scanning, Dependabot alerts, and secret scanning for the tracked repositories. A dedicated token can also be placed in `/etc/tachyk-full-collector/github-readonly.env` (root, mode 0600) as `METRICS_GITHUB_TOKEN=...`; it takes precedence over the base token.

To install or update, build the reviewed `main` commit with `cargo build -p xtask --release --locked`, then on `tachyk-metrics`:

1. Create the system user if it does not exist: `useradd --system --user-group --no-create-home --home-dir /var/lib/tachyk-full-collector --shell /usr/sbin/nologin tachyk-full-collector`.
2. Install the binary as `/usr/local/bin/tachyk-full-collector` (root, mode 0755) and the wrapper as `/usr/local/libexec/tachyk-full-collector` (root, mode 0755).
3. Create `/etc/tachyk-full-collector` (root, mode 0700) and write its credential file without printing the token.
4. Install both systemd units in `/etc/systemd/system/`, run `systemctl daemon-reload`, and run `systemctl enable --now tachyk-full-collector.timer`.
5. Check `systemctl list-timers tachyk-full-collector.timer` and `journalctl -u tachyk-full-collector.service`.

Update the installed binary whenever a change to the collector code on `main` must take effect on the server. Repository data is refreshed automatically on every run.

### Stale data notifications

The alert **Development metrics source stale** fires separately for each collector when its heartbeat is more than 10 minutes old or has been missing for seven days, after remaining in that state for one minute. Grafana sends firing and resolved notifications to the contact point `tachyk-owner-email`, repeating a firing alert every four hours. The contact point is a webhook to the Cloudflare Email Sending API. Its template is `deploy/observability/alerts/owner-email-contact-point.json`. Provision it once through `/api/v1/provisioning/contact-points`. The template sets the payload variable `recipient` to `maintainers@tachyk.dev`; add a Cloudflare token with only **Email Sending Write** as `authorization_credentials`. Store the token only in Grafana, and create the contact point before provisioning the alert rule. When updating the existing contact point with `PUT /api/v1/provisioning/contact-points/tachyk-owner-email`, start from the current contact point and keep the redacted value of `authorization_credentials` returned by Grafana. Omitting this field removes the stored token.

### CRM analytics from Cloudflare

The collector in `xtask/src/crm_analytics.rs` runs as part of `collect` and as the standalone `crm-analytics` command. It filters Cloudflare `httpRequestsAdaptiveGroups` and `firewallEventsAdaptive` by the host `crm.tachyk.com`, and Cloudflare `workersInvocationsAdaptive` by the Worker `tachyk-crm`. The token needs **Zone > Analytics > Read** for `tachyk.com` and **Account > Account Analytics > Read** for the CRM account.

- The top panels show rolling 24-hour values. Each collection reconstructs two days of hourly history for the sparklines; earlier sparkline points are based on hourly buckets.
- Unique visitors are distinct client IP addresses. The collector counts them in memory and stores only the aggregate count.
- Numeric, encoded, and long identifier-like path segments are replaced with `:id`. Query strings are not collected.
- Cached requests are those with Cloudflare cache status `hit`, `stale`, `updating`, or `revalidated`.
- Firewall event counts are weighted by Cloudflare's sampling interval.
- ASN breakdowns are collected when Cloudflare permits access. On the Free plan currently used by `tachyk.com`, Cloudflare denies access to the ASN dimensions, and the panel displays that the data is unavailable. A separate security panel shows ASNs for firewall events only. Aggregated security events from `firewallEventsAdaptiveGroups` require Pro, Business, or Enterprise; this dashboard instead aggregates `firewallEventsAdaptive`, which is available on Free.
- `httpRequests1hGroups` cannot filter by host. The collector retains separate zone-wide counters from that dataset; the CRM dashboard uses only host-filtered data.
- Collection availability for each dataset is exported as `tachyk_crm_analytics_available`.

The five-minute timer is defined in `deploy/observability/systemd/`. Its service reads `/etc/tachyk-metrics/crm-collector.env` (mode 0600), containing only `CLOUDFLARE_API_TOKEN` and the metrics write settings.

### GitHub API polling and credentials

All GitHub REST requests from the collector pass through `xtask/src/github_cache.rs`. GitHub tokens are sent only to `https://api.github.com`; the public OpenSSF Scorecard API is queried without credentials. Each specific endpoint URL, including its query parameters, is requested at most once per minute; calls within that minute reuse the cached response. Billing and organization membership requests are cached for 15 minutes. The collector serializes GitHub requests across processes and leaves at least 250 milliseconds between requests.

When a response has an ETag, the next request sends `If-None-Match`. A `304 Not Modified` response reuses the cached body. On HTTP 429 or a rate-limit HTTP 403, all GitHub requests pause with exponential backoff starting at one minute, up to one hour, or longer if `Retry-After` or `X-RateLimit-Reset` requires it. Other permission errors are cached for 15 minutes for the affected endpoint.

On `tachyk-metrics`, install `deploy/observability/systemd/github-cache.conf` as a drop-in named `github-cache.conf` in `tachyk-runner-load-collector.service.d` and `tachyk-costs-uptime-collector.service.d` under `/etc/systemd/system/`. Both services then share `/var/cache/tachyk-dev-metrics`, which is readable only by `tachyk-collector`. Cached responses are removed after 24 hours when they are no longer updated. Cache files do not contain tokens.

`METRICS_GITHUB_TOKEN` takes precedence over `GITHUB_TOKEN`. Store a dedicated read-only token in the root-owned `/etc/tachyk-metrics/github-readonly.env` file (mode 0600) as `METRICS_GITHUB_TOKEN=...`.

In GitHub Actions, store the dedicated token as the optional `OBS_GITHUB_READONLY_TOKEN` secret in the protected `observability` environment. When that secret is absent, the workflow uses `OBS_GITHUB_TOKEN`.
