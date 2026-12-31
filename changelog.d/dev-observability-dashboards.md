section: Added

- Engineering observability dashboards (`deploy/observability/dashboards/`) for Runner Load, CI & Runners, Code & PRs, Security, and Quality & Releases, plus `cargo xtask dev-metrics` collector and scheduled self-hosted CI workflow.
- Private CRM Analytics dashboard showing Cloudflare traffic and security data for `crm.tachyk.com` and metrics for the `tachyk-crm` Worker.
- Shared GitHub API cache for the development metrics collector, with conditional requests, per-endpoint polling limits, and rate-limit backoff.
