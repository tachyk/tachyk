# tachyk Ephemeral Runner Controller

Pure-Rust Cloudflare Worker (WebAssembly) that provisions disposable per-job Hetzner Cloud VMs for `pull_request` workflows targeting `tachyk-ephemeral`.

## Configuration

Non-secret configuration lives in `wrangler.toml`. The following encrypted Worker secrets must be provisioned via `wrangler secret put` and are never committed:

- `GITHUB_TOKEN`: Organization Actions runner administration token (for `generate-jitconfig` and job status checks).
- `HCLOUD_TOKEN`: Hetzner Cloud API token scoped to the tachyk project.
- `WEBHOOK_SECRET`: Shared HMAC-SHA256 secret matching the repository `workflow_job` webhooks.

The controller does not register persistent runners and never assigns `tachyk-metrics-writer` to ephemeral runners. That label is reserved for the persistent runners allowed to write to the metrics server.

See [CI Runners and Isolation](../../docs/ci-runners.md) for the full architecture and threat model.

## GitHub credential

Prefer these Worker secrets over a personal access token:

- `GITHUB_APP_ID`
- `GITHUB_APP_INSTALLATION_ID`
- `GITHUB_APP_PRIVATE_KEY`

When all three are set, the controller mints a short-lived installation token. `GITHUB_TOKEN` remains the fallback until the App is installed.
