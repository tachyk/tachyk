# tachyk Ephemeral Runner Controller

Pure-Rust Cloudflare Worker (WebAssembly) that provisions disposable per-job Hetzner Cloud VMs for `pull_request` workflows targeting `tachyk-ephemeral` or `tachyk-ephemeral-light`.

## Configuration

Non-secret configuration lives in `wrangler.toml`. `HETZNER_NOLOGIN_SSH_KEY_ID` is the required id of the `tachyk-ephemeral-nologin` public key; its private key was discarded after creation. The following encrypted Worker secrets must be provisioned via `wrangler secret put` and are never committed:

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

## Capacity and scheduling

`MAX_CONCURRENT_VMS = 38` leaves room for primary IPs while the shared-core budget enforces the Hetzner limit of 240. Standard jobs use four-core VMs; `tachyk-ephemeral-light` jobs use two-core VMs. If the cheaper CX type is unavailable, the controller falls back to the CPX type with the same number of cores. Before every create, the controller counts shared cores across the whole project and counts the current ephemeral VMs. When no older workflow run is queued, a webhook can create a VM immediately. When older runs are queued, the two-minute reconciler serves the queue oldest first. Resource-limit errors stop the current pass and leave jobs queued. See [CI Runners and Isolation](../../docs/ci-runners.md) for the build and deployment commands.
