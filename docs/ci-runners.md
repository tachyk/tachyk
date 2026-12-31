# CI Runners and Isolation

tachyk executes all Linux GitHub Actions workflows on self-hosted Hetzner Cloud infrastructure. Untrusted pull request code is strictly isolated from persistent release-signing hosts.

## Runner Pools

| Pool | Labels | Runner Group | Events | Host Lifecycle |
| --- | --- | --- | --- | --- |
| Persistent trusted pool: `hetzner-1`, `hetzner-2`, `hetzner-3`, `hetzner-4`, `hetzner-5`, `hetzner-6`, `hetzner-7`, `hetzner-8`, `kogge-runner-2-tachyk-9`, `kogge-runner-2-tachyk-10`, `kogge-runner-2-tachyk-11` | `[self-hosted, Linux, X64, hetzner, tachyk]` | `Default` | `push` to `main`, release tags (`v*`), scheduled jobs, maintainer `workflow_dispatch` | Long-lived hardened Linux hosts, non-root `runner` user, no sudo, no Docker daemon. `hetzner-4` through `hetzner-8` are dedicated tachyk servers; `hetzner-1` through `hetzner-3` and the three Kogge-named runners share hosts with Kogge. |
| Development metrics subset of the persistent pool: `hetzner-4` through `hetzner-8` | `[self-hosted, Linux, X64, hetzner, tachyk, tachyk-metrics-writer]` | `Default` | `.github/workflows/dev-metrics.yml` on `main` | The same dedicated hosts as in the persistent pool; no additional runners |
| Ephemeral PR pool (`eph-<job_id>`) | `[self-hosted, Linux, X64, hetzner, tachyk-ephemeral]` (and `ARM64` variant on `cax21`) | `tachyk-ephemeral` | `pull_request` across all tachyk repositories | Single-job disposable Hetzner VM (`cx33` x86 or `cax21` ARM64), powered off and deleted immediately after job completion |

### Development Metrics Runners

The trusted main-only workflow `.github/workflows/dev-metrics.yml` runs on `[self-hosted, Linux, X64, hetzner, tachyk, tachyk-metrics-writer]`. All eleven persistent runners carry `[self-hosted, Linux, X64, hetzner, tachyk]`, but only `hetzner-4` through `hetzner-8` also carry `tachyk-metrics-writer`; the `tachyk-metrics-fw` firewall allows these five hosts to reach the metrics server. `hetzner-1`, `hetzner-2`, `hetzner-3`, `kogge-runner-2-tachyk-9`, `kogge-runner-2-tachyk-10`, and `kogge-runner-2-tachyk-11` continue to run other trusted workflows but do not have the metrics label or access to the metrics server. Restore the label only on the allowed runners when re-registering them. Ephemeral pull request runners never receive it. See [Observability](observability.md#engineering-and-ci-dashboards).

### macOS Release Exception

The `build-macos` job in `.github/workflows/release.yml` is the sole workflow job permitted to run on GitHub-hosted runners (`macos-latest`). It runs exclusively on signed release tag pushes (`v*`), never on pull requests or untrusted code, and its build outputs are signed and verified before publication.

### GitHub-Managed Dynamic Services

The redundant GitHub `CodeQL - Code Quality` dynamic workflow is disabled on `tachyk/tachyk` because `.github/workflows/codeql.yml` already runs CodeQL on tachyk-managed runners. GitHub Dependabot Updates and Dependency Graph remain GitHub-managed platform services.

The CodeQL workflow installs the pinned Rust toolchain from `rust-toolchain.toml` before analyzing Rust, because the Rust extractor needs `cargo` to load the workspace even with `build-mode: none`. Ephemeral pull request VMs do not ship Rust, and the persistent runners do not reliably put `cargo` on `PATH`. A script step uses rustup from `PATH` or from the runner user's Cargo home. If neither provides a working rustup, the step downloads rustup 1.29.4 over HTTPS, verifies its pinned SHA-256 checksum, and installs job-private Rust proxies. The CodeQL checkout does not persist credentials. After the analysis, the Rust job fails if no Rust file was extracted without error, so a broken extraction cannot pass as a successful scan.

## Ephemeral Runner Controller

The ephemeral runner controller lives in `infra/runner-controller/` and runs as a pure-Rust Cloudflare Worker compiled to WebAssembly (`tachyk-runner-controller`).

1. **Webhook ingestion (`POST /webhook`)**: Verifies `X-Hub-Signature-256` with constant-time HMAC-SHA256 against the Worker secret `WEBHOOK_SECRET`, validates that `repository.full_name` belongs to the `tachyk/` organization, and handles `workflow_job` events carrying the `tachyk-ephemeral` label.
2. **Just-in-time provisioning (`queued`)**: Requests a single-use JIT configuration from `POST /orgs/tachyk/actions/runners/generate-jitconfig` scoped to the `tachyk-ephemeral` runner group and creates a fresh Hetzner Cloud VM (`cx33` for x86_64, `cax21` for ARM64) behind the inbound-closed firewall `tachyk-runners-fw`.
3. **Immediate teardown (`completed`)**: Deletes the Hetzner VM matching `gh_job_id` as soon as the job completes. The VM also powers itself off immediately when `./run.sh --jitconfig` exits.
4. **Reaper and reconciler (2-minute cron)**: Deletes any ephemeral VM that is powered off, whose GitHub job is completed, or whose age exceeds the 2-hour maximum lifetime (`MAX_VM_LIFETIME_SECS = 7200`). Reconciles any queued `tachyk-ephemeral` jobs that were deferred while at the concurrency cap (`MAX_CONCURRENT_VMS = 20`).

## Threat Model

| Surface | Threat | Mitigation |
| --- | --- | --- |
| Public pull request code | Compromising persistent release/signing runners or stealing OIDC/Cosign credentials | Pull requests never target `[self-hosted, Linux, X64, hetzner, tachyk]`. Each PR job runs in a fresh disposable Hetzner VM with no shared disk, no private network to persistent hosts, and no secrets other than its single-use JIT token. |
| Ephemeral VM network | Lateral movement to persistent infrastructure or inbound exploitation | Dedicated Hetzner firewall (`tachyk-runners-fw`) blocks all inbound traffic; SSH is disabled; no private network is attached; no SSH keys are injected. |
| Ephemeral VM privilege escalation | Breaking out of runner user or persisting across jobs | Runner runs as unprivileged user `runner` without `sudo` and without a Docker daemon. Kernel hardening sysctls (`kptr_restrict=2`, `dmesg_restrict=1`, `yama.ptrace_scope=1`, `unprivileged_bpf_disabled=1`) are applied at boot. The VM is destroyed after one job. |
| Controller webhook endpoint | Forged `workflow_job` requests spawning VMs or exhausting quota | Constant-time HMAC-SHA256 verification on raw request body (`401` on mismatch), org prefix check (`tachyk/`), idempotency by `gh_job_id`, and a hard cap of 20 concurrent VMs. |
| Leaked controller credentials | Exposure of GitHub or Hetzner API tokens in git | Zero secrets are stored in the repository. `GITHUB_TOKEN`, `HCLOUD_TOKEN`, and `WEBHOOK_SECRET` exist only as encrypted Cloudflare Worker secrets. |
| Runaway or orphaned VMs | Unbounded cloud spend from stuck jobs or missed webhooks | Wrapper enforces a 110-minute job timeout followed by `poweroff -f`, and the 2-minute scheduled reaper deletes any VM older than 2 hours. |
