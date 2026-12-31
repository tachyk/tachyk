# CI Runners and Isolation

tachyk executes all Linux GitHub Actions workflows on self-hosted Hetzner Cloud infrastructure. Untrusted pull request code is strictly isolated from persistent release-signing hosts.

## Runner Pools

| Pool | Labels | Runner Group | Events | Host Lifecycle |
| --- | --- | --- | --- | --- |
| Persistent trusted pool: `hetzner-1`, `hetzner-2`, `hetzner-3`, `hetzner-4`, `hetzner-5`, `hetzner-6`, `hetzner-7`, `hetzner-8`, `kogge-runner-2-tachyk-9`, `kogge-runner-2-tachyk-10`, `kogge-runner-2-tachyk-11` | `[self-hosted, Linux, X64, hetzner, tachyk]` | `Default` | `push` to `main`, release tags (`v*`), scheduled jobs, maintainer `workflow_dispatch` | Long-lived hardened Linux hosts, non-root `runner` user, no sudo, no Docker daemon. `hetzner-4` through `hetzner-8` are dedicated tachyk servers; `hetzner-1` through `hetzner-3` and the three Kogge-named runners share hosts with Kogge. |
| Development metrics subset of the persistent pool: `hetzner-4` through `hetzner-8` | `[self-hosted, Linux, X64, hetzner, tachyk, tachyk-metrics-writer]` | `Default` | `.github/workflows/dev-metrics.yml` on `main` | The same dedicated hosts as in the persistent pool; no additional runners |
| Ephemeral PR pool (`eph-<job_id>-<suffix>`) | `[self-hosted, Linux, X64, hetzner, tachyk-ephemeral]` (and `ARM64` variant on `cax21`) | `tachyk-ephemeral` | `pull_request` across all tachyk repositories | Single-job disposable Hetzner VM (`cx33` or `cpx32` x86, `cax21` ARM64), powered off and deleted immediately after job completion |
| Light ephemeral PR pool (`eph-<job_id>-<suffix>`) | `[self-hosted, Linux, X64, hetzner, tachyk-ephemeral-light]` | `tachyk-ephemeral` | Lightweight `pull_request` jobs: workflow lint, dependency audit, DCO and documentation checks, cargo-vet, and Terraform manifest verification | Single-job disposable two-core Hetzner VM (`cx23` or `cpx22`, 4 GB RAM), powered off and deleted immediately after job completion |

### Development Metrics Runners

The trusted main-only workflow `.github/workflows/dev-metrics.yml` runs on `[self-hosted, Linux, X64, hetzner, tachyk, tachyk-metrics-writer]`. All eleven persistent runners carry `[self-hosted, Linux, X64, hetzner, tachyk]`, but only `hetzner-4` through `hetzner-8` also carry `tachyk-metrics-writer`; the `tachyk-metrics-fw` firewall allows these five hosts to reach the metrics server. `hetzner-1`, `hetzner-2`, `hetzner-3`, `kogge-runner-2-tachyk-9`, `kogge-runner-2-tachyk-10`, and `kogge-runner-2-tachyk-11` continue to run other trusted workflows but do not have the metrics label or access to the metrics server. Restore the label only on the allowed runners when re-registering them. Ephemeral pull request runners never receive it. See [Observability](observability.md#engineering-and-ci-dashboards).

### macOS Release Exception

The `build-macos` job in `.github/workflows/release.yml` is the sole workflow job permitted to run on GitHub-hosted runners (`macos-latest`). It runs exclusively on signed release tag pushes (`v*`), never on pull requests or untrusted code, and its build outputs are signed and verified before publication.

### GitHub-Managed Dynamic Services

The redundant GitHub `CodeQL - Code Quality` dynamic workflow is disabled on `tachyk/tachyk` because `.github/workflows/codeql.yml` already runs CodeQL on tachyk-managed runners. GitHub Dependabot Updates and Dependency Graph remain GitHub-managed platform services.

## Cargo Home Isolation

Several persistent runners can share one host and the same default Cargo home, `~/.cargo`. Before saving a cache, `Swatinem/rust-cache` removes dependency sources, downloaded crates, and Git checkouts that the finished job did not use. Restoring a cache also writes into the Cargo home. Neither operation is safe while another job on that host is compiling from the same directory.

Before setting up Rust, every Linux job that uses Rust runs [.github/actions/isolate-cargo-home](../.github/actions/isolate-cargo-home/action.yml). The CodeQL workflow runs it for Rust analysis. The action creates a private directory (mode `0700`) at `$RUNNER_TEMP/tachyk-cargo-home` and sets `CARGO_HOME` to it. Each runner has its own temporary directory and executes one job at a time, so concurrent jobs do not share downloaded dependencies. The cache action also removes Rustup itself when Rustup is installed in the shared Cargo bin directory, which makes the shared `cargo` and `rustc` proxies unusable. Each job therefore receives an independent copy of Rustup and its proxies in a private directory outside `CARGO_HOME`. If Rustup is unavailable on the host, the action downloads Rustup 1.29.4 for Linux x86_64 or ARM64 over HTTPS and verifies its pinned SHA-256 checksum before using it as a private executable. A checksum mismatch, failed download, or unsupported architecture stops the job without exporting the private environment. The action does not modify shell profiles. These private proxies and `CARGO_HOME/bin` are added to `PATH`; the action does not add the shared Cargo bin directory.

The action removes any directory left by the previous job on that runner, including after cancellation. It does not delete the directory at the end of the job's normal steps, because the cache action still needs it in its post-job step. The stable path keeps cache keys stable for later jobs on the same runner. Because rust-cache includes `CARGO_HOME` in its cache key, runners with different temporary directories use separate caches. The new directory does not copy configuration or credentials from the host's Cargo home.

The checkout action removes ignored build output, including `target/`, at the beginning of each job. Build artifacts remain in the job's workspace so existing artifact paths continue to work. The macOS release job is unchanged. `cargo test --locked -p xtask --test cargo_home_isolation` checks that every Linux Rust job uses this isolation and tests the action itself.

The covered workflows are `ci.yml`, `cflite.yml`, `codeql.yml`,
`conformance-history.yml`, `container.yml`, `defensive-security.yml`,
`dev-metrics.yml`, `helm-matrix.yml`, `release.yml`,
`rekor-monitor.yml`, `security-gates.yml`,
`reproducible-build.yml`,
`terraform-module-sync.yml`, and `upstream-cve-check.yml`. New Linux Rust
jobs must run the isolation action after checkout and before any Rust setup,
cache restoration, or Cargo command.

`Swatinem/rust-cache` includes the job identifier in its cache key, unless the
job defines a dedicated `shared-key`; the fuzzing jobs also restrict their
caches to the `fuzz` workspace. Restored data and all subsequent cache pruning
stay inside the current job's private directories and workspace. No workflow
deletes the host's shared Cargo or Rustup home. The CodeQL Rust job starts with
the private compiler and command proxies provided by the isolation action.

The reproducible-build jobs check out the repository into subdirectories and
load the same action from those directories. Release and reproducible builds
remap the private Cargo home to `/cargo`, so dependency paths are removed from
the resulting binaries.

### Rustup Home Isolation

The same action creates a private `RUSTUP_HOME` (mode `0700`) at
`$RUNNER_TEMP/tachyk-rustup-home`. It copies the complete compiler toolchain
pinned in `rust-toolchain.toml` and, for fuzzing jobs, the pinned nightly
toolchain from the host. These are independent copies, not hard links or
symbolic links. Incomplete toolchains and the floating `stable` and `nightly`
channels are not copied. If a required toolchain cannot be copied, Rustup
installs it into the private directory. Every later Rustup installation,
component change, and default-toolchain change affects only that job.

All Linux Rust setup steps install the compiler pinned in `rust-toolchain.toml`
or the pinned fuzzing nightly. The dependency audit and fuzzing jobs use these
same pinned compilers. The previous job's private Rustup home is removed when
the runner starts its next isolated job. macOS release builds keep their
existing setup.

The CodeQL workflow installs the pinned Rust toolchain from `rust-toolchain.toml` before analyzing Rust, because the Rust extractor needs `cargo` to load the workspace even with `build-mode: none`. Ephemeral pull request VMs do not ship Rust, and the persistent runners do not reliably put `cargo` on `PATH`. A script step uses rustup from `PATH` or from the runner user's Cargo home. If neither provides a working rustup, the step downloads rustup 1.29.4 over HTTPS, verifies its pinned SHA-256 checksum, and installs job-private Rust proxies. The CodeQL checkout does not persist credentials. After the analysis, the Rust job fails if no Rust file was extracted without error, so a broken extraction cannot pass as a successful scan.

## Test Server Ports

The API contract and cluster posture jobs in `defensive-security` start their loopback servers with `scripts/ci-start-test-server.sh`. The script selects available ports for the native and HTTP listeners and verifies through `/proc` that the job's own server process owns both listeners before running tests. If a port is taken during startup, it stops only its own process and retries. It fails if no server becomes ready. This prevents concurrent jobs on the same host from connecting to another job's server, while preserving each job's authentication settings. Run `cargo test --locked -p xtask --test cargo_home_isolation defensive_servers_use_verified_job_specific_ports` to test this behavior. The regression checks run from Rust and do not require Python on the runner.

`scripts/test-server-ports.sh` is the shared port allocator for these CI jobs and the failure-domain end-to-end tests in `crates/tachyk-cli/tests/failure_domain_e2e.rs`. It selects distinct available ports from 20000 through 29999, below the default Linux ephemeral port range and the Kubernetes NodePort range. The failure-domain tests hold the selected listeners until every address is chosen and fail if no available ports can be reserved. If another process takes a port before the failure-domain cluster starts, the test stops its own servers and retries with fresh ports, for up to ten attempts.

The Raft transport tests in `crates/tachyk-cli/tests/raft_plaintext_default.rs` start their servers with port 0, so each server binds and retains an address chosen by the operating system. The mTLS cluster test in `crates/tachyk-cli/tests/raft_mtls_cli.rs` does the same for API listeners and uses the shared port allocator for Raft listeners, whose addresses must be known before startup. That cluster test retries only when startup fails because an address is already in use, for up to ten attempts.

The Kubernetes API authentication tests in `crates/tachyk-cli/tests/k8s_http_auth_hardening.rs` and the doctor hardening tests in `crates/tachyk-cli/tests/doctor_hardening_e2e.rs` start `tachyk serve` with port 0 for both the native and Kubernetes API listeners. They read the bound Kubernetes API port from their own server output.

## Ephemeral Runner Controller

The ephemeral runner controller lives in `infra/runner-controller/` and runs as a pure-Rust Cloudflare Worker compiled to WebAssembly (`tachyk-runner-controller`).

1. **Webhook ingestion (`POST /webhook`)**: Verifies `X-Hub-Signature-256` with constant-time HMAC-SHA256 against the Worker secret `WEBHOOK_SECRET`, validates that `repository.full_name` belongs to the `tachyk/` organization, and handles `workflow_job` events carrying the `tachyk-ephemeral` or `tachyk-ephemeral-light` label.
2. **Just-in-time provisioning (`queued`)**: Requests a single-use JIT configuration from `POST /orgs/tachyk/actions/runners/generate-jitconfig` scoped to the `tachyk-ephemeral` runner group and creates a fresh Hetzner Cloud VM (`cx33` for x86_64, `cax21` for ARM64) behind the inbound-closed firewall `tachyk-runners-fw`.
3. **Immediate teardown (`completed`)**: Deletes the Hetzner VM whose name equals the completed job's `runner_name`, and only if that server passes the deletion guard. The VM also powers itself off immediately when `./run.sh --jitconfig` exits.
4. **Reaper and reconciler (2-minute cron)**: Deletes any ephemeral VM that is powered off or whose age exceeds the 2-hour maximum lifetime (`MAX_VM_LIFETIME_SECS = 7200`). Reconciles queued `tachyk-ephemeral` jobs that were deferred while at the concurrency cap (`MAX_CONCURRENT_VMS = 38`). It pages through every queued and in-progress run and every job page, then starts the oldest queued jobs first, so older jobs are not starved by the newest page.

## Threat Model

| Surface | Threat | Mitigation |
| --- | --- | --- |
| Public pull request code | Compromising persistent release/signing runners or stealing OIDC/Cosign credentials | Pull requests never target `[self-hosted, Linux, X64, hetzner, tachyk]`. Each PR job runs in a fresh disposable Hetzner VM with no shared disk, no private network to persistent hosts, and no secrets other than its single-use JIT token. |
| Ephemeral VM network | Lateral movement to persistent infrastructure or inbound exploitation | Dedicated Hetzner firewall (`tachyk-runners-fw`) blocks all inbound traffic; SSH is disabled; no private network is attached; only the public key `tachyk-ephemeral-nologin` (id 134579073) is injected, and its private key was discarded; SSH password authentication and root login are disabled. |
| Ephemeral VM privilege escalation | Breaking out of runner user or persisting across jobs | Runner runs as unprivileged user `runner` without `sudo` and without a Docker daemon. Kernel hardening sysctls (`kptr_restrict=2`, `dmesg_restrict=1`, `yama.ptrace_scope=1`, `unprivileged_bpf_disabled=1`) are applied at boot. The VM is destroyed after one job. |
| Controller webhook endpoint | Forged `workflow_job` requests spawning VMs or exhausting quota | Constant-time HMAC-SHA256 verification on raw request body (`401` on mismatch), org prefix check (`tachyk/`), idempotency by `gh_job_id`, and a cap of 38 concurrent ephemeral VMs and a shared-core budget check. |
| Leaked controller credentials | Exposure of GitHub or Hetzner API tokens in git | Zero secrets are stored in the repository. `GITHUB_TOKEN`, `HCLOUD_TOKEN`, and `WEBHOOK_SECRET` exist only as encrypted Cloudflare Worker secrets. |
| Runaway or orphaned VMs | Unbounded cloud spend from stuck jobs or missed webhooks | Wrapper enforces a 110-minute job timeout followed by `poweroff -f`, and the 2-minute scheduled reaper deletes any VM older than 2 hours. |
| Shared Cargo home on persistent hosts | One job deleting or overwriting dependency sources while another job builds | Every Linux Rust job uses a fresh private `CARGO_HOME` under its runner's temporary directory; cache restoration and pruning affect only that directory. |
| Shared Rustup home on persistent hosts | One job changing or removing a compiler or changing the default compiler used by another job | Every Linux Rust job uses a private `RUSTUP_HOME` and pinned compilers; only complete pinned toolchains are copied into it. |
| Shared Rustup proxies on persistent hosts | Cache cleanup deleting Rustup or concurrent Rustup installations making `cargo` and `rustc` unavailable | Every Linux Rust job uses private Rustup, Cargo, and compiler proxies that cache restoration and cleanup do not modify. |
| Shared loopback ports on persistent hosts | One test job sending requests to another job's server | Each defensive CI job selects its own ports and verifies listener ownership before testing. |

## Conformance workflows

- `.github/workflows/conformance-history.yml` runs nightly (02:17 UTC) on `main`, on release tags (`v*`), and on manual dispatch on the persistent trusted pool (`[self-hosted, Linux, X64, hetzner, tachyk]`). It reads `HCLOUD_TOKEN` exclusively from the `conformance` GitHub Environment (restricted to branch `main` and tags `v*`), sweeps stale `tachyk-conformance=nightly-*` resources older than 6 hours before provisioning, and always deletes its cluster in an `if: always()` cleanup step.
- `.github/workflows/conformance-pr.yml` runs on `pull_request` changes under `crates/tachyk-agent`, `crates/tachyk-net`, `crates/tachyk-compat`, `crates/tachyk-cli`, and `crates/tachyk-security` on the ephemeral PR pool (`[self-hosted, Linux, X64, hetzner, tachyk-ephemeral]`) with `contents: read` and no cloud credentials. Because ephemeral PR VMs intentionally disable `root`, `sudo`, and `crun`, the PR job runs the live `tachyk serve` API suite and focused `tachyk-compat`, `tachyk-agent`, and `tachyk-net` conformance tests rather than a rootful `hydrophone` cluster.

## Controller credentials and deletion guard

The controller deletes a Hetzner server only when all of the following are true:

- the server name starts with `eph-`;
- the server name does not start with `hetzner-`;
- the label `managed_by` is `tachyk-runner-controller`;
- the label `role` is `tachyk-ephemeral-runner`;
- the server ID is not one of the protected IDs `42307980`, `183209323`, `183885362`, `183885369`, `183892402`, `183892411`, `183892414`, or `183893356` (`tachyk-metrics`). The controller also refuses deletion when the server is named `tachyk-metrics`, or when it carries `permanent=true` or `role=tachyk-metrics`. It never deletes or modifies firewall `tachyk-metrics-fw` (`12541856`), and it refuses to attach that firewall to an ephemeral VM.

Unit tests cover the allow path and each deny path.

GitHub authentication prefers a dedicated GitHub App owned by the tachyk organization. When `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, and `GITHUB_APP_PRIVATE_KEY` are configured as Worker secrets, the controller signs a short-lived RS256 JWT and exchanges it for an installation access token. The App needs organization self-hosted runners read/write, repository metadata read, and actions read. Until that App exists, the controller keeps using the existing `GITHUB_TOKEN` secret.

The Hetzner API token is project-scoped. The project that holds the ephemeral runners also holds protected servers, so a leaked token could delete servers outside the controller's own guard. A separate Hetzner Cloud project used only for ephemeral runners, with its own token, removes that residual risk. Creating a project requires the Hetzner Console.

The `tachyk-ephemeral` runner group is limited to `tachyk`, `terraform-null-tachyk`, `tachyk-com`, `tachyk-enterprise`, `tachyk-crm`, and `tavrend-site`. The Default runner group still allows public repositories, because trusted `main` and release jobs of the public repositories run there. GitHub runner-group workflow restrictions require an exact existing ref, so they cannot allow future `v*` release tags. Pull request jobs stay off the persistent runners because those workflows select the `tachyk-ephemeral` label, not because the Default group rejects pull request events.

The `tachyk-ephemeral` runner group also includes `tachyk-enterprise`, `tachyk-crm`, and `tavrend-site`. Their `pull_request` jobs use the `tachyk-ephemeral` label, so persistent runners do not run those pull request jobs.

The controller deletes only ephemeral runner VMs it created itself: names starting with `eph-`, labeled `managed_by=tachyk-runner-controller` and `role=tachyk-ephemeral-runner`. It never deletes servers named `hetzner-*`, `tachyk-*`, or `gb*`, including `42307980`, `183209323`, and `183893356`. It never deletes or modifies firewalls `12541428` (`tachyk-runners-fw`) or `12541856` (`tachyk-metrics-fw`). New ephemeral VMs are created with `tachyk-runners-fw` attached; that association does not change the firewall rules.

GitHub list requests use conditional requests (`If-None-Match`) and back off on secondary rate limits (HTTP 403 or 429), honoring `Retry-After` when present.

New ephemeral VMs are created with IPv4 only, so each uses one primary IP. The binding limit is now shared cores, not primary IPs. The shared-core limit was raised to 240 on 2026-12-31 (previously 120). Standard x86 jobs use `cx33` with 4 shared cores. Light jobs use `cx23` with 2 shared cores, so two light jobs fit into the cores previously used by one light job. If Hetzner explicitly reports that the preferred server type is unavailable (`resource_unavailable`), the controller tries the equivalent `cpx32` or `cpx22` type, which has the same core count and costs more per hour. No retry occurs after a resource-limit error or an ambiguous failure.

Light runners register only `tachyk-ephemeral-light`, and standard runners register only `tachyk-ephemeral`, so a heavy job cannot land on a two-core VM. Both kinds of runner belong to the ephemeral runner group, and neither registers the persistent `tachyk` label. Each VM executes one job and is never reused. The VM cap is 38, leaving room below the primary IP limit of 60. Before each create, the controller lists every server in the project, sums shared cores, and checks whether the requested VM fits within 240 shared cores. If fewer than four cores remain but two are free, the reconciler can start a later light job. If Hetzner still returns a resource-limit error, the controller stops that reconcile pass and does not retry the remaining queued jobs in a tight loop. Those jobs stay queued until a later cron pass after capacity is freed.

Every ephemeral server creation passes `ssh_keys` with the id from the Worker variable `HETZNER_NOLOGIN_SSH_KEY_ID`. This prevents Hetzner from generating a root password and sending it by email. The controller refuses to start if this variable is missing or names a protected personal or host key. The key is labeled `managed_by=tachyk-runner-controller`. Cloud-init sets `ssh_pwauth: false` and `disable_root: true`, writes an SSH daemon configuration that disables password authentication and root login, locks the root account, and disables the SSH service. The controller logs only whether the creation response returned a null `root_password`.

Deploy a controller that supports a new runner label before merging workflows that use that label.

A JIT runner is not bound to the job named in its VM label. If that labeled job is still queued and the registered runner is busy, the runner is executing a different job. The reconciler then treats the labeled job as uncovered and may create another ephemeral VM for it, oldest queued job first, while capacity remains, and no more than two VMs labeled for the same queued job are kept at one time. An idle online runner still covers its labeled job. A runner that is offline or missing for more than 10 minutes is reaped only when the VM is a controller-managed ephemeral runner.

The webhook creates a VM immediately only when no older workflow run is queued. Otherwise the new job remains queued and the two-minute reconciler starts jobs oldest first. Before creating a VM, the controller recounts ephemeral VMs from a fresh list of all project servers as well as checking the shared-core budget. Simultaneous requests can still briefly exceed the VM cap; Hetzner enforces the project shared-core limit, and a limit error leaves the job queued.

The reconciler queries GitHub for each existing controller-managed ephemeral runner by name, so old offline runner registrations do not hide active runners.

Build and deploy from `infra/runner-controller/`:

```sh
cargo build --target wasm32-unknown-unknown --release
wasm-bindgen --target bundler --out-dir build/worker --out-name index target/wasm32-unknown-unknown/release/tachyk_runner_controller.wasm
npx wrangler deploy
```

The output name must be `index`, because `build/worker/shim.mjs` imports `index_bg.wasm`. Deploy from the merged `main` commit and tag the deployment with that commit using `--tag`.
