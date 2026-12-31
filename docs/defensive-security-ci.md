# Defensive Security CI

In builds from the current source, `--k8s-http` requires mutual TLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`) and authentication (`--rbac` or OIDC). The local test server shown on this page uses `--insecure-cleartext-http`, which is only for isolated tests. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

The workflow [`.github/workflows/defensive-security.yml`](../.github/workflows/defensive-security.yml) runs a defensive security suite on every pull request and every push to `main` that changes product files: `crates/`, `xtask/`, `fuzz/`, `.clusterfuzzlite/`, `appliance/`, `templates/`, `scripts/`, `Cargo.toml`, `Cargo.lock`, `deny.toml`, `Dockerfile`, `.dockerignore`, `install.sh`, the `ci`, `cflite`, and `defensive-security` workflows, the `isolate-cargo-home` action, and the hash-locked Schemathesis requirements file `.github/workflows/schemathesis-requirements.txt`. Documentation-only changes, including Markdown changes under those directories, do not trigger the pull request run. A daily schedule (02:23 UTC) reruns the suite so newly published RustSec advisories are caught without a code change.

The repository's Linux CI workflows run on self-hosted Hetzner runners: trusted jobs use the persistent pool, and pull request jobs use disposable per-job VMs. The only GitHub-hosted job is the macOS release build. See [CI/CD Runner Isolation](../SECURITY.md#cicd-runner-isolation).

The API contract and cluster posture jobs each allocate their own local server ports; see [Test Server Ports](ci-runners.md#test-server-ports). Every job in this workflow uses a fresh private Cargo home under `$RUNNER_TEMP`, so concurrent workflows cannot remove its dependencies while saving or restoring caches. See [Cargo Home Isolation](ci-runners.md#cargo-home-isolation). Every job also uses a private Rustup home and private Rustup proxies, so Cargo remains available for both building and running fuzz targets. The fuzz lockfile audits use the pinned project compiler, and fuzzing uses `nightly-2026-12-25`.

The suite is defensive only: API contract and authentication checks, hardening regression tests, and Kubernetes posture scans. Every job fails closed when a tool cannot run, a report is missing, or a check finds a regression.

| Job | What it checks | Fails when |
| --- | --- | --- |
| Hardening regression tests (RBAC, NetworkPolicy, Seccomp, Landlock, mTLS) | `security_and_compat_hardening`, `mtls_rotation`, `api_hardening`, `workload_isolation`, `cni_conformance` (including NetworkPolicy default-deny), and `conformance_suite` (including RBAC 401/403) | Any test fails, or the runner kernel lacks Seccomp-BPF or Landlock (`TACHYK_REQUIRE_SANDBOX=1` turns the otherwise silent skip into a failure) |
| API contract and auth fuzzing (Schemathesis) | Starts `tachyk serve --rbac --k8s-token ci-admin-token=admin`; `cargo xtask api-auth-check` sends every operation in the served OpenAPI v2 document without credentials and with an invalid bearer token, then with the admin token; Schemathesis 4.36.5 fuzzes the same document with the admin token (fixed seed, 10 examples per operation, 5 minute budget); the auth gate runs again afterwards | Any documented operation accepts a request without valid credentials (anything other than 401 or 403), rejects the admin token, returns a 5xx response, or the server stops responding |
| Cluster posture (Kubescape, kube-bench) | Starts a local single-node `tachyk serve` Kubernetes API, scans it with Kubescape 4.0.23 (NSA and MITRE frameworks), and runs kube-bench 0.17.0 (CIS Kubernetes Benchmark, `cis-1.24`) | Kubescape cannot collect cluster resources, evaluates no controls, or reports a failed high or critical control; kube-bench fails to run or writes an empty report |

Notes:

- ClusterFuzzLite ([`.github/workflows/cflite.yml`](../.github/workflows/cflite.yml)) builds and runs all three fuzz targets for 60 seconds each with AddressSanitizer on every push to `main`, daily, and on pull requests that change `fuzz/`, `.clusterfuzzlite/`, or that workflow.
- The required [`.github/workflows/security-gates.yml`](../.github/workflows/security-gates.yml) runs `cargo audit --deny warnings` and `cargo deny --locked check advisories licenses bans sources` for the workspace and `fuzz/` once per pull request, on `main`, and every six hours. It blocks known vulnerabilities, warnings, disallowed licenses, and disallowed dependency sources.
- Dependabot uses a 7-day cooldown for version updates, or 14 days for major versions where supported. Dependabot ignores flate2 1.2.0 and later for the root workspace and fuzz/, and [deny.toml](../deny.toml) bans sirocco and adler32furious pending a supply-chain review. See [Security Policy](../SECURITY.md#release-protection-egress-controls-and-supply-chain).
- CodeQL skips pull requests that change only Markdown, `docs/`, or `assets/`. It still runs on `main` and weekly.
- The Kubescape CLI does not send the bearer token from a kubeconfig, so the posture scan runs against a local API without bearer-token enforcement. Authentication enforcement is covered by the API contract and auth fuzzing job.
- On a fresh single-node API, Kubescape reports the medium control "Cluster internal networking" as failed because the default namespaces have no NetworkPolicy. Medium and low findings are printed in the job log and uploaded with the report, but only high and critical failures fail the gate.
- kube-bench audits kubeadm-style node files, processes, and kubelet configuration that a tachyk control plane does not ship, so most of its checks report FAIL or WARN on a CI runner. The job records the PASS/FAIL/WARN totals and uploads the JSON report for review; it fails only when kube-bench cannot run or produces no results. For a distribution-aware assessment, run `tachyk doctor --profile hardening` on the control-plane host; it checks tachyk controls directly and maps them to CIS Kubernetes Benchmark v2.0 control IDs (see [Diagnostics](diagnostics.md#hardening-profile)).
- Scanner and tool downloads are pinned by version and SHA-256 checksum.
- Schemathesis 4.36.5 and all of its transitive dependencies are installed from [`.github/workflows/schemathesis-requirements.txt`](../.github/workflows/schemathesis-requirements.txt) with `pip install --require-hashes`, so every downloaded distribution is verified against a pinned SHA-256 hash.

## Release and Semgrep workflow integrity

Every checkout in [release.yml](../.github/workflows/release.yml) sets `persist-credentials: false`. Release publishing uses the step-scoped `GH_TOKEN` and does not push with the checkout credentials.

The publish-macos and publish-packages jobs read the exact Rust version from [`rust-toolchain.toml`](../rust-toolchain.toml), install that version with `rustup`, and select it with `RUSTUP_TOOLCHAIN` for subsequent steps without changing the runner's default toolchain. Like the CodeQL workflow, these jobs use rustup from `PATH` or the runner's Cargo home, and otherwise download rustup 1.29.4 over HTTPS and verify its pinned SHA-256 checksum before using private proxies. A missing or unpinned version, or a failed installation, stops the job.

The publishing jobs reference the repository's Cosign and GitHub CLI installation actions with `uses: $/.github/actions/<name>`. GitHub loads these actions from the exact commit of the running workflow, independently of the state of the workspace. This syntax requires GitHub Actions runner 2.336.0 or newer. Because actionlint 1.7.12 does not yet parse this syntax, [scripts/actionlint-workflows.sh](../scripts/actionlint-workflows.sh) verifies that each referenced action exists and passes an equivalent local reference to actionlint, preserving its checks of action inputs. The wrapper is a Bash script, so the workflow lint job does not need Python. Other workflows are passed to actionlint unchanged.

The required [security gates workflow](../.github/workflows/security-gates.yml) runs Semgrep 1.158.0 from the official `docker.io/semgrep/semgrep` container image (non-root variant), pinned by digest in [`.github/semgrep-image/Dockerfile`](../.github/semgrep-image/Dockerfile). [`scripts/run-semgrep-image.sh`](../scripts/run-semgrep-image.sh) downloads checksum-pinned `crane` and PRoot, exports the image filesystem, and runs Semgrep from that filesystem through PRoot, because the runners have no Docker daemon and the ephemeral runners do not permit unprivileged user namespaces. The job stops if the image reference is not pinned by digest or a checksum does not match.

Run the regression tests for these workflows with:

```sh
cargo test --locked -p xtask --test workflow_supply_chain
```

## Running the suite locally

```sh
cargo audit
cargo deny check advisories licenses bans sources

(cd fuzz && cargo +nightly fuzz run parse_k8s_yaml -- -max_total_time=30)

TACHYK_REQUIRE_SANDBOX=1 cargo test --locked -p tachyk-agent --test workload_isolation

cargo build --locked -p tachyk-cli -p xtask
./target/debug/tachyk serve --insecure-cleartext-http --k8s-http 127.0.0.1:6443 --rbac --k8s-token ci-admin-token=admin &
cargo xtask api-auth-check --base-url http://127.0.0.1:6443 --token ci-admin-token
schemathesis run http://127.0.0.1:6443/openapi/v2 -H "Authorization: Bearer ci-admin-token" \
  --checks not_a_server_error --seed 1

kubescape scan framework nsa --kubeconfig ./kubeconfig --format json --output kubescape-nsa.json
cargo xtask scan-report kubescape kubescape-nsa.json
```

## Upstream CVE coverage

[`.github/workflows/upstream-cve-check.yml`](../.github/workflows/upstream-cve-check.yml) runs `cargo xtask upstream-cve-check --offline` on pull requests that change the coverage files, `xtask/`, crate tests, the Helm compatibility matrix, or that workflow, and on pushes to `main` that change the coverage files, `xtask/`, the Helm compatibility matrix, or that workflow. The offline job also runs daily at 04:15 UTC. The online check runs daily, on manual dispatch, and on the same pushes to `main`, followed by a verified Trivy configuration scan. Pull requests run that Trivy scan in a separate job.

Each job in this workflow loads the Cargo home isolation action, and the Trivy jobs load the Cosign installation action, with `uses: $/.github/actions/<name>`. All three jobs then install the exact Rust version from `rust-toolchain.toml` with the minimal profile, using the same rustup setup as CodeQL.

The [Scorecard workflow](../.github/workflows/scorecard.yml) serializes runs for the same ref and does not cancel an active run, so its SARIF upload can finish.

```sh
cargo xtask upstream-cve-check --offline
cargo xtask upstream-cve-check
cargo test --locked -p tachyk-compat --test k8s_cve_protected
```

Both modes fail if any non-Kubernetes advisory under `security/cve-coverage/` lacks a recorded per-advisory `assessment`. Record the assessment in the same change that adds the advisory. If the gate reports a new advisory, review whether it affects tachyk, add its entry, and add or name a regression test when the entry is protected or fixed. See [Kubernetes and Upstream CVE Coverage](../SECURITY.md#kubernetes-and-upstream-cve-coverage) for the full rules.

## Workflow credential and dependency protections

The CI, release, reproducible-build, and Terraform sync workflows set `persist-credentials: false` for every checkout, so later steps do not find the GitHub token stored in the local Git configuration. The required Semgrep gate runs Semgrep from the official container image pinned by digest in [`.github/semgrep-image/Dockerfile`](../.github/semgrep-image/Dockerfile). Release scripts receive build matrix values through environment variables. `cargo test -p xtask --test workflow_hardening --locked` checks these protections.

## Static analysis exception for default HTTPS probes

The blocking Semgrep rule [`.semgrep/blocking/tls-verification.yaml`](../.semgrep/blocking/tls-verification.yaml) rejects disabled TLS certificate and host name verification in production code. Its only production exception is certificate verification in the function `kubelet_compatible_unverified_https_probe_client`, which implements the kubelet-compatible default for HTTPS probes and HTTP lifecycle hooks that do not opt in to verification. Opt-in verification, any other function, and disabling host name verification remain subject to the rule. See [Container Probes and HTTPS Certificate Verification](probes.md).
