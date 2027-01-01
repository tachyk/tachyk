# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.5.x   | yes       |
| <= 0.4.x | no       |

## Reporting

Email security@tachyk.dev with a description and a reproducer. Please do not
open a public issue. We acknowledge within 3 working days and aim to ship a
fix within 30 days for confirmed issues. Reporters are credited in the
advisory unless they ask otherwise.

## Scope

API server authentication and RBAC, mTLS (TLS 1.3 via `aws-lc-rs`), admission
webhooks and in-process CEL policy enforcement, Raft peer transport, WAL and
snapshot integrity, node agent isolation (namespaces, cgroups, OCI runtime),
the read-only `tachyk OS` UKI/`composefs` appliance pipeline, and the
installer.

## Security Architecture

- **Transport and identity**: mTLS TLS 1.3 via `rustls` + `aws-lc-rs` with built-in CA and certificate issuance (`tachyk cert`), Bearer token authentication (`--k8s-token-file` or `TACHYK_K8S_TOKENS`), mTLS client CN extraction, and optional `X-Remote-User` proxy identity.
- **Authorization and audit**: Lock-free in-memory Kubernetes RBAC (`--rbac`) returning standard `401 Unauthorized` and `403 Forbidden` Status responses, paired with a non-blocking JSONL audit logger (`--audit-log`).
- **Linux kernel hardening**: Landlock (ABI v1–v6+ filesystem, TCP network, and IPC scoping), Seccomp-BPF (blocking `ptrace`, `bpf`, `init_module`, `kexec`, and `io_uring_*`), `PR_SET_MDWE`, `openat2` `RESOLVE_BENEATH` volume resolution, masked `/proc` paths, KSPP-aligned sysctls (`--apply-kernel-sysctls`), `--strict-kernel` startup gate, and `io_uring` disabled by default. The optional nftables host firewall (`tachyk serve --host-firewall`) restricts cluster-internal ports to cluster peers. See [docs/kernel-security.md](docs/kernel-security.md).
- **Admission control**: `ValidatingWebhookConfiguration` and `MutatingWebhookConfiguration` HTTP hooks (RFC 6902 JSON Patch) plus in-process Rust CEL `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`). Admission requests carry the authenticated or impersonated caller in `request.userInfo`; a request without a resolved caller is reported as `system:anonymous`. Impersonation requires an authenticated caller that is allowed to impersonate. Impersonating a UID requires `impersonate` permission on `uids`, and impersonating extra attributes requires it on `userextras/<key>`, both in the `authentication.k8s.io` API group.
- **Raft peer transport**: multi-member clusters refuse plaintext peer RPCs and require mutual TLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`). `--insecure-raft-plaintext` is an explicit opt-in for isolated networks and is reported by `tachyk doctor`.
- **Immutable appliance posture**: `tachyk OS` (`appliance/README.md`) packages `tachyk` and `crun` into a signed UEFI Unified Kernel Image backed by read-only `EROFS` + `composefs` + `fs-verity` with zero shell, zero SSH, a monolithic hardened Linux 6.12+ kernel (`lockdown=confidentiality`, Landlock, `BPF_LSM`), and TPM 2.0 PCR 7/11 measurement manifests.

## CI/CD Runner Isolation

Light pull request jobs use the label `[self-hosted, Linux, X64, hetzner, tachyk-ephemeral-light]` on two-core disposable VMs in the same ephemeral runner group. These VMs follow the same isolation, hardening, and single-use rules as the standard `tachyk-ephemeral` VMs.


Pull-request workflows (`pull_request` / `pull_request_target`) in the tachyk repositories run on disposable per-job Hetzner VMs labeled `tachyk-ephemeral`, so untrusted code does not execute on persistent build infrastructure. Trusted `push` builds on protected `main`, signed `v*` release tags (`release.yml`), and scheduled or maintainer-dispatched checks run on the persistent self-hosted Linux runner pool. The private repositories `tachyk-enterprise`, `tachyk-crm`, and `tavrend-site` also run `pull_request` jobs on those ephemeral VMs. See [CI Runner Isolation](#ci-runner-isolation).

## Secure Product Defaults

In builds from the current source, `tachyk serve` enforces Pod Security `restricted` outside system namespaces, defaults pods to Seccomp `RuntimeDefault` and, where supported, `hostUsers: false`, and enables a rotating audit log. See [Secure Product Defaults](docs/security/secure-defaults.md) for details and migration options.

## Kubernetes API and Cells Defaults

In builds from the current source, `tachyk serve --k8s-http` requires TLS and authentication through RBAC or OIDC. The server ignores `X-Remote-User` and `X-Remote-Group` headers unless `--k8s-trust-proxy-headers` is set together with a TLS client CA for the authenticating reverse proxy. `--insecure-cleartext-http` disables the default requirement and is only for isolated local development and automated tests. See [Security and Kubernetes Compatibility](docs/security-and-compat.md#kubernetes-api-defaults).

Every Cell API server requires authentication and enforces RBAC. Cells with TLS require mutual TLS. Pods mirrored from a Cell to the host cluster must meet the restricted Pod Security Standards. See [Cells](docs/cells.md#security-defaults).

## Verifying Release Signatures

Every release tarball, `SHA256SUMS`, `SHA256SUMS-darwin`, the SPDX SBOM (`tachyk-<tag>-sbom.spdx.json`), the CycloneDX SBOM, and the SLSA provenance file (`tachyk-<version>.intoto.jsonl`) is signed with Sigstore Cosign using keyless GitHub Actions OIDC. Each file ships with a `<file>.sigstore.json` bundle. Tarballs and checksum files also carry GitHub SLSA build provenance attestations.

The releases `v0.1.0`, `v0.2.1`, and `v0.3.0` receive their missing Cosign bundles and their `.intoto.jsonl` provenance file after publication from `.github/workflows/sign-existing-releases.yml`. Bundles added this way verify with `--certificate-identity='https://github.com/tachyk/tachyk/.github/workflows/sign-existing-releases.yml@refs/heads/main'` instead of the `release.yml` identity.

Verify the Cosign signature (replace `<tag>`, for example `v0.3.0`):

```sh
cosign verify-blob --bundle tachyk-<tag>-linux-x86_64.tar.gz.sigstore.json --certificate-identity-regexp='https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/.*' --certificate-oidc-issuer='https://token.actions.githubusercontent.com' tachyk-<tag>-linux-x86_64.tar.gz
```

Verify the SLSA build provenance:

```sh
gh attestation verify tachyk-<tag>-linux-x86_64.tar.gz --repo tachyk/tachyk
```

Verify checksums (run `cosign verify-blob` on `SHA256SUMS` first so the checksum list itself is trusted):

```sh
sha256sum -c SHA256SUMS
```

You can also verify any release artifact in pure Rust with `tachyk verify` (no `cosign` binary required):

```sh
tachyk verify tachyk-<tag>-linux-x86_64.tar.gz --checksums SHA256SUMS --provenance tachyk-<version>.intoto.jsonl
```

Node agents also enforce Cosign v3 Sigstore bundle v0.3 verification over OCI 1.1 Referrers by default for `ghcr.io/tachyk/*` container images (breaking default for v0.6.0; see [Image signature policy](docs/image-signature-policy.md)).

Both `install.sh` (Cosign enabled by default on `main` and later releases built from it, pinned to the exact release tag and workflow identity; the published `v0.5.1` installer requires `--verify-cosign`) and `tachyk upgrade apply` refuse unsigned, tampered, or wrong-identity artifacts by default. A scheduled Rekor transparency monitor (`.github/workflows/rekor-monitor.yml`, running `cargo xtask rekor-monitor` on the persistent self-hosted Hetzner runners) audits published release artifacts against the public Rekor transparency log every 6 hours, searches Rekor by the tachyk signing identity for entries that do not match a published tag, and publishes the monitor report with the workflow run. See [Rekor Transparency Monitor](docs/security/rekor-monitor.md) for the checks, report format, and limitations.

A release artifact that fails any of these checks did not come from the official tachyk release pipeline. Do not run it, and report it as described in this file.

### macOS code signature

When Apple signing is configured for a release, the macOS `tachyk` binary is signed with a Developer ID certificate using the hardened runtime and notarized by Apple. After extracting a darwin tarball, check it with:

```sh
codesign --verify --deep --strict --verbose=2 tachyk
spctl --assess --type execute --verbose tachyk
```

The `spctl` output should report `accepted` with `source=Notarized Developer ID`.

## Security gates in CI

Every pull request and push to `main` runs a non-path-filtered security gate workflow (`.github/workflows/security-gates.yml`) whose jobs are required status checks on `main`:

- **Workflow security linting (`zizmor` and `actionlint`)**: Pinned `zizmor` (`--persona=auditor`, online audits enabled, SARIF uploaded to GitHub Code Scanning) and `actionlint` validate all `.github/workflows/*.yml` files. The compatibility wrapper `scripts/actionlint-workflows.sh` lets actionlint check GitHub self-repository action references without skipping validation. Persistent self-hosted runners run only trusted jobs. Any persistent self-hosted runner reachable from `pull_request` or `pull_request_target` fails the gate, as does any GitHub-hosted runner other than the macOS release build.
- **Custom Semgrep rules (`.semgrep/`)**: In-repo rules tested with `semgrep --test` block disabled TLS verification, dynamic `innerHTML` in shipped HTML/JS, default `auth: None` / optional mTLS on API listeners, implicit `trust_remote_user` header trust, and secret/token logging. Semgrep runs from the official `semgrep/semgrep` container image, pinned by digest.
- **Dependency and supply-chain scanning (`cargo-audit`, `cargo-deny`, `Trivy`)**: Pinned `cargo-audit` and `cargo-deny` run on every pull request without path filters. Pinned `Trivy` scans both the repository filesystem (vulnerabilities, misconfigurations, secrets) and the runtime container base image on every pull request and every 6 hours on schedule, blocking on `CRITICAL` findings and uploading SARIF privately to GitHub Code Scanning.
- **Attack regression tests (`cargo xtask security-tests`)**: Pure-Rust integration and live-server checks verify workflow runner isolation, rejection of spoofed `X-Remote-User` / `X-Remote-Group: system:masters` headers, Cell privileged-pod sanitization, mandatory Cell mTLS, non-cleartext API defaults, and absence of bearer tokens in startup logs.

### Trusted vs. untrusted workflow split

Untrusted `pull_request` and fork workflows never execute on persistent self-hosted runners and receive no repository secrets. All `pull_request` jobs run on ephemeral per-job Hetzner VMs (`[self-hosted, Linux, X64, hetzner, tachyk-ephemeral]`). Persistent self-hosted runners (`[self-hosted, Linux, X64, hetzner, tachyk]`) are reserved exclusively for trusted `push` to `main`, signed `v*` release tags, and scheduled or maintainer-dispatched workflows. The only GitHub-hosted runner allowed is `macos-latest` for the macOS release build.

### Vulnerability triage SLAs

Per-finding details from Code Scanning, Trivy, Semgrep, and security advisories remain private until a fix is published.

| Severity | Triage SLA | Target Fix SLA |
| -------- | ---------- | -------------- |
| CRITICAL | 1 business day | 7 days |
| HIGH     | 3 business days | 30 days |

## Release Protection, Egress Controls, and Supply Chain

- **Protected release environment & tag rulesets**: `release.yml` jobs require the `release` GitHub environment, restricted exclusively to `v*` tags. Repository tag rulesets prevent non-admin creation, movement, or deletion of `v*` tags.
- **Runner egress allowlists**: New cargo vet and reproducible-build jobs run on ephemeral Hetzner VMs for pull requests and on persistent Hetzner runners for trusted events. The `check` and `dco` jobs also define pinned `step-security/harden-runner` (`egress-policy: block`) steps that run only on GitHub-hosted runners and are skipped on Hetzner. Self-hosted Hetzner release runners have a documented `nftables` egress allowlist that is not applied by this change ([Runner Egress Controls](docs/security/runner-egress.md)).
- **Reproducible builds**: `rust-toolchain.toml` pins the compiler toolchain; release builds set `SOURCE_DATE_EPOCH`, `--remap-path-prefix`, `CARGO_INCREMENTAL=0`, and `--locked`. `.github/workflows/reproducible-build.yml` verifies identical SHA-256 digests across two independent builders ([Reproducible Builds](docs/security/reproducible-builds.md)).
- **Dependency auditing**: `cargo vet` (`supply-chain/`) imports public audit sets (Mozilla, Google, Bytecode Alliance, Embark Studios) and runs in CI on every pull request except documentation-only pull requests, which do not change dependencies.
- **Dependency updates**: Dependabot ([.github/dependabot.yml](.github/dependabot.yml)) waits 7 days after a release before opening version updates for every configured ecosystem, and 14 days for major versions in ecosystems that support SemVer cooldowns. Security updates are not delayed by this cooldown. To change versions manually before a cooldown ends, review the release first. Dependabot ignores flate2 1.2.0 and later in the root workspace and fuzz/; flate2 stays on 1.1.x. [deny.toml](deny.toml) bans sirocco and adler32furious in both lockfiles pending a supply-chain review. Remove these restrictions only after that review.

## Kubernetes and Upstream CVE Coverage

tachyk maintains machine-readable coverage tracking under `security/cve-coverage/` across the official Kubernetes CVE feed and 15 mapped upstream projects/subsystems (`containerd`, `runc`, `etcd`, `coredns`, `cni-plugins`, `gateway-api`, `cert-manager`, `spegel`, `spire`, `dex`, `vcluster`, `kyverno`, `k3s`, `velero`, and `linux-kernel` subsystems).

- **Offline consistency gate (PR check):** `cargo xtask upstream-cve-check --offline` validates every coverage file under `security/cve-coverage/` and verifies that every `protected` or `fixed` entry references an existing Rust regression test under `crates/`, that every protected Kubernetes CVE names a test after that CVE, and that every non-Kubernetes advisory has a recorded per-advisory `assessment`.
- **Daily upstream feed & chart scan:** [.github/workflows/upstream-cve-check.yml](.github/workflows/upstream-cve-check.yml) runs `cargo xtask upstream-cve-check` against the official Kubernetes CVE feed and OSV.dev, followed by a Trivy configuration scan. It runs daily, on relevant pushes to `main`, and on manual dispatch on `main`. A scheduled failure serves as the internal alert. Pull requests run the same Trivy scan in a separate job on an ephemeral runner.
  - [scripts/scan-upstream-trivy.sh](scripts/scan-upstream-trivy.sh) downloads Trivy 0.77.0 directly from the official GitHub release. Before extracting it, the script verifies the archive against the SHA-256 pinned in this repository and verifies its Cosign signature against the Trivy release workflow identity for that exact tag. Cosign itself is installed by the checksum-verifying [.github/actions/install-cosign](.github/actions/install-cosign/action.yml) action.
  - Trivy scans `docs/helm-compatibility-matrix.json` and the root `Dockerfile`, and fails on high and critical findings, download errors, or verification errors. Trivy does not recognize the Helm matrix JSON file as a configuration format, so that scan does not analyze the Helm chart archives listed in it or their container images; the root `Dockerfile` scan provides configuration coverage. The Helm compatibility workflow separately verifies the SHA-256 of each chart archive.
  - Run `cargo test -p xtask --test upstream_trivy --locked` to test the scan without network access. These tests run the scan script directly and do not require Python.

Both modes fail when a non-Kubernetes advisory has no recorded assessment, when that assessment does not name its advisory ID, or when it is only the generic reimplementation note. Both modes also fail when an entry marked protected or fixed has no existing test, and when a protected Kubernetes CVE does not reference a test whose name contains that CVE. The online mode additionally fails when the official Kubernetes feed or OSV.dev reports an advisory that is missing from the coverage files. Entries in the Kubernetes coverage file record their review in the required `reason` field.

Secret and ConfigMap projection, including projected volumes, rejects symlinked parent directories, replaces a symlink at the destination file, and opens the file without following symlinks on Unix. Use a data directory whose path contains no symlinks. OCI layer extraction does not change the permissions of a symlink target. The node agent uses `crun` as its external OCI runtime and does not fall back to a host `runc` binary.

### Covered Kubernetes & Kernel Regression Tests

| Advisory / Baseline | Regression Test |
|---|---|
| CVE-2017-1000056 | `cve_2017_1000056_pod_security_baseline_rejects_privileged_and_host_ns` |
| CVE-2017-1002101, CVE-2021-25741 | `subpath_rejects_symlink_escape_in_empty_dir` |
| CVE-2017-1002102 | `cve_2017_1002102_secret_projection_does_not_follow_symlink_outside_volume` |
| CVE-2019-11255 | `cve_2019_11255_snapshot_cannot_source_pvc_from_another_namespace` |
| CVE-2018-1002105 | `cve_2018_1002105_proxy_error_does_not_reuse_backend_connection` |
| CVE-2019-1002100 | `cve_2019_1002100_json_patch_operation_count_and_depth_bounded` |
| CVE-2019-11247 | `cve_2019_11247_cluster_scoped_resource_rejected_on_namespaced_path` |
| CVE-2019-11250 | `cve_2019_11250_bearer_token_not_leaked_in_error_responses` |
| CVE-2020-8565 | `cve_2020_8565_bearer_token_absent_from_audit_events` |
| CVE-2019-11253 | `cve_2019_11253_yaml_billion_laughs_and_oversized_body_rejected` |
| CVE-2019-11254 | `cve_2019_11254_malicious_yaml_apply_rejected` |
| CVE-2020-8552 | `cve_2020_8552_oversized_request_body_rejected_streaming` |
| CVE-2020-8554 | `cve_2020_8554_service_external_ips_denied_by_default` |
| CVE-2020-8555, CVE-2020-8561 | `webhook_target_blocks_imds_crlf_and_external_http` |
| CVE-2021-25735 | `cve_2021_25735_validating_webhook_receives_previous_object_on_update` |
| CVE-2022-3172 | `cve_2022_3172_aggregated_api_redirect_location_not_forwarded` |
| CVE-2018-1002102 | `cve_2018_1002102_pod_proxy_does_not_follow_backend_redirect` |
| CVE-2020-8562 | `cve_2020_8562_pod_proxy_rejects_hostname_target_without_reresolution` |
| CVE-2022-3294 | `cve_2022_3294_node_proxy_does_not_dial_node_reported_address` |
| CVE-2021-3121 | `cve_2021_3121_malformed_protobuf_rejected_without_panic` |
| CVE-2021-25737 | `cve_2021_25737_endpointslice_loopback_and_link_local_rejected` |
| CVE-2021-25740 | `cve_2021_25740_endpoints_loopback_and_imds_rejected` |
| CVE-2022-3162 | `cve_2022_3162_unauthorized_custom_resource_read_rejected` |
| CVE-2023-2431 | `cve_2023_2431_seccomp_localhost_empty_and_restricted_enforced` |
| CVE-2023-2727 | `cve_2023_2727_ephemeral_containers_enforces_pod_security_admission` |
| CVE-2023-2728 | `cve_2023_2728_ephemeral_containers_enforces_mountable_secrets` |
| CVE-2024-3177 | `cve_2024_3177_service_account_mountable_secrets_enforced_across_env_and_pull_secrets` |
| CVE-2024-7598 | `cve_2024_7598_terminating_namespace_keeps_cross_namespace_deny` |
| CVE-2024-10220 | `cve_2024_10220_git_repo_volume_rejected` |
| CVE-2025-1767 | `cve_2025_1767_git_repo_local_repo_access_rejected` |
| CVE-2025-5187 | `cve_2025_5187_node_owner_references_rejected` |
| CVE-2026-2270 | `cve_2026_2270_controller_revision_cross_namespace_pod_blocked` |
| CVE-2026-126533 | `cve_2026_126533_crafted_owner_reference_path_traversal_rejected` |
| Impersonation AuthN/RBAC | `impersonation_header_requires_authentication_and_rbac` |
| Linux Kernel Subsystem CVEs (10) | `linux_kernel_cve_baseline_detects_vulnerable_versions` |

## CI Runner Isolation

All Linux GitHub Actions workflows run on self-hosted Hetzner Cloud infrastructure with strict separation between trusted and untrusted workloads:

- **Trusted events** (`push` to `main`, release tags `v*`, scheduled jobs, maintainer `workflow_dispatch`) run on persistent hardened Hetzner runners (`[self-hosted, Linux, X64, hetzner, tachyk]`).
- The development metrics workflow also requires `tachyk-metrics-writer`, which is assigned only to the dedicated runners `hetzner-4` through `hetzner-8` that the metrics firewall allows.
- **Pull requests** run exclusively on disposable per-job Hetzner VMs (`[self-hosted, Linux, X64, hetzner, tachyk-ephemeral]`) provisioned on demand with single-use GitHub JIT tokens behind an inbound-closed firewall, and destroyed immediately upon job completion.
- **Cargo dependencies**: Every Linux Rust job uses a fresh private Cargo home, preventing concurrent jobs on the same host from pruning or overwriting each other's dependencies. See [Cargo Home Isolation](docs/ci-runners.md#cargo-home-isolation).
- **Rust compilers**: Every Linux Rust job also uses a private Rustup home containing independent copies of pinned compilers and private copies of the Rustup proxies. When the host has no usable Rustup, the isolation action verifies the pinned SHA-256 checksum of the downloaded Rustup binary before executing it.
- **macOS release exception**: Only `build-macos` in `.github/workflows/release.yml` runs on GitHub-hosted `macos-latest` runners. It is tag-triggered only (never pull requests), and its artifacts are signed and verified before publication.

See [CI Runners and Isolation](docs/ci-runners.md) for the full threat model and controller design.
