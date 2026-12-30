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

- **Transport and identity**: mTLS TLS 1.3 via `rustls` + `aws-lc-rs` with built-in CA and certificate issuance (`tachyk cert`), Bearer token authentication (`--k8s-token`), mTLS client CN extraction, and optional `X-Remote-User` proxy identity.
- **Authorization and audit**: Lock-free in-memory Kubernetes RBAC (`--rbac`) returning standard `401 Unauthorized` and `403 Forbidden` Status responses, paired with a non-blocking JSONL audit logger (`--audit-log`).
- **Admission control**: `ValidatingWebhookConfiguration` and `MutatingWebhookConfiguration` HTTP hooks (RFC 6902 JSON Patch) plus in-process Rust CEL `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`).
- **Immutable appliance posture**: `tachyk OS` (`appliance/README.md`) packages `tachyk` and `crun` into a signed UEFI Unified Kernel Image backed by read-only `EROFS` + `composefs` + `fs-verity` with zero shell, zero SSH, a monolithic hardened Linux 6.12+ kernel (`lockdown=confidentiality`, Landlock, `BPF_LSM`), and TPM 2.0 PCR 7/11 measurement manifests.

## CI/CD Runner Isolation

Pull-request workflows (`pull_request` / `pull_request_target`) run exclusively on ephemeral GitHub-hosted `ubuntu-latest` runners so untrusted code never executes on persistent build infrastructure. Trusted `push` builds on protected `main`, signed `v*` release tags (`release.yml`), and scheduled/maintainer-dispatched checks run on the isolated self-hosted Linux runner pool.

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

- **Workflow security linting (`zizmor` and `actionlint`)**: Pinned `zizmor` (`--persona=auditor`, online audits enabled, SARIF uploaded to GitHub Code Scanning) and `actionlint` validate all `.github/workflows/*.yml` files. Self-hosted runners are only permitted on trusted-only workflows (`release.yml`, `sign-existing-releases.yml`, `conformance-history.yml`, `scorecard.yml`); any self-hosted runner reachable from `pull_request` or `pull_request_target` fails the gate.
- **Custom Semgrep rules (`.semgrep/`)**: In-repo rules tested with `semgrep --test` block disabled TLS verification, dynamic `innerHTML` in shipped HTML/JS, default `auth: None` / optional mTLS on API listeners, implicit `trust_remote_user` header trust, and secret/token logging.
- **Dependency and supply-chain scanning (`cargo-audit`, `cargo-deny`, `Trivy`)**: Pinned `cargo-audit` and `cargo-deny` run on every pull request without path filters. Pinned `Trivy` scans both the repository filesystem (vulnerabilities, misconfigurations, secrets) and the runtime container base image on every pull request and every 6 hours on schedule, blocking on `CRITICAL` findings and uploading SARIF privately to GitHub Code Scanning.
- **Attack regression tests (`cargo xtask security-tests`)**: Pure-Rust integration and live-server checks verify workflow runner isolation, rejection of spoofed `X-Remote-User` / `X-Remote-Group: system:masters` headers, Cell privileged-pod sanitization, mandatory Cell mTLS, non-cleartext API defaults, and absence of bearer tokens in startup logs.

### Trusted vs. untrusted workflow split

Untrusted `pull_request` and fork workflows never execute on persistent self-hosted runners and receive no repository secrets. All `pull_request` jobs run on ephemeral GitHub-hosted `ubuntu-latest` runners. Persistent self-hosted runners (`[self-hosted, Linux, X64, hetzner, tachyk]`) are reserved exclusively for trusted `push` to `main`, signed `v*` release tags, and scheduled or maintainer-dispatched workflows.

### Vulnerability triage SLAs

Per-finding details from Code Scanning, Trivy, Semgrep, and security advisories remain private until a fix is published.

| Severity | Triage SLA | Target Fix SLA |
| -------- | ---------- | -------------- |
| CRITICAL | 1 business day | 7 days |
| HIGH     | 3 business days | 30 days |
