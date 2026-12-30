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

## Release Protection, Egress Controls, and Supply Chain

- **Protected release environment & tag rulesets**: `release.yml` jobs require the `release` GitHub environment, restricted exclusively to `v*` tags. Repository tag rulesets prevent non-admin creation, movement, or deletion of `v*` tags.
- **Runner egress allowlists**: Ephemeral GitHub-hosted PR jobs run under pinned `step-security/harden-runner` (`egress-policy: block`). Self-hosted Hetzner release runners enforce an `nftables` egress allowlist ([Runner Egress Controls](docs/security/runner-egress.md)).
- **Reproducible builds**: `rust-toolchain.toml` pins the compiler toolchain; release builds set `SOURCE_DATE_EPOCH`, `--remap-path-prefix`, `CARGO_INCREMENTAL=0`, and `--locked`. `.github/workflows/reproducible-build.yml` verifies identical SHA-256 digests across two independent builders ([Reproducible Builds](docs/security/reproducible-builds.md)).
- **Dependency auditing**: `cargo vet` (`supply-chain/`) imports public audit sets (Mozilla, Google, Bytecode Alliance, Embark Studios) and runs in CI on every pull request.
