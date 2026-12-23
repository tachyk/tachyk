# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |

## Reporting

Email security@tachyk.dev with a description and a reproducer. Please do not
open a public issue. We acknowledge within 3 working days and aim to ship a
fix within 30 days for confirmed issues. Reporters are credited in the
advisory unless they ask otherwise.

## Scope

API server authentication and RBAC, mTLS, Raft peer transport, WAL/snapshot
integrity, node agent isolation (namespaces, cgroups, OCI runtime), and the
installer.

## Verifying Release Signatures

Every release tarball, `SHA256SUMS`, `SHA256SUMS-darwin`, and the SPDX SBOM (`tachyk-<tag>-sbom.spdx.json`) is signed with Sigstore Cosign using keyless GitHub Actions OIDC. Each file ships with a `<file>.sigstore.json` bundle. Tarballs and checksum files also carry GitHub SLSA build provenance attestations.

Verify the Cosign signature (replace `<tag>`, for example `v0.2.1`):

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
