section: Security

- **Supply-chain hardening (Decision 018 Layer 1 + Rekor transparency monitor)**:
  - `install.sh` (and `packaging/install.sh`) now verifies Cosign keyless signatures by default pinned to the `tachyk/tachyk` release workflow OIDC identity and the exact requested release tag, pins the default version to the current release tag (`v0.5.1`), fails closed when `cosign` is absent, and requires an explicit `--sha256-only` flag (or `TACHYK_SHA256_ONLY=1`) with a warning to opt out.
  - Added pure-Rust `tachyk verify` subcommand verifying SHA-256 digests, `SHA256SUMS`, Sigstore/Cosign v0.3 bundles (Fulcio CA chain, SAN URI identity, OIDC issuer, Rekor SET and RFC 6962 Merkle inclusion proof), and SLSA v1 in-toto provenance.
  - `tachyk upgrade apply` and automatic maintenance upgrades now verify Sigstore bundles against the pinned release identity by default and refuse unsigned, tampered, or wrong-identity artifacts.
  - Added a scheduled Rekor transparency monitor workflow (`.github/workflows/rekor-monitor.yml`) on the persistent self-hosted Hetzner runners.
  - SLSA provenance supplied to `tachyk verify` or `tachyk upgrade apply` must be signed.
