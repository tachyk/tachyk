# Reproducible Builds and SLSA Level 3 Progress

tachyk release binaries are built deterministically so independent builders can verify that published binaries match the audited source tree byte-for-byte.

## Deterministic Build Controls

1. **Pinned Toolchain**: `rust-toolchain.toml` pins the exact Rust compiler version (`1.100.1`) and components.
2. **Locked Dependencies**: All release and verification builds pass `--locked` against `Cargo.lock`, audited via `cargo vet` (`supply-chain/`).
3. **Path Remapping**: `RUSTFLAGS` remaps both the workspace path (`/src`) and Cargo registry path (`/cargo`) via `--remap-path-prefix`, eliminating host-path leakage into binaries. The Cargo registry path is read from the job's private `CARGO_HOME`; see [Cargo Home Isolation](../ci-runners.md#cargo-home-isolation).
4. **Deterministic Timestamps & Archives**: `SOURCE_DATE_EPOCH` is derived from the commit timestamp (`git log -1 --format=%ct`), `CARGO_INCREMENTAL=0`, and release tarballs use `tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner` piped through `gzip -n`.

## Independent Verification Workflow

`.github/workflows/reproducible-build.yml` executes two independent build jobs (`build-a` and `build-b`) in different workspace paths (on persistent Hetzner runners for trusted events), then compares their `SHA256` digests in a third `compare` job. Any mismatch fails CI. The workflow runs on pushes to `main`, on `v*` tags, weekly, and when dispatched manually; it does not run automatically on pull requests.

## SLSA Level 3 Progress

- **Source & Tag Protection**: `v*` tags are protected by a repository ruleset preventing non-admin creation, updates, or deletion; `release.yml` jobs require the `release` GitHub environment restricted to `v*` tags.
- **Provenance & Signing**: Every release publishes Sigstore Cosign bundles (`.sigstore.json`), SPDX and CycloneDX SBOMs, and GitHub Attestations (`actions/attest-build-provenance`).
- **Build Isolation**: Reproducible-build checks for untrusted PRs run on ephemeral Hetzner VMs; release builds run on isolated runners from protected tags.
- **Verification**: Dual-builder reproducibility checks verify output determinism across independent environments.
