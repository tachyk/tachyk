# Terraform & OpenTofu Module Synchronization

`tachyk` keeps its official Terraform and OpenTofu modules in [`tachyk/terraform-null-tachyk`](https://github.com/tachyk/terraform-null-tachyk) synchronized with the CLI and runtime features in this repository.

The root module, each provider module, and the cloud-init worker join module provide optional `pod_mtu` and `overlay_mtu` variables, corresponding to `--pod-mtu` and `--overlay-mtu`. Leave both unset to derive the MTU automatically from the uplink. See [Pod and Overlay MTU](networking.md#pod-and-overlay-mtu).

For failure domains, the root and provider modules provide `control_plane_failure_domains` and `worker_failure_domain`, and the cloud-init worker join module provides `failure_domain`. See [Failure Domains and Voter Placement](raft-ha.md#7-failure-domains-and-voter-placement).

## Pure-Rust Manifest Generator (`cargo xtask terraform-manifest`)

The `xtask` binary extracts all global flags, subcommands, and subcommand flags directly from `crates/tachyk-cli/src/main.rs` into a deterministic JSON manifest at `docs/terraform-feature-manifest.json`:

```bash
# Regenerate the checked-in manifest after adding or changing CLI flags
cargo xtask terraform-manifest --out docs/terraform-feature-manifest.json

# Verify zero drift between crates/tachyk-cli/src/main.rs and the manifest
cargo xtask terraform-manifest --check
```

`cargo xtask check` includes this drift check automatically, so pull requests that introduce new CLI flags must regenerate `docs/terraform-feature-manifest.json` in the same pull request.

## Automated Cross-Repository CI Pipeline

1. **On every pull request** touching `crates/tachyk-cli/**`, `crates/tachyk-agent/**`, `crates/tachyk-api/**`, `crates/tachyk-compat/**`, or `xtask/**`, `.github/workflows/terraform-module-sync.yml` verifies `cargo xtask terraform-manifest --check`.
2. **On merge to `main`**, the workflow dispatches a GitHub `repository_dispatch` event (`tachyk-feature-sync`) carrying the commit SHA and generated JSON manifest to `tachyk/terraform-null-tachyk`.
3. In `tachyk/terraform-null-tachyk`, `.github/workflows/feature-sync.yml` compares the incoming manifest against `feature-manifest.json`, records any new CLI flags as `pending_module_wiring`, formats with OpenTofu, and opens a pull request automatically.

### Enabling Cross-Repo Dispatch

To enable automatic PR creation in `tachyk/terraform-null-tachyk`, add a repository secret named `TERRAFORM_SYNC_TOKEN` in `tachyk/tachyk` settings containing a fine-grained GitHub PAT with `contents: write` and `pull-requests: write` on `tachyk/terraform-null-tachyk`. When the secret is absent, the workflow emits an informative notice and succeeds without failing CI.
