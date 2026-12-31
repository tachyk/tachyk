# Contributing

Bug reports and patches are welcome.

## Before sending a PR

The repository's Linux CI workflows run on self-hosted Hetzner runners: trusted jobs use the persistent pool, and pull request jobs use disposable per-job VMs. The development metrics workflow additionally requires the `tachyk-metrics-writer` label to run on persistent runners that can reach the metrics server. The only GitHub-hosted job is the macOS release build. See [CI/CD Runner Isolation](SECURITY.md#cicd-runner-isolation).

```sh
cargo xtask check
```

`cargo xtask check` runs `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings`,
`cargo test --workspace --locked`, the repository hygiene scan
(`cargo xtask hygiene`), and the documentation drift gate
(`cargo xtask docs-check`), the Grafana dashboard check (`cargo xtask dashboards-check`), and changelog fragment validation (`cargo xtask changelog --check`). The individual tasks can also be run on their own.

The full check also runs the Grafana dashboard check (`cargo xtask dashboards-check`),
the packaging check (`cargo xtask packages-check`), the Terraform manifest check
(`cargo xtask terraform-manifest --check`), and the conformance history check
(`cargo xtask conformance-report --check`).

The documentation drift gate fails when a workspace crate under `crates/` is
not listed in `README.md`, when a page under `docs/` is not linked from the
README, when a local link or `#anchor` does not resolve, or when
`CHANGELOG.md` has no `## [Unreleased]` section or no section for the current
workspace version. It also compares documented versions, binary sizes,
conformance results, Kubernetes versions, and CLI commands and flags with the
source and recorded evidence. See the
[documentation update matrix](docs/maintenance/docs-update-matrix.md) for the
artifacts that each kind of change must update.

Pull request workflows run on disposable per-job Hetzner VMs (`tachyk-ephemeral`, or `tachyk-ephemeral-light` for two-core jobs); see [CI Runners and Isolation](docs/ci-runners.md).

Pull requests that change only documentation or static files (`*.md`,
`docs/`, `assets/`, `LICENSE*`, `NOTICE`) take the CI fast path: the lightweight
`dco` job verifies sign-offs and runs `cargo xtask hygiene` and `cargo xtask docs-check`.
The required `check` job and `cargo-vet` are then skipped. GitHub treats the skipped
required job as successful. The `ci` and `security-gates` workflows start for every
pull request, and all required security gates run even for documentation-only changes.

A new push to a pull request cancels the older run of the same workflow for that
pull request. Runs for `main`, tags, and releases are not cancelled by pull request
concurrency.

Only `.github/workflows/ci.yml` runs workspace formatting, Clippy, and the full test
suite. Dependency auditing runs in the required security gates. The reproducible
build runs on `main`, release tags, manually, and weekly. Container images are built
on `main` and release tags, and on pull requests that change container packaging.
Fuzzing runs on `main`, daily, and on pull requests that change the fuzzing setup.
See [Defensive Security CI](docs/defensive-security-ci.md).

- One logical change per PR. Keep refactors separate from behavior changes.
- When adding or changing a CVE coverage entry under `security/cve-coverage/`, record a per-advisory `assessment` for every non-Kubernetes advisory and run `cargo xtask upstream-cve-check --offline`. The gate fails if an assessment is missing.
- Add a test for every bug fix.
- Changes to the WAL or snapshot format need a changelog fragment in
  `changelog.d/` and a migration path.
- Performance claims need before/after numbers and the hardware used.

## Changelog

Add a separate file `changelog.d/<short-slug>.md` for each notable change.
Do not edit `CHANGELOG.md` directly. The first line names the section, followed
by one or more Markdown bullets; see [Changelog fragments](changelog.d/README.md)
for the format. Validate fragments with `cargo xtask changelog --check` and
preview the merged changelog with `cargo xtask changelog --preview`.

## Preparing a release

Before releasing a version, preview it with
`cargo xtask changelog --preview --release <version>`, then run
`cargo xtask changelog --release <version>`. This merges the fragments into a
dated release section in `CHANGELOG.md`, leaves a new empty Unreleased section,
and deletes the merged fragments. Review and merge these changes through a pull
request before pushing the version tag. See
[Preparing a release](changelog.d/README.md#preparing-a-release).

## Commits

Short imperative subject (≤ 72 chars), prefixed with the crate:
`wal: batch fdatasync across submission queue`.

## Developer Certificate of Origin

Contributions are submitted under the [Apache License, Version 2.0](LICENSE),
using the Developer Certificate of Origin (DCO) 1.1. Read the
[full DCO 1.1 text](https://developercertificate.org) before contributing.
No contributor license agreement (CLA) is required.

Sign off every commit. The sign-off records your name and email address, which
become part of the public Git history.

```sh
git config user.name "Your Name"
git config user.email "you@example.com"
git commit -s -m "wal: describe the change"
```

This adds a trailer at the end of the commit message:

```text
Signed-off-by: Your Name <you@example.com>
```

To sign off the latest commit before pushing, use `git commit --amend -s --no-edit`.
For several unmerged commits on your branch, use
`git rebase --signoff origin/main`.

CI checks every pull request. The sign-off must match the commit author.

Run the same check locally:

```sh
cargo xtask dco --range origin/main..HEAD
```

Clean merge commits that introduce no changes of their own, such as updates
from the base branch on GitHub, are exempt. Automated dependency updates in
pull requests opened by Dependabot are also exempt. Commits already merged to
`main` are not rechecked.

## Security issues

Do not open public issues. See [SECURITY.md](SECURITY.md).
