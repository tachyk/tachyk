# Contributing

Bug reports and patches are welcome.

## Before sending a PR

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

Pull requests that change only documentation or static files (`*.md`,
`docs/`, `assets/`, `LICENSE*`, `NOTICE`) take the CI fast path: the required
`check` job runs `cargo xtask hygiene` and `cargo xtask docs-check` and skips
the Rust build, lint, and test steps, except for building `xtask` itself.

- One logical change per PR. Keep refactors separate from behavior changes.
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
`wal: batch fdatasync across submission queue`. Sign off your commits
(`git commit -s`); by doing so you certify the
[Developer Certificate of Origin](https://developercertificate.org/).

## Security issues

Do not open public issues. See [SECURITY.md](SECURITY.md).
