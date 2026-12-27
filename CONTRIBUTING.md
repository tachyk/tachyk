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
(`cargo xtask docs-check`), and the Grafana dashboard check (`cargo xtask dashboards-check`). The individual tasks can also be run on their own.

The documentation drift gate fails when a workspace crate under `crates/` is
not listed in `README.md`, when a local link or `#anchor` in `README.md`,
`CONTRIBUTING.md`, `SECURITY.md`, or `docs/*.md` does not resolve, or when
`CHANGELOG.md` has no `## [Unreleased]` section or no section for the current
workspace version.

Pull requests that change only documentation or static files (`*.md`,
`docs/`, `assets/`, `LICENSE*`, `NOTICE`) take the CI fast path: the required
`check` job runs `cargo xtask hygiene` and `cargo xtask docs-check` and skips
the Rust build, lint, and test steps.

- One logical change per PR. Keep refactors separate from behavior changes.
- Add a test for every bug fix.
- Changes to the WAL or snapshot format need a note in CHANGELOG.md and a
  migration path.
- Performance claims need before/after numbers and the hardware used.

## Commits

Short imperative subject (≤ 72 chars), prefixed with the crate:
`wal: batch fdatasync across submission queue`. Sign off your commits
(`git commit -s`); by doing so you certify the
[Developer Certificate of Origin](https://developercertificate.org/).

## Security issues

Do not open public issues. See [SECURITY.md](SECURITY.md).
