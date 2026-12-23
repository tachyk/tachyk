# Contributing

Bug reports and patches are welcome.

## Before sending a PR

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
scripts/hygiene-check.sh
```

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
