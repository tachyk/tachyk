# Changelog fragments

Record each change in its own file, `changelog.d/<short-slug>.md`, instead of editing [`CHANGELOG.md`](../CHANGELOG.md). Separate files let pull requests merge without creating changelog conflicts. Use a short, unique name made of lowercase letters, digits, and single hyphens, for example `fix-overlay-routes.md`.

The first line names the section. After an optional blank line, write one or more Markdown bullet entries:

```md
section: Fixed

- **Overlay routes**: The agent removes stale overlay routes after a restart.
  - Nested details and indented continuation lines are preserved.
```

Supported sections are `Breaking Changes`, `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, and `Security`. Use `Breaking Changes` for changes that require action before upgrading, and state the release and migration steps. If a pull request documents changes in more than one section, create a separate fragment for each section. Do not add headings to the entry.

Write relative links as they should appear in the root `CHANGELOG.md`, for example `[Networking](docs/networking.md)`. The documentation check verifies these links. For an existing branch that conflicts only in `CHANGELOG.md`, copy its entries into fragments and restore `CHANGELOG.md` from `main`.

## Commands

Run these commands from the repository:

```sh
cargo xtask changelog --check                 # validate fragments without writing
cargo xtask changelog --preview               # print the merged changelog without writing
cargo xtask changelog                         # merge fragments and delete them
cargo xtask changelog --preview --release 0.6.0
cargo xtask changelog --release 0.6.0
```

Merging orders the Unreleased sections as listed above, preserves existing entries, combines repeated sections, and appends fragments in filename order. Previously released versions are left unchanged. This README is never treated as a fragment and remains after a merge. If any fragment is invalid, nothing is written or deleted.

`cargo xtask check` validates fragments. `cargo xtask docs-check` also validates them, so the documentation-only CI path catches invalid fragments too.

## Preparing a release

1. Run `cargo xtask changelog --preview --release <version>` and review the output.
2. Run `cargo xtask changelog --release <version>`. This merges all fragments, writes the version heading in the existing `## [0.5.0] - 2026-12-28` format using the current UTC date, creates a new empty `## [Unreleased]` section, and deletes the merged fragments. A leading `v` is accepted and omitted from the heading. A version that already exists is rejected.
3. Update the workspace version in `Cargo.toml` and `Cargo.lock` as needed, review all changes, and land them through a pull request before pushing the release tag. The `.github/workflows/release.yml` workflow builds and publishes artifacts when a `v*` tag is pushed.

To collect fragments without creating a release, run `cargo xtask changelog`; the entries remain under `## [Unreleased]`.
