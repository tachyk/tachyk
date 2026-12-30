## Summary

<!-- What does this pull request change, and why? -->

## Related issues

<!-- For example: Fixes #123 -->

## Checklist

- [ ] The branch follows Git flow (`feat/*`, `fix/*`, `docs/*`, or `chore/*`) and targets `main` through this pull request.
- [ ] `cargo xtask check` passes locally (format, clippy, tests, hygiene, documentation drift, and dashboard checks).
- [ ] Bug fixes include a regression test.
- [ ] Documentation is updated according to the [documentation update matrix](../docs/maintenance/docs-update-matrix.md) (`README.md`, `docs/`, `ROADMAP.md`, and related external repositories and websites).
- [ ] Notable changes are recorded as fragments in `changelog.d/` (see `changelog.d/README.md`), not by editing `CHANGELOG.md`.
- [ ] CLI flags or configuration that affect Terraform/OpenTofu are mirrored in the `tachyk/terraform-null-tachyk` modules.
- [ ] Grafana dashboards in `dashboards/` reference only metrics that `tachyk` exports.
- [ ] All text in code, commits, and documentation is in English.
- [ ] Every commit is signed off with `git commit -s` under the [Developer Certificate of Origin](https://developercertificate.org).
