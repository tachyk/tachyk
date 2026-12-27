## Summary

<!-- What does this pull request change, and why? -->

## Related issues

<!-- For example: Fixes #123 -->

## Checklist

- [ ] The branch follows Git flow (`feat/*`, `fix/*`, `docs/*`, or `chore/*`) and targets `main` through this pull request.
- [ ] `cargo xtask check` passes locally (format, clippy, tests, hygiene, documentation drift, and dashboard checks).
- [ ] Bug fixes include a regression test.
- [ ] Documentation is updated (`README.md`, `CHANGELOG.md` under `[Unreleased]`, and the relevant pages in `docs/`).
- [ ] CLI flags or configuration that affect Terraform/OpenTofu are mirrored in the `tachyk/terraform-null-tachyk` modules.
- [ ] Grafana dashboards in `dashboards/` reference only metrics that `tachyk` exports.
- [ ] All text in code, commits, and documentation is in English.
