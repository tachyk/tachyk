section: Changed

- **CI load**: New pull request commits cancel older runs of the same pull request workflow without cancelling main, tag, or release runs. Documentation-only pull requests skip heavy jobs while required checks still report.
- **Duplicate CI jobs**: Dependency auditing and fuzzing each run once. Pull requests now run the offline CVE consistency check and the verified Trivy scan in one job. Reproducible builds, fuzzing, and container builds mostly run on `main`, tags, or schedules.
- **Smaller pull request runners**: Light pull request jobs use disposable two-core ephemeral VMs. The controller falls back to an equivalent server type with the same core count when the preferred type is unavailable.
