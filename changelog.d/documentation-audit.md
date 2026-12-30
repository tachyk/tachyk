section: Changed

- **Documentation audit and drift checks**: Corrected the architecture diagram and added a detailed [Architecture](docs/architecture.md) page, a generated [CLI command reference](docs/cli.md), and a [documentation update matrix](docs/maintenance/docs-update-matrix.md). Updated packaging metadata and examples to v0.5.0 and the supported security versions. `cargo xtask docs-check` now checks versions, binary sizes, conformance results, Kubernetes versions, and documented CLI commands on every pull request, and `cargo xtask conformance-report` updates the README and roadmap.
