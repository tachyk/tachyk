section: Security

- **Workflow scanning**: Workflows reference repository actions with the `$/` self-repository syntax and install pinned Rust toolchains through the repository action `.github/actions/install-rust` instead of the third-party `dtolnay/rust-toolchain` action. Conformance history and Helm matrix checkouts no longer persist credentials, conformance history and kube-bench steps pass step outputs and workspace paths through environment variables, the release signing workflow serializes runs per tag, and two jobs gained names.
