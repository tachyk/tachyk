section: Security

- **Scorecard and upstream CVE workflows**: Scorecard runs for the same ref are serialized without cancelling an active SARIF upload. The upstream CVE workflow installs the pinned Rust toolchain directly with verified rustup and loads its internal actions from the exact commit of the running workflow using GitHub self-repository syntax.
