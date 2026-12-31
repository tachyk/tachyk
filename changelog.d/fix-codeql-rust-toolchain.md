section: Fixed

- **CodeQL Rust analysis**: The CodeQL workflow installs the pinned Rust toolchain before extraction and fails if no Rust file is extracted without error. Previously, runners without `cargo` on `PATH` made the Rust extractor fail to load the workspace, so every Rust file was extracted with errors and the run still succeeded.
