section: Security

- **CI workflow supply chain**: Semgrep and all of its Python dependencies are installed into a fresh virtual environment from a hash-locked requirements file. Release checkouts no longer persist GitHub credentials, the macOS and package publishing jobs install the pinned project Rust toolchain with rustup, and publishing jobs load repository actions from the exact commit of the running workflow.
