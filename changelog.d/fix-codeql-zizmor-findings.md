section: Security

- **CodeQL workflow hardening**: The CodeQL checkout no longer persists credentials, and Rust extraction uses the toolchain pinned in `rust-toolchain.toml` through rustup. If rustup is missing, the workflow installs a version-pinned binary after verifying its SHA-256 checksum.
