section: Fixed

- **Conformance lab**: `cargo xtask conformance-lab provision` generates its temporary ed25519 SSH key in-process, so the nightly conformance workflow no longer fails on persistent runners that do not provide `ssh-keygen`. `ssh` and `scp` are resolved from `PATH` and the standard system directories.
