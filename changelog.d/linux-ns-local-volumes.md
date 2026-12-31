section: Fixed

- **linux-ns volumes**: The linux-ns runtime bind-mounts pod volumes, including PVC-backed local persistent volumes, into the container, with `subPath` and read-only mounts, matching the OCI runtime. See [Storage](docs/storage.md).
