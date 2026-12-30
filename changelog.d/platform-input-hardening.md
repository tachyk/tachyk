section: Security

- **Platform package input and output hardening**: `tachyk platform validate` rejects configuration values that could inject YAML into rendered GitOps manifests or escape the repository through `spec.gitops.pathPrefix`. `tachyk platform render` refuses to write through symbolic links, and `--prune` ignores `platform-lock.json` entries outside the output directory or behind symbolic links. The CLI command reference lists `tachyk platform`. See [Versioned Platform Packages](docs/platform-packages.md).
