section: Breaking Changes

- **Secrets are no longer accepted on the command line**: Process arguments are readable by every local user through `ps` and `/proc/<pid>/cmdline`. `tachyk serve --k8s-token <token=subject>`, `tachyk join --token <token>`, `tachyk tenant create --token <token>`, and `tachyk autoscaler run --token <token>` are now rejected by default.
  - Migration: pass static Kubernetes API tokens to `tachyk serve` with `--k8s-token-file <path>` or the `TACHYK_K8S_TOKENS` environment variable. The file holds one `token=subject` pair per line.
  - Migration: pass the join token to `tachyk join` with `--token-file <path>` or `TACHYK_JOIN_TOKEN`, the tenant client token with `--token-file <path>` or `TACHYK_K8S_TOKEN`, and the autoscaler API token with `--token-file <path>` or `TACHYK_API_TOKEN`.
  - Token files must not be readable or writable by group or others (mode `0600` or stricter); `--allow-insecure-token-file-permissions` overrides this check. Trailing newlines are stripped.
  - `--allow-insecure-token-arg` keeps accepting the old argument for a transition period and prints a warning. It will be removed in a future release.
  - `cargo xtask api-auth-check --token <token>` is rejected as well; use `--token-file <path>` or `TACHYK_API_AUTH_TOKEN`.
  - The node autoscaler cloud-init no longer puts the join token on the `tachyk join` command line of scaled-up workers; the worker reads `TACHYK_JOIN_TOKEN` from the `0600` environment file `/etc/tachyk/join.env`.
