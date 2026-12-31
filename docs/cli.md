# CLI Command Reference

This page is generated from the Clap definitions in `crates/tachyk-cli/src/`.
Run `cargo xtask docs-cli` after changing CLI commands. Run
`tachyk <command> --help` for the flags of a command.

| Command | Subcommands |
| --- | --- |
| `tachyk serve` | None |
| `tachyk image` | `pull`, `export`, `import` |
| `tachyk registry` | `serve` |
| `tachyk cert` | `init`, `issue`, `rotate-ca`, `rotate-ca start`, `rotate-ca status`, `rotate-ca complete` |
| `tachyk kubeconfig` | None |
| `tachyk spiffe` | `inspect`, `bundle` |
| `tachyk rbac` | `check`, `roles` |
| `tachyk cell` | `create`, `ls`, `status`, `sleep`, `wake`, `snapshot`, `clone`, `kubeconfig`, `rm` |
| `tachyk platform` | `init`, `validate`, `catalog`, `render`, `diff`, `upgrade` |
| `tachyk playground` | `serve` |
| `tachyk tenant` | `create` |
| `tachyk secrets` | `keygen`, `rotate`, `status` |
| `tachyk apply` | None |
| `tachyk bench-security` | None |
| `tachyk node` | `add`, `list`, `set-ready`, `health`, `remediate`, `remediation`, `remediation status` |
| `tachyk pod` | `create`, `list`, `delete` |
| `tachyk deploy` | `apply`, `scale`, `list`, `delete` |
| `tachyk bench-scheduler` | None |
| `tachyk put` | None |
| `tachyk get` | None |
| `tachyk delete` | None |
| `tachyk list` | None |
| `tachyk watch` | None |
| `tachyk agent` | None |
| `tachyk bench-agent` | None |
| `tachyk svc` | `create`, `get`, `list`, `delete`, `endpoints` |
| `tachyk net` | None |
| `tachyk bench-net` | None |
| `tachyk join` | None |
| `tachyk leave` | None |
| `tachyk autoscaler` | `run`, `cloud-init`, `status` |
| `tachyk cluster` | `status` |
| `tachyk maintenance` | `set`, `status`, `run-now`, `controller` |
| `tachyk upgrade` | `preflight`, `plan`, `apply`, `status`, `rollback` |
| `tachyk verify` | None |
| `tachyk bench-raft` | None |
| `tachyk status` | None |
| `tachyk snapshot` | None |
| `tachyk backup` | `create`, `list`, `prune`, `keygen` |
| `tachyk restore` | None |
| `tachyk dr` | `init`, `replicate`, `status`, `failover`, `failback`, `fence` |
| `tachyk rollback` | `save`, `list`, `inspect`, `diff`, `apply`, `delete` |
| `tachyk migrate` | `node`, `cluster`, `schema`, `schema status`, `schema plan`, `schema apply` |
| `tachyk replay` | None |
| `tachyk dev` | `up`, `down`, `status`, `kubeconfig`, `reset` |
| `tachyk doctor` | None |
| `tachyk support-bundle` | None |
| `tachyk bench` | None |
