section: Fixed

- **Kubernetes API listener address**: `tachyk serve` binds `--k8s-http` before printing its listening message, so the message reports the port assigned by the kernel when the address requests port 0, and a bind failure stops startup instead of being reported later by a background task.
- **OCI container file descriptor limit**: Generated OCI runtime configurations cap the `RLIMIT_NOFILE` hard limit at the hard limit of the calling process. Unprivileged container runtimes cannot raise the hard limit, and crun aborted container creation on hosts whose hard limit is below 1048576.
- **Test reliability**: The `doctor --profile hardening` end-to-end tests let the kernel assign listener ports instead of reserving and releasing ports before the server binds, and the nftables batch rendering test accounts for DNS redirect rules for the host `tachyk-br0` bridge address.
