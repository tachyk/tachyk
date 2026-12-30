section: Added

- **Kernel security controls**: `--strict-kernel` makes `tachyk serve` and `tachyk agent` refuse to start when required Linux kernel security features are missing, and `--apply-kernel-sysctls` applies KSPP-aligned, Kubernetes-compatible hardening sysctls. `tachyk doctor` reports each kernel security feature under `kernel.*`. See [Linux Kernel Security Hardening](docs/kernel-security.md).
