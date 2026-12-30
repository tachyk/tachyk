section: Security

- **nftables host firewall**: `tachyk serve --host-firewall` installs a default-deny inbound firewall (`inet tachyk_host_fw`). The Kubernetes-compatible API port 6443 stays open, SSH and the NodePort range are configurable (`--host-firewall-ssh-ports`, `--host-firewall-node-ports`), and the native API (7443), Raft (7500-7599), and WireGuard (51820/51821) ports accept connections only from the cluster peer set maintained from Raft membership and the WireGuard mesh registry. See [Linux Kernel Security Hardening](docs/kernel-security.md#host-firewall).
