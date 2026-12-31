section: Security

- **API, proxy, audit, KMS, and file-permission hardening**: Require authentication and RBAC on `/tachyk/v1/node-health/*`, `/tachyk/v1/remediation/*`, and `/metrics` when API authentication is enabled; block link-local/metadata IPs and control-character injection in Service/Pod proxy forwarding; validate outbound endpoints and disable HTTP redirects in SIEM audit sinks, node remediation webhooks, and Vault Transit KMS; create kubeconfig and support-bundle files atomically with `0600` permissions.
