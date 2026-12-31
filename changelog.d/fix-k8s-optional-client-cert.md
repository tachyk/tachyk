section: Fixed

- **Kubernetes HTTPS listener accepts token-authenticated clients without a client certificate**: `tachyk serve --k8s-http` still requires TLS and RBAC or OIDC, and still verifies a client certificate when one is presented, but no longer rejects the TLS handshake when an in-cluster client authenticates with a service-account bearer token only. The native API listener continues to require mutual TLS.
