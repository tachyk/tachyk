section: Fixed

- **Kubernetes API authentication tests**: All `k8s_http_auth_hardening` tests use kernel-assigned ports, and the server tests read the bound address from their own server's output. Readiness checks fail with the server output when the server exits or does not become ready.
