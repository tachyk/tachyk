section: Security

- **Regression tests for the Kubernetes HTTPS listener with optional client certificates**: `cargo xtask security-tests` now starts the real `tachyk serve --k8s-http` listener with TLS, a client CA, and RBAC, and verifies that requests without credentials or with spoofed identity headers are rejected, that untrusted or expired client certificates fail the TLS handshake, that RBAC applies to client certificates and bearer tokens, that TLS 1.2 and plaintext HTTP are refused, and that the native API listener still requires a client certificate.
