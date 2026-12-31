section: Security

- **Doctor hardening profile**: `tachyk doctor --profile hardening` now verifies the API serving certificate against `<data-dir>/pki/ca.crt`, `--tls-ca`, and the system roots instead of accepting any certificate, so the static token used for read-only lists is never sent over an unverified connection. See [Diagnostics](docs/diagnostics.md).
