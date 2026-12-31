section: Fixed

- **Client mTLS for `agent`, `net`, and native CLI commands**: `tachyk agent`, `tachyk net`, `tachyk list/get/put/delete/watch`, and related native-API client commands now honor `--tls-ca`, `--tls-cert`, `--tls-key`, and `--tls-server-name` with automatic certificate reload when connecting to an mTLS-enabled `tachyk serve` listener, and fail closed if only partial TLS flags are provided.
