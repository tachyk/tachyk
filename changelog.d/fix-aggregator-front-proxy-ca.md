section: Fixed

- **Publish the matching front-proxy CA in `extension-apiserver-authentication`**: Keep `requestheader-client-ca-file` aligned with the CA that signs `front_proxy_client_credentials()` when `tachyk serve` runs with a separate `--tls-client-ca`, while continuing to publish the configured cluster CA in `client-ca-file`.
