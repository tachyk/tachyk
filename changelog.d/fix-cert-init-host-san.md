section: Fixed

- **Include detected host IP and configurable SANs in `tachyk cert init`**: `init_cluster_certs` now embeds the detected primary host IP in `server.crt` (matching `generate_cluster_tls_bundle`), and `tachyk cert init` accepts `--extra-san-ip` and `--extra-san-dns` so in-cluster OIDC discovery and advertised node endpoints pass strict TLS verification.
