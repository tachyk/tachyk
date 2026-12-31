section: Fixed

- **Publish configured cluster CA in `kube-root-ca.crt`**: When `tachyk serve --k8s-http` runs with `--tls-cert`, `--tls-key`, and `--tls-client-ca`, every namespace's `kube-root-ca.crt` ConfigMap and pod service-account `ca.crt` mount now publish the configured cluster CA instead of a separate ephemeral self-signed CA.
