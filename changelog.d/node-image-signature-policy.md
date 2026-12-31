section: Security

- **Node image signature policy — breaking default for v0.6.0 (Decision 018 layer 2)**: the node now requires a Cosign v3 Sigstore bundle v0.3 attached via OCI 1.1 Referrers (API or `sha256-<hex>` tag schema) from `.github/workflows/container.yml` before unpacking `ghcr.io/tachyk/*` images, including cached images. Other registries can require signatures, or operators can override the default, through `TACHYK_IMAGE_POLICY` or `/etc/tachyk/image-policy.json`.
