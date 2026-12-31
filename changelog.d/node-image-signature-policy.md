section: Security

- **Node image signature policy (Decision 018 layer 2)**: the node requires a Cosign signature from the tachyk container workflow before unpacking `ghcr.io/tachyk/` images, including cached images. Other registries can require signatures through `TACHYK_IMAGE_POLICY` or `/etc/tachyk/image-policy.json`.
