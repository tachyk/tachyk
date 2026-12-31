# Node image signature policy

Decision 018 layer 2 makes the node verify Cosign signatures before it unpacks tachyk container images.

> **Breaking default for v0.6.0**: Starting in v0.6.0, the node refuses unsigned, tampered, or wrong-identity `ghcr.io/tachyk/*` images by default (fail-closed). Operators running custom or unsigned mirrors under `ghcr.io/tachyk/*` must explicitly override the rule via `TACHYK_IMAGE_POLICY` or `/etc/tachyk/image-policy.json`.

## Default policy

By default, every image whose registry is `ghcr.io` and whose repository starts with `tachyk/` must have a valid Cosign v3 Sigstore bundle (`application/vnd.dev.sigstore.bundle.v0.3+json`) attached via OCI 1.1 Referrers:

- **Discovery**: The node queries the OCI 1.1 Referrers API (`GET /v2/<repo>/referrers/<digest>`) and falls back on HTTP 404/error to the OCI 1.1 Referrers tag schema (`GET /v2/<repo>/manifests/sha256-<hex>`), which GHCR uses for Cosign v3 bundles.
- **Referrer & blob integrity**: Referrer manifests must match their advertised digest and declare `subject.digest` equal to the pulled manifest digest. Bundle blobs must match their layer digest.
- **Cryptographic verification**: Each `https://sigstore.dev/cosign/sign/v1` DSSE envelope is verified in-process against the embedded Sigstore trusted root:
  - Fulcio leaf certificate chain and validity at the Rekor `integratedTime`,
  - OIDC issuer `https://token.actions.githubusercontent.com` and certificate identity matching `^https://github\.com/tachyk/tachyk/\.github/workflows/container\.yml@refs/(heads/main|tags/v.+)$`,
  - Rekor transparency log entry (Signed Entry Timestamp and Merkle inclusion proof),
  - DSSE PAE signature and in-toto v1 statement subject digest matching the pulled manifest digest (including multi-arch indexes).
- **Content binding & cache**: For images that require a signature, a cached rootfs is not reused until signature verification succeeds, and the platform manifest, image configuration, and every layer must match the digests in the signed manifest before unpacking.
- **Fail-closed**: A missing signature, a payload for another digest, a wrong identity, or a missing/invalid `TACHYK_IMAGE_POLICY` file stops the pull.

## Custom policy and migration

Other images are not required to be signed unless a policy file says so. Set `TACHYK_IMAGE_POLICY` to a JSON file, or place that file at `/etc/tachyk/image-policy.json`:

```json
{
  "rules": [
    {
      "registry": "registry.example",
      "repository_prefix": "platform/",
      "require_signature": true,
      "identity_regexp": "^https://github\\.com/example/platform/\\.github/workflows/release\\.yml@refs/tags/v.+$"
    }
  ]
}
```

Rules are matched from last to first, so a later rule can override the built-in `ghcr.io/tachyk/` rule. Setting `"require_signature": false` for `registry: "ghcr.io"`, `repository_prefix: "tachyk/"` disables the default requirement for matching images.

Platform packages that are not pulled as container images are outside this node pull check. Their verification follows the same signature rules as release binaries when they are installed as signed artifacts.

## Publishing and signing

The [container workflow](../.github/workflows/container.yml) takes the image digest from each successful `crane push` and checks that it matches the verified local image. It then reads that immutable digest from the registry. If the registry temporarily reports the manifest as missing, the workflow retries up to seven attempts with exponential backoff. Other errors, digest mismatches, and exhausted retries stop the workflow before signing. Cosign signatures and provenance attestations use the same verified digest.
