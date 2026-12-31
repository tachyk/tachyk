# Node image signature policy

Decision 018 layer 2 makes the node verify Cosign signatures before it unpacks tachyk images.

By default, every image whose registry is `ghcr.io` and whose repository starts with `tachyk/` must have a Cosign signature. The signature must be issued by `.github/workflows/container.yml` on `main` or on a `v*` tag, with the GitHub Actions OIDC issuer. The node computes the SHA-256 digest of the manifest it received, including a multi-arch index, and requires the signed payload to name that digest. A missing signature, a payload for another digest, or a signature from another identity stops the pull. A cached rootfs is not reused until this check succeeds. For images that require a signature, the node also checks that the platform manifest, image configuration, and every layer match the digests in the signed manifest before unpacking. If `TACHYK_IMAGE_POLICY` names a missing or invalid file, image pulls fail.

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

Rules are matched from last to first, so a later rule can override the built-in tachyk rule. `require_signature: false` disables the requirement for the matching images.

Platform packages that are not pulled as container images are outside this node pull check. Their verification follows the same signature rules as release binaries when they are installed as signed artifacts.
