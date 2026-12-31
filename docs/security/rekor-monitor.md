# Rekor Transparency Monitor

The [Rekor transparency monitor](https://github.com/tachyk/tachyk/actions/workflows/rekor-monitor.yml) (`.github/workflows/rekor-monitor.yml`) checks the public Sigstore Rekor transparency log every six hours. It can also be started manually. It runs on the persistent self-hosted Hetzner runners with read-only repository permissions.

## What it checks

1. **Published release artifacts.** The monitor looks up the Rekor entries for published release artifacts and checks their signing identities and the OIDC issuer.
2. **Signing identities.** The monitor searches the Rekor index by certificate subject for the identities of `release.yml` and `container.yml` on every repository tag and branch, and for `sign-existing-releases.yml` on `main`. This finds signatures made with these identities even when the signed content was never published.

Each identity-search result is recorded with one of these statuses:

| Status | Meaning |
| --- | --- |
| `accepted` | No anomaly was found for this entry. |
| `superseded` | A release identity signed a digest that is not a published asset of that release, and the entry was integrated into Rekor before the release was published. These entries come from earlier, failed release attempts. |
| `attestation` | A DSSE attestation signed by the release identity of a published release. The entry is recorded separately because its payload hash is not itself a release asset. |
| `anomaly` | An unexpected entry, for example a signature for an unpublished tag, an unexpected OIDC issuer, a certificate that does not match the queried identity, a release signature on a branch, a container signature on a branch other than `main`, or a release signature over an unpublished digest after the release was published. |

The workflow fails if either check finds an anomaly or cannot complete. A failed run is the alert.

## Reports

Each run writes its summary to the GitHub Actions job summary and uploads the `rekor-monitor-report` artifact, containing `rekor-monitor-report.json` and `rekor-monitor-report.json.md`. The JSON file lists the identity-search entries with their subject, public Rekor entry identifier, digest, kind, and status.

Run the same audit from a checkout:

```sh
cargo xtask rekor-monitor --repo tachyk/tachyk --report rekor-monitor-report.json
```

Set `GH_TOKEN` or `GITHUB_TOKEN` to a token with read access to increase the GitHub API rate limit. Do not print the token.

## Limitations

The Rekor subject index matches certificate subjects exactly and is documented by Rekor as experimental and possibly incomplete. The separate checks of published release artifacts remain in place. If a tag or branch is deleted before the monitor runs, the monitor cannot enumerate its identity from the repository's current tags and branches.

See [Security Policy](../../SECURITY.md) to report an unexpected signature, and [Installation](../installation.md#verifying-artifacts-with-tachyk-verify) to verify a release yourself.
