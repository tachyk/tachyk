# CI/CD templates

Templates for projects that deploy `tachyk` with GitHub Actions, plus the
issue and pull request templates of this repository.

## Reusable deploy workflow

`.github/workflows/reusable-deploy-tachyk.yml` is a reusable workflow
(`on: workflow_call`). It:

1. resolves the release tag (`latest` by default);
2. downloads the Linux release tarball and `SHA256SUMS`;
3. verifies the Cosign signature of `SHA256SUMS` against the `release.yml` workflow identity (unless `verify-signature: false`);
4. checks the tarball checksum and installs `tachyk`;
5. starts `tachyk serve --k8s-http <addr>` and checks `/healthz`, `/readyz`, and that `/metrics` exports `tachyk_store_revision` and `tachyk_http_requests_total`;
6. uploads the server log as the `tachyk-serve-log` artifact.

| Input | Default | Description |
| --- | --- | --- |
| `version` | `latest` | Release tag to install, for example `v0.5.1`. |
| `k8s-http-addr` | `127.0.0.1:6443` | Listen address of the Kubernetes HTTP shim. |
| `serve-args` | empty | Extra arguments appended to `tachyk serve`. |
| `verify-signature` | `true` | Verify the Cosign signature of `SHA256SUMS`. |
| `keep-running` | `false` | Leave the smoke-tested server running until the job ends. |
| `runs-on` | `["self-hosted", "Linux", "X64", "hetzner", "tachyk"]` | JSON array of runner labels for the deploy job. |

| Output | Description |
| --- | --- |
| `version` | Release tag that was installed. |
| `metrics-url` | URL of the `/metrics` endpoint used by the smoke test. |

## Caller workflows

- `deploy-tachyk.yml`: installs and smoke-tests a release on manual dispatch and on pushes to `main`.
- `deploy-tachyk-manifests.yml`: smoke-tests a pinned release, then starts `tachyk serve` and applies the manifests in `manifests/` with `kubectl`.

Copy a caller into `.github/workflows/` in your project. Pin `@main` to a
release tag or commit SHA if you want a fixed version of the reusable
workflow.

## Platform package GitOps workflows

- `platform-validate.yml`: validates `tachyk-platform.yaml` and fails on manifest drift via `tachyk platform render --check`. Pull request runs use ephemeral GitHub-hosted runners; pushes use the self-hosted runner labels.
- `platform-upgrade-pr.yml`: runs on a weekly schedule or manual dispatch, upgrades pinned platform package versions via `tachyk platform upgrade`, and opens a pull request when changes exist. The latest catalog version comes from `tachyk platform catalog --latest`.
- `gitlab/platform-gitlab-ci.yml`: GitLab CI pipeline template for configuration validation, drift detection, and scheduled/manual upgrade previews.

The rendered packages were deployed and upgraded with both Argo CD and Flux on 2026-12-31; see the [live Argo CD and Flux recordings](../../docs/platform-packages.md#live-argo-cd-and-flux-recordings).

These CI templates are part of the Apache-2.0 core. See [Versioned Platform Packages](../../docs/platform-packages.md) and its [Editions](../../docs/platform-packages.md#editions) section for details.

## Repository templates

- `.github/ISSUE_TEMPLATE/bug_report.yml`
- `.github/ISSUE_TEMPLATE/feature_request.yml`
- `.github/ISSUE_TEMPLATE/config.yml`
- `.github/PULL_REQUEST_TEMPLATE.md`

## Validation

```sh
actionlint .github/workflows/reusable-deploy-tachyk.yml templates/ci/*.yml
```
