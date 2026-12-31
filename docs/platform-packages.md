# Versioned Platform Packages and GitOps CI

`tachyk platform` generates a deterministic, version-pinned GitOps repository for **Argo CD** or **Flux** from a single declarative configuration file (`tachyk-platform.yaml`) validated against the published JSON Schema ([`schemas/tachyk-platform.schema.json`](../schemas/tachyk-platform.schema.json)).

Each cluster or isolated [Cell](cells.md) can pin its own platform package version, so fleets can roll out upgrades stage by stage and review every rendered manifest change in a pull request. It runs anywhere — any cloud, on-premises, bare metal, edge, or air-gapped.

## Curated Platform Stack

Every built-in package catalog version pins tested Helm chart versions from the [Helm Compatibility Matrix](helm-compatibility.md) and pairs them with tachyk's native capabilities:

| Layer | Component | Notes |
| --- | --- | --- |
| Monitoring | `kube-prometheus-stack` + embedded tachyk dashboards | Renders all five dashboards from [`dashboards/`](../dashboards/README.md) as Grafana sidecar ConfigMaps (`grafana_dashboard: "1"`) |
| Logging | `loki` | SingleBinary default with configurable retention, filesystem storage, and a pinned TSDB schema |
| Policies | `kyverno` + baseline `ValidatingPolicy` rules (`policies.kyverno.io/v1`, CEL) | Disallow privileged containers and require memory limits in `audit` or `enforce` mode |
| Backups (optional) | `velero` | Off by default; enable per fleet or per target with cron schedule and retention days |
| Ingress & TLS | Built-in tachyk [Gateway API + ACME](gateway-api-acme.md) | Uses `gateway.networking.k8s.io/v1` (`tachyk.dev/gateway-controller`) with automatic ACME TLS; no Traefik or cert-manager defaults |
| Web UI | tachyk web UI | Optional `HTTPRoute` exposing the tachyk web UI through the platform Gateway |

List built-in catalog versions and pinned chart revisions:

```sh
tachyk platform catalog
tachyk platform catalog --json
tachyk platform catalog --latest
```

The rendered Argo CD monitoring `Application` ignores differences in the generated Grafana admin password and the `checksum/secret` annotation derived from it. Argo CD renders Helm charts offline, so Helm `lookup` cannot read the existing Secret and the chart would otherwise generate a new password on every comparison.

The rendered Kyverno values pin `admissionController`, `backgroundController`, `cleanupController`, and `reportsController` to one replica. The chart leaves the last three replica values unset, and Argo CD server-side apply would otherwise remove `spec.replicas` from those Deployments and report the policies application as `OutOfSync`.

## Quick Start

1. Scaffold a configuration file (for Argo CD or Flux, with an optional Cell target):

```sh
tachyk platform init \
  --name acme-platform \
  --engine argocd \
  --cluster production \
  --with-cell staging \
  --with-backups \
  --repo-url https://github.com/acme/tachyk-platform-gitops.git
```

2. Validate the configuration against the published schema rules:

```sh
tachyk platform validate --config tachyk-platform.yaml
```

3. Render the GitOps repository and CI workflows:

```sh
tachyk platform render --config tachyk-platform.yaml --output ./platform-gitops
```

4. Detect manual drift in CI or locally:

```sh
tachyk platform render --config tachyk-platform.yaml --output ./platform-gitops --check
```

Use `--prune` on `tachyk platform render` to remove files previously listed in `platform-lock.json` that are no longer part of the rendered output.

### Input and Output Safety

`tachyk platform validate` rejects configuration values that could change the structure of rendered files: repository URLs, destination servers, hostnames, ACME email addresses, retention values, backup schedules, and bucket names must not contain quotes, line breaks, or other YAML control characters, and `spec.gitops.pathPrefix` must stay inside the repository. `tachyk platform render` refuses to write through symbolic links, and `--prune` never deletes files outside the output directory or through symbolic links, even if `platform-lock.json` was modified.

## Repository Layout

### Argo CD (`engine: argocd`)

- `bootstrap/argocd-values.yaml` — pinned `argo-cd` bootstrap values
- `argocd/project.yaml` — `AppProject` restricting allowed repositories
- `argocd/root-applicationset.yaml` — `ApplicationSet` targeting every configured cluster and Cell
- `targets/<name>/argocd/` — per-target Argo CD `Application` manifests with pinned Helm `targetRevision`
- `targets/<name>/manifests/` — shared Kustomize manifests for Grafana dashboard ConfigMaps, Kyverno policies, and Gateway API resources

### Flux (`engine: flux`)

- `bootstrap/flux-values.yaml` — pinned `flux2` bootstrap values
- `flux/gitrepository.yaml` — `GitRepository` source
- `targets/<name>/flux/` — per-target `HelmRepository`, pinned `HelmRelease`, and `Kustomization` manifests
- `targets/<name>/manifests/` — identical shared Kustomize manifests for dashboards, policies, and Gateway API resources

## Per-Cluster and Per-Cell Version Pinning & Upgrades

Each entry in `spec.targets` can set its own `packageVersion` (and optional `gateway` or `components` overrides). Preview an upgrade before applying it:

```sh
# Preview the full manifest diff for upgrading a single Cell from 1.0.0 to 1.1.0
tachyk platform diff --config tachyk-platform.yaml --to-version 1.1.0 --target staging-cell

# Upgrade only that Cell and re-render the GitOps repository
tachyk platform upgrade --config tachyk-platform.yaml --output ./platform-gitops --to-version 1.1.0 --target staging-cell

# Upgrade the entire fleet
tachyk platform upgrade --config tachyk-platform.yaml --output ./platform-gitops --to-version 1.1.0
```

## Live Argo CD and Flux Recordings

Two real terminal recordings from 2026-12-31 show separate single-node tachyk clusters running Argo CD v3.6.2 and Flux 2.10.2. The CLI was built from pull request commit `2bf0ee7b`, which is included in the change merged as `e60c242d`. Both recordings start on platform package 1.0.0, publish an upgrade to 1.1.0 through Git, and then scale Grafana outside Git to show drift correction.

| Engine | Recording | Result |
| --- | --- | --- |
| Argo CD | [Video](evidence/platform-packages-gitops/argocd-platform-packages.mp4), [asciinema cast](evidence/platform-packages-gitops/argocd-platform-packages.cast), [transcript](evidence/platform-packages-gitops/argocd-platform-packages.txt) | All 7 applications were Synced and Healthy on 1.0.0 and in the final check on 1.1.0. Argo CD self-heal restored Grafana from 3 replicas to 1. |
| Flux | [Video](evidence/platform-packages-gitops/flux-platform-packages.mp4), [asciinema cast](evidence/platform-packages-gitops/flux-platform-packages.cast), [transcript](evidence/platform-packages-gitops/flux-platform-packages.txt) | Both Kustomizations and all three HelmReleases were Ready on 1.0.0 and in the final check on 1.1.0. With drift detection enabled, Flux restored Grafana from 3 replicas to 1. |

Each recording ends with a separate status capture taken after the controllers settled. The [recording notes](evidence/platform-packages-gitops/README.md) list the commands, chart versions, Git commits, and transient states seen during the Argo CD run.

The test used two cluster-side additions that the platform packages do not render:

- A `kube-dns` Service in `kube-system` for the cluster DNS server, which the Loki gateway resolves at startup.
- A direct read-only ClusterRoleBinding for the Kyverno reports and background controllers, granting `get`, `list`, and `watch` on pods and workload resources. tachyk does not aggregate ClusterRoles, so without this binding the Kyverno `ValidatingPolicy` resources reported `RBACPermissionsGranted=False`.

## CI Templates

`tachyk platform render` generates CI pipelines according to `spec.ci.providers` (or `--ci none|github|gitlab|all`). Standalone copies also live under [`templates/ci/`](../templates/ci/README.md):

- **GitHub Actions**:
  - `.github/workflows/platform-validate.yml` — runs `tachyk platform validate` and `tachyk platform render --check` on every pull request and push. Pull request runs execute on ephemeral GitHub-hosted runners (`ubuntu-latest`) so untrusted pull request code never runs on persistent self-hosted hosts; pushes to the tracked branch use the runner labels from `spec.ci.runner`. The workflow has read-only `contents` permission and does not persist checkout credentials.
  - `.github/workflows/platform-upgrade-pr.yml` — runs on a weekly schedule or manual dispatch, executes `tachyk platform upgrade`, and opens a signed-off pull request when a newer catalog version is available. It reads the latest catalog version with `tachyk platform catalog --latest`, which prints only the version, passes the optional `target` dispatch input through an environment variable, and validates both values before use. `actions/checkout` is pinned to a commit SHA.
- **GitLab CI**:
  - `.gitlab-ci.yml` (template at `templates/ci/gitlab/platform-gitlab-ci.yml`) — validates configuration, checks drift, and provides a scheduled/manual upgrade preview job.

## Editions

Platform packages are available in the open-source core and in the Enterprise Edition.

### Core

The platform core is licensed under the [Apache License, Version 2.0](../LICENSE) and remains open source. It does not require a license key. It consists of:

- The `tachyk platform` CLI, with the `init`, `validate`, `catalog`, `render`, `diff`, and `upgrade` commands.
- The [platform configuration JSON Schema](../schemas/tachyk-platform.schema.json) for `tachyk-platform.yaml`.
- The base package: kube-prometheus-stack, Loki, Kyverno, Gateway API with ACME, optional Velero, and the tachyk web UI.
- The [CI templates](../templates/ci/README.md) for GitHub Actions and GitLab CI.

### Enterprise Edition

tachyk Enterprise Edition is a separate, proprietary commercial product that builds on the core. It adds:

- **Signed LTS channel**: a signed, hardened package channel with long-term support and backported fixes, software bills of materials (SBOM), vulnerability exploitability exchange (VEX) statements, and FIPS builds.
- **Staged fleet rollouts**: staged distribution of package versions across many clusters, with canary checks and rollback.
- **Compliance profile packages**: packages for the NIS2, SOC 2, and ISO 27001 compliance profiles.
- **Enterprise component packages**: packages for runtime security, SAML and SCIM, and signed audit.
- **Air-gapped offline bundles**: offline bundles for installing platform packages in environments without internet access.
- **Offline LTS bundles**: signed Enterprise LTS bundles containing binaries, container images, SPDX and CycloneDX SBOMs, and VEX statements. Air-gapped sites can verify the Enterprise signatures, Cosign signatures, and Rekor inclusion proofs without network access and reject rollback to an older bundle.

See [Licensing](../LICENSING.md) and the [Enterprise License Addendum](../LICENSE-ENTERPRISE.md) for details. For commercial licensing or evaluation, contact [licensing@tachyk.dev](mailto:licensing@tachyk.dev).

## Related Documentation

- [GitOps Compatibility (Argo CD, Flux, and Helm)](gitops.md)
- [Helm Compatibility Matrix](helm-compatibility.md)
- [Gateway API L7 Ingress and Automatic ACME TLS](gateway-api-acme.md)
- [Cells (Virtual Kubernetes Sub-Clusters)](cells.md)
- [Observability](observability.md)
