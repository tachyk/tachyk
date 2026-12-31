# GitOps Compatibility (Argo CD, Flux, and Helm)

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

`tachyk`'s Kubernetes HTTP API server (`tachyk serve --k8s-http`) implements the API machinery primitives required by Argo CD, Flux, and Helm v3 controllers out of the box.

## Verified Kubernetes API Primitives

| Primitive | Details |
| --- | --- |
| CRD registration (`apiextensions.k8s.io/v1`) | Full CRD `POST`/`PUT`/`PATCH` (including Server-Side Apply), OpenAPI v3 schema pruning/defaults/validation, `Established=True` and `NamesAccepted=True` status conditions, and multi-version storage migration. |
| Dynamic API discovery | `/apis`, `/apis/<group>`, `/apis/<group>/<version>`, aggregated discovery (`APIGroupDiscoveryList`), and `/openapi/v2` + `/openapi/v3` update live as CRDs are installed or removed. |
| Custom Resource CRUD & `/status` | Namespaced and cluster-scoped CR CRUD, `/status` subresource `GET`/`PUT`/`PATCH` with `dryRun=All` support, `metadata.generation` increments on spec changes, and `status` + immutable metadata preservation on main-resource `PUT`/`PATCH` when `subresources.status` is enabled. |
| Server-Side Apply (SSA) | `PATCH` with `application/apply-patch+yaml` and `application/apply-patch+json`, create-if-not-exists, `fieldManager` ownership tracking in `metadata.managedFields`, 409 conflict detection, `force=true` ownership takeover, field pruning, and `dryRun=All` server-side diff. |
| Watch streams | Streaming `?watch=true` over HTTP/1.1 and HTTP/2 with `resourceVersion` resume, `allowWatchBookmarks=true` (`BOOKMARK` frames), `sendInitialEvents`, `timeoutSeconds`, and `labelSelector`/`fieldSelector` filtering. |
| Finalizers | `DELETE` sets `metadata.deletionTimestamp` and retains the object while `metadata.finalizers` is non-empty; removing finalizers via `PUT`/`PATCH` purges the object and emits a `DELETED` watch event. |
| Helm v3 storage | Native `v1/Secret` storage for `sh.helm.release.v1.<name>.v<rev>` (`type: helm.sh/release.v1`) with label selectors (`owner=helm,name=...,status=deployed`). |

## Running Argo CD on `tachyk`

Start `tachyk` with the Kubernetes HTTP API enabled:

```sh
tachyk serve --data-dir /var/lib/tachyk --scheduler --k8s-http 0.0.0.0:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt
```

Install Argo CD using standard manifests with Server-Side Apply:

```sh
kubectl create namespace argocd
kubectl apply --server-side -n argocd -f https://raw.githubusercontent.com/argoproj/argo-cd/stable/manifests/install.yaml
```

Example `Application` manifest using Server-Side Apply and self-heal:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: guestbook
  namespace: argocd
  finalizers:
    - resources-finalizer.argocd.argoproj.io
spec:
  project: default
  source:
    repoURL: https://github.com/argoproj/argocd-example-apps.git
    targetRevision: HEAD
    path: guestbook
  destination:
    server: https://kubernetes.default.svc
    namespace: default
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
    syncOptions:
      - ServerSideApply=true
```

## Running Flux and Helm on `tachyk`

Bootstrap Flux controllers or apply Flux CRDs directly via Server-Side Apply:

```sh
flux install --export | kubectl apply --server-side -f -
```

Example `Kustomization` and `HelmRelease`:

```yaml
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: apps
  namespace: flux-system
spec:
  interval: 5m
  path: ./clusters/prod/apps
  prune: true
  sourceRef:
    kind: GitRepository
    name: flux-system
---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: podinfo
  namespace: flux-system
spec:
  interval: 5m
  chart:
    spec:
      chart: podinfo
      version: "6.7.0"
      sourceRef:
        kind: HelmRepository
        name: podinfo
```

Helm v3 releases store state directly in Kubernetes Secrets (`sh.helm.release.v1.*`) and work unchanged:

```sh
helm repo add podinfo https://stefanprodan.github.io/podinfo
helm upgrade --install podinfo podinfo/podinfo --namespace default
```

## Verification

Integration tests in `crates/tachyk-compat/tests/gitops_compat.rs` exercise both full reconciliation lifecycles end-to-end against the live HTTP API shim:

- **Argo CD**: CRD installation (`applications.argoproj.io`, `appprojects.argoproj.io`), `/apis` discovery, SSA YAML create-if-not-exists, Watch stream with `resourceVersion` + `allowWatchBookmarks=true`, `/status` subresource updates + `dryRun=All`, SSA 409 conflict & `force=true` drift self-heal preserving `.status`, and finalizer-protected deletion.
- **Flux & Helm**: SSA CRD installation (`kustomizations.kustomize.toolkit.fluxcd.io`, `helmreleases.helm.toolkit.fluxcd.io`), `dryRun=All` server-side diff, `labelSelector` + `fieldSelector` queries, Helm v3 `sh.helm.release.v1.*` Secret storage, `/status` preservation on spec re-apply, and finalizer deletion.

## Versioned Platform Packages

To manage Argo CD or Flux for one cluster or a fleet from a single declarative file, use [`tachyk platform`](platform-packages.md). It renders deterministic, version-pinned GitOps repositories with per-cluster and per-Cell package versions, drift checks, and CI templates for validation and upgrade pull requests. The core CLI, schema, base package, and CI templates are licensed under Apache-2.0. See [Platform package editions](platform-packages.md#editions) for the features added by the Enterprise Edition.

Live reconciliation of the rendered platform packages depends on the Kubernetes API compatibility fixes in this repository: `/openapi/v2` serves the protobuf document that client-go requests, `ObjectMeta` declares `finalizers`, and built-in schemas preserve unknown fields. Without those, Argo CD reports applications as `Unknown` during server-side diff. See [Platform packages](platform-packages.md).

The [live platform package recordings](platform-packages.md#live-argo-cd-and-flux-recordings) show Argo CD and Flux deploying package 1.0.0, upgrading to 1.1.0, and correcting drift.
