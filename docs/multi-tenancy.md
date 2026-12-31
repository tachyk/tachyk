# Strict Multi-Tenancy Enforcement

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

`tachyk` provides native, admission-time multi-tenancy enforcement combining `LimitRange` defaulting and bounds validation, `ResourceQuota` hard limits and live `status.used` accounting, Kubernetes Pod Security Standards (PSS), cross-namespace DNS/Service and `NetworkPolicy` isolation, and one-command tenant scaffolding.

## Admission Pipeline Order

Matching upstream Kubernetes admission ordering, every Pod and PersistentVolumeClaim create/update passes through:

1. **Pod Security Standards (PSS)** validation (`privileged`, `baseline`, or `restricted`).
2. **`LimitRange` mutation and bounds validation** (`Container`, `Pod`, and `PersistentVolumeClaim`).
3. **`ResourceQuota` evaluation** against the mutated object (including net delta checks on `PUT`/`PATCH`).
4. **Live `ResourceQuota.status.hard` and `ResourceQuota.status.used` reconciliation** on every create, update, delete, and Pod termination (`Succeeded` / `Failed`).

## ResourceQuota Enforcement

Supported `v1/ResourceQuota` hard limits:

- **Compute**: `pods`, `requests.cpu` (`cpu`), `requests.memory` (`memory`), `limits.cpu`, `limits.memory`, `requests.ephemeral-storage`, `limits.ephemeral-storage`, extended resources (`requests.<domain>/<res>`, `limits.<domain>/<res>`).
- **Storage**: `persistentvolumeclaims`, `requests.storage`, and per-StorageClass limits (`<class>.storageclass.storage.k8s.io/persistentvolumeclaims` and `.../requests.storage`).
- **Object counts**: `count/pods`, `count/services`, `services.nodeports`, `services.loadbalancers`, `count/secrets`, `count/configmaps`, `count/replicationcontrollers`, `count/resourcequotas`, and generic `count/<plural>.<group>`.

Over-quota admissions are rejected with HTTP `403 Forbidden` and a standard Kubernetes status message:

```text
exceeded quota: <name>, requested: <resource>=<qty>, used: <resource>=<qty>, limited: <resource>=<qty>
```

## LimitRange Defaulting and Bounds

`v1/LimitRange` supports all three Kubernetes limit scopes:

- **`Container`**: injects `default` (limits) and `defaultRequest` (requests) into `containers` and `initContainers` before quota evaluation, and enforces `min`, `max`, and `maxLimitRequestRatio`.
- **`Pod`**: validates aggregate effective Pod resource totals (`max(sum(containers), max(initContainers))`) against `min`, `max`, and `maxLimitRequestRatio`.
- **`PersistentVolumeClaim`**: injects `defaultRequest.storage` / `default.storage` when omitted and validates `min`, `max`, and `maxLimitRequestRatio` on `spec.resources.requests.storage`.

Violations are rejected with HTTP `403 Forbidden`.

## Hard Namespace Isolation (`--multi-tenancy-isolation`)

Start the control plane with cluster-wide strict multi-tenancy isolation:

```bash
tachyk serve --k8s-http 0.0.0.0:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt --multi-tenancy-isolation
```

Or opt in per namespace using a label or annotation:

```yaml
metadata:
  name: team-alpha
  labels:
    tachyk.dev/tenant-isolation: strict
    pod-security.kubernetes.io/enforce: restricted
```

When isolation is active (cluster-wide or per namespace):

- **Cross-namespace DNS discovery is blocked by default**: Pod queries for `<svc>.<other-ns>.svc.cluster.local` return `NXDOMAIN` unless an explicit `NetworkPolicy` permits cross-namespace access (`kube-system` remains reachable for cluster DNS).
- **Cross-namespace traffic is denied by default** in `NetworkPolicyEngine` unless explicitly permitted by a `NetworkPolicy`, while same-namespace Pod-to-Pod traffic continues to work.
- **Pod Security Standards** are enforced at admission. An explicit
  `pod-security.kubernetes.io/enforce` label on the namespace takes precedence,
  including for isolated tenant namespaces. When that label is omitted,
  non-exempt namespaces use `--pod-security-default-level` (default
  `restricted`). Isolated tenant namespaces use `baseline` if the cluster
  default is set to `privileged` and the namespace has no explicit label.
  See [Secure Product Defaults](security/secure-defaults.md).
  - `baseline`: blocks `privileged: true`, `hostNetwork`, `hostPID`, `hostIPC`, `hostPath` volumes, `hostPort`, `procMount: Unmasked`, `seccompProfile.type: Unconfined`, and dangerous capabilities.
  - `restricted`: enforces all `baseline` rules plus `allowPrivilegeEscalation: false`, `runAsNonRoot: true` (`runAsUser != 0`), `capabilities.drop: ["ALL"]` (only `NET_BIND_SERVICE` may be added), and restricted volume types.

## Scaffolding a Tenant with `tachyk tenant create`

Create a fully isolated tenant namespace in one atomic operation (with automatic rollback on error):

```bash
tachyk tenant create acme \
  --cpu 4 \
  --memory 8Gi \
  --pods 20 \
  --storage 50Gi \
  --pod-security restricted \
  --k8s-url http://127.0.0.1:6443
```

This provisions six coordinated objects:

1. `Namespace/acme` labeled with `tachyk.dev/tenant-isolation: strict` and `pod-security.kubernetes.io/enforce: restricted`.
2. `ResourceQuota/acme-quota` enforcing CPU, memory, Pod, PVC, storage, Service, Secret, and ConfigMap hard limits.
3. `LimitRange/acme-limits` providing default container requests/limits, min/max bounds, `maxLimitRequestRatio`, and PVC storage bounds.
4. `NetworkPolicy/default-deny-cross-namespace` allowing same-namespace traffic and `kube-system` DNS (UDP/TCP 53) while denying cross-namespace ingress and egress.
5. `Role/acme-tenant-admin` scoped to namespace workloads and read-only quota/limit inspection.
6. `RoleBinding/acme-tenant-admin` binding `--subject` (default `acme-admin`) to `acme-tenant-admin`.

Use `--dry-run` to inspect the generated JSON manifest bundle without contacting the API server.
