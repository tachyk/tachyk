# Kubernetes 1.38 API Conformance

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

This document records the measured Kubernetes 1.38 API conformance verification
for `tachyk` and provides instructions for running the official CNCF
`hydrophone` conformance suite on a bare-metal or Linux VM cluster.

## Verification Summary

| Suite | Command | Result |
| --- | --- | --- |
| Rust API Conformance Suite (earlier run; current file has 23 tests) | `cargo test -p tachyk-compat --test conformance_suite` | **18 / 18 passed** (0 failed) |
| Live `tachyk serve` HTTP/1.1 + HTTP/2 Suite | `./scripts/k8s-conformance-live.sh target/debug/tachyk` | **58 / 58 passed** (0 failed) |
| `tachyk-compat` Crate Suite (earlier run) | `cargo test -p tachyk-compat` | **46 / 46 passed** (0 failed) |
| Kubernetes Full Cluster E2E, 2026-12-26 | `hydrophone --kubeconfig ... --conformance` | **467 / 467 passed** (0 failed) |
| Kubernetes Full Cluster E2E, 2026-12-28 | `hydrophone --kubeconfig ... --conformance` | **394 / 467 passed** (73 failed) |
| Kubernetes Full Cluster E2E, 2026-12-29 | `hydrophone --kubeconfig ... --conformance` | **463 / 467 passed** (4 failed) |
| Kubernetes Full Cluster E2E, 2026-12-30 | `hydrophone --kubeconfig ... --conformance` | **465 / 467 passed** (2 failed) |
| Kubernetes Full Cluster E2E, 2026-12-30 | `hydrophone --kubeconfig ... --conformance` | **461 / 467 passed** (6 failed) |
| Kubernetes Full Cluster E2E, 2026-12-30 (latest complete run) | `hydrophone --kubeconfig ... --conformance` | **467 / 467 passed** (0 failed) |

### Recorded full-cluster runs

The recorded runs used `hydrophone` with `registry.k8s.io/conformance:v1.38.0`
(`--conformance`, 467 `[Conformance]` specs out of 3,303 e2e specs).

<!-- conformance-history:start -->
Recorded runs of `Kubernetes v1.38.0 [Conformance]` with `hydrophone` and `registry.k8s.io/conformance:v1.38.0`.
This block is generated from [conformance-history.json](conformance-history.json) by
`cargo xtask conformance-report`; do not edit it by hand.

| # | Date (UTC) | Commit | tachyk build | Cluster | Passed | Failed | Skipped | Total |
| ---: | --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| 1 | 2026-12-25 23:08 to 2026-12-26 00:30 | not recorded | v0.4.0 | 3-node Scaleway `DEV1-L`, Ubuntu 24.04, VXLAN overlay | 467 | 0 | 0 | 467 |
| 2 | 2026-12-28 09:13 to 11:03 | not recorded | development build with the fixes from [PR #80](https://github.com/tachyk/tachyk/pull/80) | 3-node Hetzner Cloud, Ubuntu 24.04, VXLAN overlay | 394 | 73 | 0 | 467 |
| 3 | 2026-12-29 19:59 to 21:39 | [`79d6b15625d2`](https://github.com/tachyk/tachyk/commit/79d6b15625d29da7c3ca42aff97b956141b92da4) | development build (0.5.0) | 3-node Hetzner Cloud cpx32, Ubuntu 24.04, VXLAN overlay | 463 | 4 | 0 | 467 |
| 4 | 2026-12-29 23:27 to 2026-12-30 01:05 | [`96a3d5cf8bef`](https://github.com/tachyk/tachyk/commit/96a3d5cf8bef9b2af39ea1bd21bf17250d4db194) | development build (0.5.0) | 3-node Hetzner Cloud cpx32, Ubuntu 24.04, VXLAN overlay | 465 | 2 | 0 | 467 |
| 5 | 2026-12-30 02:00 to 03:57 | [`22bca72a555e`](https://github.com/tachyk/tachyk/commit/22bca72a555e2c839210a12112847148a9f88368) | development build (0.5.0) | 3-node Hetzner Cloud cpx32, Ubuntu 24.04, VXLAN overlay | 461 | 6 | 0 | 467 |
| 6 | 2026-12-30 10:18 to 11:41 | [`53362dccabcd`](https://github.com/tachyk/tachyk/commit/53362dccabcddc1924bb444618cac11f98c7077c) | development build (0.5.0) | 3-node Hetzner Cloud cpx32, Ubuntu 24.04, VXLAN overlay | 467 | 0 | 0 | 467 |

<details>
<summary>Run 3: 4 failed spec(s)</summary>

- [It] [sig-apps] Daemon set should rollback without unnecessary restarts [Conformance] [Serial]
- [It] [sig-auth] Projected PodCertificate [FeatureGate:PodCertificateRequest] [FeatureGate:ClusterTrustBundle] [FeatureGate:ClusterTrustBundleProjection] should allow server and client pods to establish an mTLS connection [MinimumKubeletVersion:1.37] [Conformance]
- [It] [sig-node] ImageVolume should succeed with pod and pull policy of Always [LinuxOnly] [MinimumKubeletVersion:1.35] [Conformance]
- [It] [sig-scheduling] SchedulerPredicates validates that NodeSelector is respected if not matching [Conformance] [Serial]

</details>

<details>
<summary>Run 4: 2 failed spec(s)</summary>

- [It] [sig-apps] Deployment deployment should support proportional scaling [Conformance]
- [It] [sig-apps] StatefulSet Basic StatefulSet functionality [StatefulSetBasic] should have a working scale subresource [Conformance]

</details>

<details>
<summary>Run 5: 6 failed spec(s)</summary>

- [It] [sig-auth] Projected PodCertificate [FeatureGate:PodCertificateRequest] [FeatureGate:ClusterTrustBundle] [FeatureGate:ClusterTrustBundleProjection] MaxExpirationSeconds validations should issue certificate with default life time (24h) when MaxExpirationSeconds is not set [MinimumKubeletVersion:1.37] [Conformance]
- [It] [sig-auth] Projected PodCertificate [FeatureGate:PodCertificateRequest] [FeatureGate:ClusterTrustBundle] [FeatureGate:ClusterTrustBundleProjection] should allow server and client pods to establish an mTLS connection [MinimumKubeletVersion:1.37] [Conformance]
- [It] [sig-node] Container Lifecycle Hook when create a pod with lifecycle hook should execute poststart http hook properly [Conformance] [NodeConformance]
- [It] [sig-node] Container Lifecycle Hook when create a pod with lifecycle hook should execute prestop exec hook properly [Conformance] [NodeConformance]
- [It] [sig-node] Probing container should *not* be restarted with a GRPC liveness probe [Conformance] [NodeConformance]
- [It] [sig-node] Probing container should *not* be restarted with a tcp:8080 liveness probe [Conformance] [NodeConformance]

</details>
<!-- conformance-history:end -->

When this history was first published, the 28 December 2026 run was the
latest complete run on record; the generated table above always ends with the
latest recorded run. Conformance fixes
merged later on 28 December 2026 ([PR #82](https://github.com/tachyk/tachyk/pull/82),
[#85](https://github.com/tachyk/tachyk/pull/85), [#89](https://github.com/tachyk/tachyk/pull/89),
[#91](https://github.com/tachyk/tachyk/pull/91), [#92](https://github.com/tachyk/tachyk/pull/92),
[#93](https://github.com/tachyk/tachyk/pull/93), [#94](https://github.com/tachyk/tachyk/pull/94))
were checked with partial reruns of the failing groups; the partial rerun after
PR #89 (16:30 to 16:47 UTC) still had 3 failing specs in the Services, DNS and
preemption groups. The full run on 29 December 2026 tested commit
[`79d6b15625d29da7c3ca42aff97b956141b92da4`](https://github.com/tachyk/tachyk/commit/79d6b15625d29da7c3ca42aff97b956141b92da4)
from 19:59:59 to 21:39:45 UTC. The SHA-256 of the tested binary, verified on all
three nodes, was
`7926bf3ce5a3a1b167418a43c74a1ec8ec1df5c6b951d0db4b50de45ddeecec6`.

The full run on 30 December 2026 tested commit
[`96a3d5cf8bef9b2af39ea1bd21bf17250d4db194`](https://github.com/tachyk/tachyk/commit/96a3d5cf8bef9b2af39ea1bd21bf17250d4db194)
from 23:27:36 UTC on 29 December 2026 to 01:05:18 UTC on 30 December 2026.
The SHA-256 of the tested binary, verified on all three nodes, was
`7a2849c5644a8e2de4370b9a8e276250efa8b66d22887e5eb1a51352a9e0dc7c`.


The next full run on 30 December 2026 tested commit
[`22bca72a555e2c839210a12112847148a9f88368`](https://github.com/tachyk/tachyk/commit/22bca72a555e2c839210a12112847148a9f88368)
from 02:00:02 to 03:57:19 UTC. The SHA-256 of the tested binary, verified on all
three nodes, was
`36e0244f765a813f7bfc0f46f15c9d0e5ea216e4de8a0acd332bac8e29f33c41`.
The two specs that failed on `96a3d5c` passed in this run. Six other specs failed.
An isolated rerun of those six on the same binary passed the two Projected
PodCertificate specs and the two lifecycle hook specs, and failed the tcp:8080
and GRPC liveness specs.


The full run on 30 December 2026 tested commit
[`53362dccabcddc1924bb444618cac11f98c7077c`](https://github.com/tachyk/tachyk/commit/53362dccabcddc1924bb444618cac11f98c7077c)
from 10:18:27 to 11:41:41 UTC. The SHA-256 of the tested binary, verified on all
three nodes, was
`ad892d8301c417ba80f08df5ab9267827472feb84a9dba4b4c3695278d24606e`.
All 467 conformance specs passed. This run is on main, not a release, and it is
not CNCF-certified.

Passing conformance specs is not CNCF certification; tachyk is not a
CNCF-certified Kubernetes distribution.

## Automated conformance history

The full-cluster history above is maintained by repository tooling instead of
manual edits.

### Recording a run

`cargo xtask conformance-report` reads the JUnit XML report written by
`hydrophone` (or by sonobuoy, which stores the same e2e JUnit format) and
records the result:

```bash
cargo xtask conformance-report \
  --junit ./conformance-results/junit_01.xml \
  --commit "$(git rev-parse HEAD)" \
  --version "development build" \
  --date "2026-12-29 10:00 to 12:00" \
  --infra "3-node Hetzner Cloud cpx32, Ubuntu 24.04, VXLAN overlay"
```

Only test cases whose name contains `[Conformance]` are counted. A spec is
failed when it has a `<failure>` or `<error>` element, skipped when it has a
`<skipped>` element, and passed otherwise. The command then:

- appends one record (date, commit, tachyk build, cluster description, passed,
  failed, skipped, total, and the failed and skipped spec names) to
  [conformance-history.json](conformance-history.json);
- regenerates the history block between the `conformance-history` markers and
  the full-cluster rows of the verification summary in this document, with the
  failed and skipped spec names of each run in collapsed `<details>` lists.

Recording the same commit, date, and result twice does not add a duplicate.
`--dry-run` writes previews to `target/conformance-report/` (or `--out-dir`)
without touching the repository files. `--check` fails when this document and
the history file disagree, and `cargo xtask check` runs it. `--render`
regenerates this document from the history file.

### Nightly and release runs

The `conformance-history` workflow
([`.github/workflows/conformance-history.yml`](../.github/workflows/conformance-history.yml))
runs the full suite every night on `main` (02:17 UTC daily), on every pushed
release tag (`v*`), and on manual dispatch. It runs exclusively on the
persistent trusted self-hosted runners (`[self-hosted, Linux, X64, hetzner, tachyk]`)
with `concurrency: 1` and the `conformance` GitHub Environment:

1. `cargo xtask conformance-lab sweep --max-age-hours 6` deletes any stale
   `tachyk-conformance=nightly-*` servers older than 6 hours and orphaned
   nightly SSH keys while enforcing deletion guards that refuse to touch
   permanent hosts, runner hosts (`hetzner-*`, `eph-*`), manual release
   clusters (`v060-rc-*`), or protected SSH keys.
2. It builds `tachyk` from the checked-out commit.
3. `cargo xtask conformance-lab provision` creates a temporary SSH key and
   three Hetzner Cloud servers (`conformance-nightly-<run_id>-cp1/w1/w2`,
   shared-CPU `cpx32`, Ubuntu 24.04), all labeled
   `tachyk-conformance=nightly-<run_id>`.
4. `cargo xtask conformance-lab run` installs the build, initializes cluster
   PKI (`tachyk cert init`), secrets-at-rest encryption (`tachyk secrets keygen`),
   and RBAC with a per-run random bearer token, starts one control plane and
   two mTLS workers with the VXLAN overlay (the admin kubeconfig is written with
   mode `0600`; the original umask is restored before starting the agent and
   network processes), waits for three Ready nodes, checks
   DNS with a restricted preflight pod (retrying once after 15 seconds),
   and runs `hydrophone --conformance` with
   `registry.k8s.io/conformance:v1.38.0`. If the diagnostic preflight still fails, the lab logs a warning
   and continues with the full suite so that conformance results and failed
   specs are recorded. The run still fails if `hydrophone` produces no JUnit
   report.
5. `cargo xtask conformance-lab collect` downloads `junit_01.xml`, `e2e.log`,
   and the hydrophone log, which are uploaded as workflow artifacts.
6. `cargo xtask conformance-report` records the result. When the result
   (counts and failed or skipped spec names) differs from the latest recorded
   run, the workflow pushes a `docs/conformance-history-*` branch and opens a
   pull request against `main`. When the result is unchanged, no pull request
   is opened.
7. If any conformance spec fails, the workflow opens or updates a single GitHub
   issue titled `Nightly conformance failures` listing the commit, run URL, and
   failed spec names. A subsequent passing run closes that issue automatically.
8. `cargo xtask conformance-lab cleanup` always runs (`if: always()`),
   including after failures or cancellation. It deletes every server and SSH
   key carrying this run's label through the Hetzner API (subject to the same
   deletion guards) and fails if any remain.

A manual dispatch with `dry_run` enabled (the default for manual runs) creates
no servers. It feeds the committed fixture
`xtask/fixtures/junit_conformance_fixture.xml` through the report command in
`--dry-run` mode and never opens a pull request.

Estimated cloud cost: each full nightly run provisions 3 x `cpx32` servers in
`fsn1` for approximately 2 hours (~EUR 0.34 net / ~EUR 0.41 gross per run at
Hetzner hourly `cpx32` rates).

Required configuration:

| Name | Kind | Purpose |
| --- | --- | --- |
| `HCLOUD_TOKEN` | Environment secret (`conformance`) | Hetzner Cloud API token scoped exclusively to the `conformance` GitHub Environment (deployment branch policy restricted to branch `main` and tags `v*`), never available to pull requests. |
| `GITHUB_TOKEN` | Built-in token | Pushes the docs branch, opens the pull request when results change, and updates the `Nightly conformance failures` issue. |

### Pull request conformance subset

Untrusted `pull_request` workflows never receive `HCLOUD_TOKEN` and never run
on persistent runners. When a pull request touches runtime, volume, networking,
Kubernetes API compatibility, CLI, or security code, the `conformance-pr`
workflow ([`.github/workflows/conformance-pr.yml`](../.github/workflows/conformance-pr.yml))
runs on an ephemeral per-job Hetzner VM
(`[self-hosted, Linux, X64, hetzner, tachyk-ephemeral]`) with zero cloud
credentials.

Running a rootful single-node `hydrophone` cluster directly on
`tachyk-ephemeral` VMs is intentionally not feasible: the ephemeral runner
image locks out `root` (`disable_root: true`, `passwd --lock root`, no
`sudo`, no `crun`, no `CAP_SYS_ADMIN`/`CAP_NET_ADMIN`) to isolate
untrusted PR code. Instead, `conformance-pr` executes the closest feasible
unprivileged subset on the VM:

- Live `tachyk serve` Kubernetes 1.38 HTTP/1.1 + HTTP/2 API conformance suite
  (`./scripts/k8s-conformance-live.sh`)
- `tachyk-compat` API, lifecycle, probe, CRD OpenAPI, and parity suites
  (`conformance_suite`, `k8s_parity`)
- `tachyk-agent` volume, `subPath`/variable expansion, lifecycle, and
  workload isolation suites (`linux_ns_volumes`, `agent_e2e`,
  `workload_isolation`, `p0_workloads`)
- `tachyk-net` DNS, CNI, Service, and NetworkPolicy suites
  (`dns_conformance`, `cni_conformance`, `network_policy_conformance`,
  `net_e2e`)

## Measured Test Categories

### 1. Health, Discovery, and OpenAPI v2
- `GET /healthz`, `/livez`, `/readyz` (`200 ok`, exempt from RBAC)
- `GET /version` (`major: "1"`, `minor: "38"`, `gitVersion: "v1.38.0-tachyk"`)
- `GET /api` (`APIVersions`), `GET /api/v1` (`APIResourceList` covering core resources including `ReplicationController` plus `/status` and `/scale` subresources)
- `GET /apis` (`APIGroupList`), `GET /apis/{group}` (`APIGroup`), and `GET /apis/{group}/{version}` (`APIResourceList`) for `apps/v1`, `batch/v1`, `discovery.k8s.io/v1`, `apiextensions.k8s.io/v1`, `admissionregistration.k8s.io/v1`, `networking.k8s.io/v1`, and `gateway.networking.k8s.io/v1`
- `GET /openapi/v2` Swagger 2.0 schema covering built-in resources and dynamically registered CRDs

### 2. Resource Lifecycle, Selectors, and Validation
- Full `POST` (`201`), `GET` (`200`), `LIST` (`200`), `PUT` (`200`), `PATCH` (`200`/`201`), and `DELETE` (`200`, repeat `404`) lifecycle across 17 built-in core, `apps/v1`, and `batch/v1` resources
- `labelSelector` and `fieldSelector` (`=`, `==`, `!=`) filtering on `LIST`
- Error semantics: duplicate `POST` -> `409 AlreadyExists`, `PUT` on missing object -> `404 NotFound`, `POST`/`PUT` namespace mismatch -> `400 BadRequest`, `PUT` name mismatch -> `400 BadRequest`, unknown path -> `404 NotFound`, unsupported method -> `405 MethodNotAllowed`

### 3. Optimistic Concurrency, Watch Streaming, and Bookmarks
- Strictly monotonic `metadata.resourceVersion` across `POST`, `PUT`, `PATCH`, `PUT /status`, and `DELETE`
- Stale `metadata.resourceVersion` on `PUT` and `PUT /status` returns `409 Conflict`
- `PUT` preserves `metadata.uid` and `metadata.creationTimestamp`
- Streaming watch (`?watch=true`) emits distinct `ADDED`, `MODIFIED`, and `DELETED` JSON frames
- `resourceVersion` resume avoids replaying older objects; `allowWatchBookmarks=true` emits periodic `BOOKMARK` frames

### 4. `/status` Subresource Isolation and All 4 PATCH Content Types
- `PUT /status` and `PATCH /status` update only `.status` while preserving `.spec` and `.metadata.labels`
- Main-resource `PUT` preserves existing `.status` when the resource enables the `/status` subresource
- `application/merge-patch+json` (RFC 7386)
- `application/strategic-merge-patch+json` (Kubernetes list merge keys)
- `application/json-patch+json` (RFC 6902 `add`, `replace`, `remove`, `test`; failed `test` returns `422 Unprocessable Entity`)
- `application/apply-patch+json` and `application/apply-patch+yaml` (Server-Side Apply with `metadata.managedFields`, cross-manager `409 Conflict`, and `force=true` ownership transfer)

### 5. Dynamic CRDs, RBAC, CEL Admission, and Webhooks
- Dynamic `CustomResourceDefinition` registration updates `/apis`, `/apis/{group}`, `/apis/{group}/{version}`, `/openapi/v2`, CRUD, `/status`, and watch streams live
- AuthN and RBAC: missing/invalid token -> `401 Unauthorized`, read-only `viewer` -> `200` on `GET` and `403 Forbidden` on `POST`, `admin` -> `201 Created`
- In-process Rust CEL `ValidatingAdmissionPolicy` allow/deny enforcement
- External `MutatingWebhookConfiguration` RFC 6902 JSONPatch mutation on `POST`

### 6. Networking, Metrics, and HTTP/2 (`h2c`)
- `networking.k8s.io/v1` `NetworkPolicy` CRUD and `NetworkPolicyEngine` default-deny / label-based ingress evaluation
- `gateway.networking.k8s.io/v1` `GatewayClass`, `Gateway`, and `HTTPRoute` CRUD and `GatewayRouter` host/path resolution
- Prometheus `GET /metrics` exposing `tachyk_http_requests_total`, `tachyk_store_revision`, and `tachyk_watch_active_streams`
- Concurrent multiplexed HTTP/2 (`h2c`) client compatibility verified with both `hyper` HTTP/2 and `curl --http2-prior-knowledge`

## API Edge Cases Fixed During Verification

1. **Watch `ADDED` vs `MODIFIED` classification**: `WatchHub::spawn_pump` previously emitted `MODIFIED` for all store puts; it now tracks live keys and emits `ADDED` for newly created objects and `MODIFIED` for updates.
2. **Optimistic concurrency and `PUT` semantics**: `PUT` on missing resources now returns `404 NotFound`; stale `metadata.resourceVersion` on `PUT` and `PUT /status` returns `409 Conflict`; main-resource `PUT` preserves `metadata.uid`, `metadata.creationTimestamp`, and existing `.status`.
3. **Name and namespace mismatch validation**: `POST` and `PUT` reject body `metadata.name` or `metadata.namespace` values that disagree with the request URL with `400 BadRequest`.
4. **RFC 6902 JSON Patch on `PATCH` and `PATCH /status`**: Added `application/json-patch+json` support returning `422 Unprocessable Entity` when a patch operation (such as `test`) fails.
5. **Single-group discovery**: Added `GET /apis/{group}` returning `APIGroup` for built-in and dynamic CRD groups.
6. **`fieldSelector` support**: Added `fieldSelector` filtering (`=`, `==`, `!=`) on collection `LIST` endpoints.

### 8. Finalizers, Garbage Collection, and Namespace Lifecycle
- `DELETE` on resources with non-empty `metadata.finalizers` sets RFC 3339 `metadata.deletionTimestamp`, returns `200 OK` with the updated object, and emits a `MODIFIED` watch event
- `PUT` or `PATCH` clearing `metadata.finalizers` on an object with `deletionTimestamp` immediately finalizes deletion and emits `DELETED`
- `ownerReferences` garbage collection supports `propagationPolicy` (`Background`, `Foreground`, `Orphan`) via query parameter or `DeleteOptions` body while respecting dependents' own finalizers
- System namespaces (`default`, `kube-system`, `kube-public`, `kube-node-lease`) reject deletion with `403 Forbidden`; deleting a user namespace transitions `status.phase` to `Terminating`, purges namespaced resources (respecting finalizers), and removes the namespace once clear

### 9. Pod & Service Streaming Subresources and WebSocket `v5.channel.k8s.io`
- `GET /api/v1/namespaces/{ns}/pods/{name}/log` supporting `container`, `tailLines`, `sinceSeconds`, `timestamps`, and `follow=true` backed by `PodLogRegistry`
- `GET` / `POST` `/pods/{name}/exec`, `/attach`, and `/portforward` with RFC 6455 HTTP/1.1 WebSocket upgrade, `Sec-WebSocket-Protocol` negotiation (`v5.channel.k8s.io`, `v4.channel.k8s.io`, `channel.k8s.io`, `portforward.k8s.io`), multiplexed stdout/stderr/error/close channels (including channel `255` per KEP-4006), and `400 BadRequest` for non-upgrade probes
- `/services/{name}/proxy` and `/pods/{name}/proxy` (with optional subpath and query forwarding) resolving live backing endpoints and returning `503 ServiceUnavailable` when no ready endpoint exists

### 10. `discovery.k8s.io/v1` `EndpointSlice`, Service Networking, and Cluster DNS
- Deterministic `Service` `spec.clusterIP` allocation from configurable `ServiceCIDR` (default `10.96.0.0/12`), headless `clusterIP: None` handling, and `NodePort` allocation (`30000-32767`)
- Automatic `v1/Endpoints` and `discovery.k8s.io/v1` `EndpointSlice` synchronization from `Service.spec.selector` and `Pod` mutations
- Live synchronization into `tachyk-net` `EndpointRegistry` serving in-cluster RFC 1035 UDP DNS resolution for `<svc>.<ns>.svc.cluster.local` (both ClusterIP and headless A/SRV records)

### 11. Apps & Batch Controllers, `/scale` Subresource, and `ControllerRevision`
- `autoscaling/v1` `Scale` subresource (`GET`, `PUT`, `PATCH`) on `deployments`, `replicasets`, `statefulsets`, and `replicationcontrollers`, advertised in discovery and `/openapi/v2`
- `v1/replicationcontrollers` (shortName `rc`) and `apps/v1/controllerrevisions` registered in discovery, OpenAPI v2, and store persistence
- Deterministic controller reconciliation loops in `tachyk-compat/src/controllers.rs`:
  - `ReplicaSet` and `ReplicationController` replica convergence, owned Pod creation/deletion with `ownerReferences`, and `status.replicas` / `readyReplicas` / `availableReplicas` / `observedGeneration`
  - `Deployment` managed `ReplicaSet`s with `pod-template-hash` and `deployment.kubernetes.io/revision`, RollingUpdate (`maxSurge` / `maxUnavailable`) and Recreate rollouts, revision rollback, and `Available` / `Progressing` conditions
  - `StatefulSet` ordered ordinal Pods (`<name>-0`, `<name>-1`, ...), `ControllerRevision` snapshots, `volumeClaimTemplates` PVC materialization, and reverse-ordinal scale-down
  - `DaemonSet` per-node Pod scheduling honoring `nodeSelector` with automatic node-add/node-delete reconciliation
  - `Job` (`completions`, `parallelism`, `backoffLimit`, `activeDeadlineSeconds`, `Complete`/`Failed` conditions) and `CronJob` (`Allow` / `Forbid` / `Replace` concurrency policies, `status.lastScheduleTime`, `status.active`)

### 12. Projected Volumes, Downward API Volumes, and Pod `$(VAR)` Env Expansion
- Standalone `downwardAPI` volumes rendering `fieldRef` (`metadata.name`, `metadata.namespace`, `metadata.uid`, `metadata.labels`, `metadata.annotations`, indexed label/annotation keys, `spec.nodeName`, `spec.serviceAccountName`, `status.podIP`, `status.hostIP`) and `resourceFieldRef` (`limits`/`requests` CPU and memory with `divisor` scaling)
- Combined `projected` volumes merging ordered `configMap`, `secret`, `downwardAPI`, and `serviceAccountToken` sources with atomic `..data` symlink swapping, `defaultMode`, per-item `mode`, and `optional: true` handling
- Container `envFrom` (`configMapRef`, `secretRef`, `prefix`), `env.valueFrom`, and Kubernetes `$(VAR_NAME)` / `$(ESCAPED)` expansion across environment variables, `command`, and `args`

### Wave 3: K8s 1.37 / 1.38 Auth & Admission, API Machinery, and Cluster Policy (`conformance_19` - `conformance_23`)

- **ServiceAccount `TokenRequest` (`POST /api/v1/namespaces/{ns}/serviceaccounts/{name}/token`)**: Issues compact `aws-lc-rs` HS256-signed JWTs with `iss`, `sub`, `aud`, `iat`, `nbf`, `exp`, and `kubernetes.io` claims plus `status.expirationTimestamp`.
- **Authorization Reviews (`authorization.k8s.io/v1`)**: Evaluates `SubjectAccessReview`, `SelfSubjectAccessReview`, and `LocalSubjectAccessReview` directly against `tachyk-security::rbac::RbacEngine`.
- **Certificates (`certificates.k8s.io/v1` & `v1beta1`)**: `CertificateSigningRequest` (with `/approval` and `/status`), `ClusterTrustBundle`, and `PodCertificateRequest`.
- **`MutatingAdmissionPolicy` (`admissionregistration.k8s.io/v1beta1`)**: In-process CEL `ApplyConfiguration` and `JSONPatch` mutations with `MutatingAdmissionPolicyBinding` scoping.
- **API Machinery Parity**: `/openapi/v3` index and per-group-version OpenAPI 3.0.0 documents, `apidiscovery.k8s.io/v2` Aggregated Discovery (`APIGroupDiscoveryList`), `meta.k8s.io/v1` `Table` rendering (`as=Table`), `?dryRun=All`, `?fieldValidation=Strict` (`400 BadRequest`), and base64url list pagination (`?limit` / `?continue` / `remainingItemCount` / `410 Gone`).
- **Cluster Policy & Scheduling**: `ResourceQuota` live `status.used` tracking and `403` enforcement, `LimitRange` container defaulting and `min`/`max` bounds, `PodDisruptionBudget` status reconciliation and `/pods/{name}/eviction` (`429 Too Many Requests` when `disruptionsAllowed == 0`), `PriorityClass` priority resolution (including `globalDefault`), and `coordination.k8s.io/v1` `Lease`.

## Running CNCF `hydrophone` on Bare Metal or a Linux VM

To run the official Kubernetes Conformance suite (`hydrophone`) against a
multi-node Linux `tachyk` cluster with worker nodes, container runtime, CNI, and
cluster DNS:

```bash
# 1. Start tachyk control plane with the Kubernetes API shim enabled
tachyk --data-dir /var/lib/tachyk serve \
  --listen 0.0.0.0:7443 \
  --k8s-http 0.0.0.0:6443 --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --scheduler \
  --rbac \
  --k8s-token-file /etc/tachyk-k8s-tokens

# 2. Point KUBECONFIG at the cluster
export KUBECONFIG=/etc/tachyk/admin.kubeconfig
kubectl get --raw /version

# 3. Install hydrophone (https://github.com/kubernetes-sigs/hydrophone)
go install sigs.k8s.io/hydrophone@latest

# 4. Run the full CNCF conformance suite
hydrophone \
  --kubeconfig "$KUBECONFIG" \
  --conformance \
  --output-dir ./conformance-results

# 5. Inspect results (e2e.log and junit_01.xml)
ls -la ./conformance-results
```

## API Verification and Full-Cluster Requirements

- **Verified today**: Kubernetes 1.38 API server wire protocol, discovery, OpenAPI v2 & v3, Aggregated Discovery, `as=Table`, `?dryRun=All`, `?fieldValidation=Strict`, list pagination, resource CRUD across core/apps/batch/networking/gateway/admission/certificates/policy/scheduling/coordination/CRDs, all four PATCH media types, SSA `managedFields`, `/status` isolation, optimistic concurrency, watch/resume/bookmarks, RBAC, CEL + webhook admission, Prometheus metrics, and HTTP/2 (`h2c`).
- **Covered by full bare-metal/VM cluster runs (`hydrophone`)**: Multi-node kubelet pod sandbox execution, OCI image pulling and container lifecycle, CNI pod-to-pod and Service ClusterIP/NodePort data-plane routing, CoreDNS service discovery, CSI volume attachment, and full CNCF `[Conformance]` e2e pod workloads. The latest complete run passed all 467 specs; see [Recorded full-cluster runs](#recorded-full-cluster-runs). This is not CNCF certification.

### Wave 4: K8s 1.38 Wire-Level Client Parity (`kubectl v1.38.0`, `hydrophone v0.8.0`, `e2e.test v1.38.0`)
- **Kubernetes Protobuf (`application/vnd.kubernetes.protobuf`)**: zero-dependency `k8s\x00` + `runtime.Unknown` request decoder in `crates/tachyk-compat/src/protobuf.rs` covering `ObjectMeta`, `Namespace`, `ServiceAccount`, `Pod`, `ConfigMap`, `Secret`, `Service`, `Node`, RBAC `Role`/`ClusterRole`/`RoleBinding`/`ClusterRoleBinding`, `DeleteOptions`, `Status`, `Eviction`, `TokenRequest`, `Lease`, and `Event`.
- **Aggregated Discovery `Content-Type`**: `/api` and `/apis` negotiate `v2` and `v2beta1` from `Accept` and return `Content-Type: application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList` (or `v2beta1`).
- **`fieldSelector` boolean/default handling**: matches JSON booleans, numbers, and omitted Kubernetes default-false fields such as `spec.unschedulable=false` while leaving the selector-free `LIST` fast path untouched.
- **Cluster bootstrap & native Node projection**: idempotently bootstraps `default`, `kube-system`, `kube-public`, `kube-node-lease`, `default/kubernetes` Service (`10.96.0.1:443`) + Endpoints/EndpointSlice, auto-creates `ServiceAccount "default"` and `ConfigMap/kube-root-ca.crt` (self-signed cluster CA PEM) on every new Namespace, and projects native `tachyk-agent` `nodes/` entries into `/api/v1/nodes`.
- **`WatchListClient` (`sendInitialEvents=true`)**: emits initial `ADDED` frames followed by a `BOOKMARK` with annotation `k8s.io/initial-events-end="true"`, then streams live watch events without duplicates.
- **`rbac.authorization.k8s.io/v1` & `categories: ["all"]`**: full JSON and Protobuf CRUD, discovery, and OpenAPI schemas for `ClusterRole`, `ClusterRoleBinding`, `Role`, and `RoleBinding`, plus `categories: ["all"]` across standard workload/service resources for `kubectl get all`.
- **Watch RV replay & `410 Expired`**: `WatchHub` replays exact `ADDED`/`MODIFIED`/`DELETED` history on `resourceVersion=N` resume and returns a Kubernetes `410 Expired` `ERROR` watch frame when the ring buffer has wrapped past `N`.
- **`ResourceQuota` accounting & Protobuf**: decodes `ResourceQuota` over `application/vnd.kubernetes.protobuf` and reconciles `status.hard` / `status.used` across `resourcequotas`, `services` (including `services.nodeports` / `services.loadbalancers`), `pods`, `configmaps`, `secrets`, `persistentvolumeclaims`, `replicationcontrollers`, and `count/<resource>`.
- **K8s Pod <-> `tachyk-agent` lifecycle bridge & kubelet proxy**: automatically binds unscheduled K8s Pods to Ready nodes, bridges them to native `pods/` for `tachyk-agent` execution, projects native `Running`/`Succeeded`/`Failed` status back into `/api/v1/namespaces/{ns}/pods/{name}`, and serves `GET /api/v1/nodes/{name}:10250/proxy/pods`.
