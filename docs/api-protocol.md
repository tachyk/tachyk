# API Protocol & Kubernetes HTTP Shim (`tachyk-api`, `tachyk-compat`)

## 1. Overview & Target Metrics

- **Binary protocol (`tachyk-api`):** Low-latency client/server wire protocol over Unix domain sockets (UDS) and TCP (`TCP_NODELAY`, `TCP_QUICKACK`), with optional mTLS TLS 1.3 (`rustls` + `aws-lc-rs`). Used by `tachyk` CLI, node agents, networking daemon, and internal benchmarks with no JSON or Protobuf overhead on the critical path. TLS connections use userspace `rustls` by default; optional `--ktls off|auto|on` is described in [Linux Kernel TLS (kTLS) Offload](ktls-offload.md).
- **Kubernetes 1.38 HTTP shim (`tachyk-compat`):** Native HTTP/1.1 and HTTP/2 (`h2c` cleartext and TLS ALPN `h2` via `aws-lc-rs`) API server enabled via `--k8s-http <addr>`, allowing `kubectl`, Helm, and standard Kubernetes clients to talk directly to `tachyk`.
- **Target latency (binary protocol, p50 / p99):**
  - UDS in-memory read (`Get`, 1T): p50 < 25 µs, p99 < 80 µs
  - TCP loopback in-memory read (`Get`, 1T): p50 < 40 µs, p99 < 120 µs
  - Hot-path write (async WAL, 1T): p50 < 50 µs
  - Durable write (`FLAG_DURABLE`, 8T group commit): p50 < 500 µs, p99 < 2 ms
- **Memory budget:** Daemon overhead including Tokio runtime and 10,000 live keys < 32 MiB RSS.

## 2. Binary Wire Format (`tachyk-api`)

- **14-byte length-prefixed header + payload:**
  - `payload_len: u32` (LE, max `MAX_FRAME_LEN = 16 MiB` to guard against malformed frames)
  - `opcode: u8`
    - Request opcodes: `1 = Ping`, `2 = Get`, `3 = Put`, `4 = Delete`, `5 = ListPrefix`, `6 = Watch`, `7 = Snapshot`, `8 = Status`, `9 = ClusterStatus`
    - Response opcodes: `0x80 = Ok`, `0x81 = NotFound`, `0x82 = WatchEvent`, `0xFF = Error`
  - `flags: u8`
    - `FLAG_DURABLE = 0x01` (on `Put`/`Delete`: waits asynchronously via `store.wait_durable(rev).await` without blocking Tokio workers)
    - `FLAG_AT_REVISION = 0x02` (on `Get`: payload starts with a `u64` MVCC revision)
  - `request_id: u64` (LE, supports pipelining and request/response correlation)
  - `payload: [u8; payload_len]` (binary length-prefixed keys/values and LE integers)
- **Concurrency and zero-copy hot path:**
  - Async `tokio` server over `UnixListener` (UDS) or multi-listener `SO_REUSEPORT` `TcpListener` (`TCP_NODELAY` + `TCP_QUICKACK`).
  - Buffered connection reads, zero-allocation slice parsing, single-copy response encoding, and pipelined response coalescing.
  - `Arc<Store>` is shared lock-free across connection tasks; payload slices move as refcounted `Bytes` without copying.
  - `Opcode::Snapshot` executes in `spawn_blocking` so async workers never block.

## 3. Kubernetes 1.38 HTTP/1.1 + HTTP/2 Shim (`tachyk-compat`)

- **Transport:** Serves HTTP/1.1 (keep-alive) and HTTP/2 (`h2c` prior-knowledge cleartext and TLS ALPN `h2` with `aws-lc-rs`) on `--k8s-http <addr>`. In builds from the current source, TLS and authentication are required by default; see [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).
- **Resource coverage & discovery:**
  - `v1`: `pods`, `services`, `configmaps`, `secrets`, `namespaces`, `nodes`, `endpoints`, `events`, `serviceaccounts`, `persistentvolumes`, `persistentvolumeclaims`.
  - `apps/v1`: `deployments`, `replicasets`, `statefulsets`, `daemonsets`.
  - `batch/v1`: `jobs`, `cronjobs`.
  - `discovery.k8s.io/v1`: `endpointslices`.
  - `networking.k8s.io/v1`: `networkpolicies`.
  - `gateway.networking.k8s.io/v1`: `gatewayclasses`, `gateways`, `httproutes`.
  - `admissionregistration.k8s.io/v1`: `validatingwebhookconfigurations`, `mutatingwebhookconfigurations`, `validatingadmissionpolicies`.
  - `apiextensions.k8s.io/v1`: dynamic `CustomResourceDefinition` registry with live `/apis` and `/apis/{group}` discovery, namespaced and cluster-scoped custom resource CRUD/List/Patch/Watch, and `/status` subresources.
  - Isolated `/status` subresource handling (spec updates preserve status, `PUT /status` and `PATCH /status` preserve spec and enforce optimistic concurrency `409 Conflict` on stale `resourceVersion`).
  - Full Swagger 2.0 `GET /openapi/v2` document including built-in schemas and dynamically registered CRDs, served as gnostic protobuf when the client accepts `application/com.github.proto-openapi.spec.v2@v1.0+protobuf` (the media type client-go sends) or its dotted form, and as JSON otherwise, plus `GET /version`, `/healthz`, `/livez`, `/readyz`, and `fieldSelector` / `labelSelector` filtering on `LIST`.
- **All four Kubernetes `PATCH` modes:**
  - JSON Patch (`application/json-patch+json`, RFC 6902 including `test` with `422` mismatch)
  - JSON Merge Patch (`application/merge-patch+json`, RFC 7386)
  - Strategic Merge Patch (`application/strategic-merge-patch+json`)
  - Server-Side Apply (`application/apply-patch+yaml` and `application/apply-patch+json`) with `metadata.managedFields` ownership tracking, `409 Conflict` detection, `force=true` takeover, and field pruning.
- **Zero-copy Watch fan-out (`WatchHub`):**
  - Pre-serialized `Arc<Bytes>` watch frames shared across concurrent subscribers with distinct `ADDED` / `MODIFIED` / `DELETED` events.
  - `resourceVersion` resume replay without duplicates and `allowWatchBookmarks=true` emitting periodic `BOOKMARK` events.
- **Finalizers, Garbage Collection & Namespace Lifecycle:**
  - Full `metadata.finalizers` retention with `metadata.deletionTimestamp`, `ownerReferences` cascading deletion (`Background`, `Foreground`, `Orphan`), protected system namespaces, and `Terminating` namespace resource cleanup.
- **Streaming & Proxy Subresources:**
  - `/pods/{name}/log` (`container`, `tailLines`, `sinceSeconds`, `timestamps`, `follow`), `/pods/{name}/exec`, `/pods/{name}/attach`, and `/pods/{name}/portforward` over HTTP/1.1 WebSocket (`v5.channel.k8s.io` / `v4.channel.k8s.io`), plus `/services/{name}/proxy` and `/pods/{name}/proxy`.
- **Service Networking & EndpointSlice Controller:**
  - Deterministic `Service` `spec.clusterIP` allocation (`10.96.0.0/12`), headless `clusterIP: None`, `NodePort` allocation (`30000-32767`), and automatic `Endpoints` / `EndpointSlice` synchronization into `tachyk-net` `EndpointRegistry`.
- **Admission & Policy:**
  - Mutating and validating admission webhooks (`MutatingWebhookConfiguration`, `ValidatingWebhookConfiguration`) with RFC 6902 JSON Patch mutation.
  - In-process Rust CEL evaluator (`ValidatingAdmissionPolicy`) enforcing policy expressions with standard `403 Forbidden` Status responses.
- **Observability:**
  - Native Prometheus OpenMetrics `GET /metrics` endpoint exposing HTTP request counters, request duration summaries, active watch stream and event gauges, store revision and key gauges, and WAL byte totals.

## 4. Interfaces & CLI

- **Rust APIs:**
  - `tachyk_api`: `Endpoint::Tcp` / `Endpoint::Unix`, `Server::bind`, `Server::bind_with_backend`, `Client::connect`, `ClientPool`.
  - `tachyk_compat`: `HttpShimConfig`, `HttpAuthConfig`, `AdmissionRegistry`, `parse_cel`, `eval_cel`.
    The default `HttpShimConfig` requires authentication and rejects requests without valid credentials. Callers must explicitly set `auth` to `None` to disable authentication for tests or local development.
- **CLI commands:**
  - `tachyk serve --data-dir <PATH> --listen <unix:///path | host:port> [--k8s-http <host:port>] [--rbac] [--k8s-token <token=user>]`
  - Global flag `--addr <unix:///path | host:port>` (env `TACHYK_ADDR`) for `put`, `get`, `delete`, `list`, `watch`, `status`, `snapshot`, and `bench`.

## 5. Verification & Conformance

- Frame codec, CRUD, MVCC `get_at_revision`, watch, abrupt disconnect, oversized frame rejection, and `SIGKILL` durability tests in `tachyk-api`.
- Built-in Apps & Batch controller reconciliation loops (`Deployment`, `ReplicaSet`, `ReplicationController`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob`), `ControllerRevision` snapshots, and `autoscaling/v1` `/scale` subresources (`GET`, `PUT`, `PATCH`) in `tachyk-compat/src/controllers.rs`.
- Full API machinery parity in `tachyk-compat`: `/openapi/v3` index and per-group-version OpenAPI 3.0.0 schemas, `apidiscovery.k8s.io/v2` Aggregated Discovery (`APIGroupDiscoveryList`), `meta.k8s.io/v1` `Table` responses (`as=Table`), `?dryRun=All`, `?fieldValidation=Strict`, and `?limit`/`?continue` list pagination (`remainingItemCount`, `410 Gone`).
- 23/23 Rust API conformance tests (`crates/tachyk-compat/tests/conformance_suite.rs`) and 58/58 live HTTP/1.1 + HTTP/2 Kubernetes 1.38 checks (`scripts/k8s-conformance-live.sh`). See [docs/conformance.md](conformance.md) for the full test matrix and CNCF `hydrophone` instructions.
