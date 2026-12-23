# Module Spec: Security (mTLS, In-Memory RBAC & Audit) & Kubernetes YAML Import (`tachyk-security`, `tachyk-compat`)

## 1. Goal & Target Metrics
- **Scope:** Dependency-free mTLS (TLS 1.3 via `rustls` + built-in CA/certificate generator via `rcgen`), lock-free in-memory RBAC & non-blocking JSONL audit logging on the API hot path, and a multi-document Kubernetes YAML importer (`tachyk apply -f`) for `v1` Pod, `v1` Service and `apps/v1` Deployment.
- **Target latency (p50 / p99):**
  - In-memory RBAC evaluation (100 rules): < 500 ns/op (lock-free, zero allocation on the hot path).
  - mTLS TLS 1.3 overhead vs. plaintext TCP: small and measurable (record encryption only, no extra processes or syscalls).
- **Target throughput:**
  - Bulk Kubernetes YAML `apply` (1,000 manifests into a live `tachyk serve`): > 5,000 manifests/s.
- **Memory budget (RAM):** `tachyk-security` + `tachyk-compat` additional RSS < 5 MiB.

## 2. Hot Path (mTLS TLS 1.3 & Lock-Free In-Memory RBAC)
- **Built-in CA & certificate lifecycle (`tachyk cert`):**
  - `tachyk cert init --out <dir>`: creates a root CA (`ca.crt`, `ca.key`), a server certificate (`server.crt`, `server.key` with SANs `localhost`, `127.0.0.1`, `::1`) and default client certificates (`admin`, `viewer`), with no external `openssl`.
  - `tachyk cert issue --ca-dir <dir> --cn <subject> [--role <role>] --out <dir>`: signs new client/node certificates with the cluster CA.
- **mTLS TLS 1.3 (`rustls` + `ring`):**
  - Enforces TLS 1.3 (`&rustls::version::TLS13`) and strict client certificate verification (`WebPkiClientVerifier`) against `--tls-client-ca`.
  - Extracts the verified subject identity (`CN`) from the verified X.509 DER client certificate during the handshake.
  - Plaintext mode (UDS & TCP without `--tls-cert`) stays the default and 100% backward compatible.
- **Sub-microsecond in-memory RBAC (`RbacEngine`):**
  - Stores precompiled `Role`/`RoleBinding` rules per subject in an atomically swappable `Arc<CompiledRbac>` behind a `parking_lot::RwLock`.
  - Verbs: `Get`, `List`, `Watch`, `Put`, `Delete`, `Cluster`, `All`.
  - Checks resource prefixes (e.g. `pods/`, `services/`, `*`) and namespaces (taken from `<kind>/<namespace>/<name>`) without heap allocations.
- **Non-blocking JSONL audit log (`AuditLogger`):**
  - Sends structured audit events (`ts_ms`, `subject`, `verb`, `resource`, `decision`) over a bounded `crossbeam-channel` to a dedicated background writer thread (never blocks the async hot path).

## 3. Kubernetes YAML Import (`tachyk-compat`)
- Multi-document YAML parser (`---` separated) using `serde` + `serde_yaml`:
  - `v1` `Pod`: `metadata.{name,namespace,labels}`, `spec.containers[0].{command,args,env,ports,resources.requests}`, `spec.restartPolicy`, `spec.nodeSelector`.
  - `v1` `Service`: `metadata.{name,namespace}`, `spec.{clusterIP,selector,ports[0].{port,targetPort}}`.
  - `apps/v1` `Deployment`: `metadata.{name,namespace}`, `spec.{replicas,template.spec.containers[0].resources.requests}`.
- Parser for Kubernetes resource quantities (`100m`, `0.5`, `2`, `128Mi`, `1Gi`).
- Idempotent upsert via `tachyk apply -f <file.yaml> [--dry-run]`.

## 4. Interfaces & CLI (`tachyk`)
- `tachyk cert init --out <dir>`
- `tachyk cert issue --ca-dir <dir> --cn <subject> [--role <role>] --out <dir>`
- `tachyk serve ... [--tls-cert <p> --tls-key <p> --tls-client-ca <p>] [--rbac] [--audit-log <p>]`
- `tachyk --tls-ca <p> --tls-cert <p> --tls-key <p> --addr <host:port> <cmd>`
- `tachyk apply -f <file.yaml> [--dry-run]`
- `tachyk bench-security ...`

## 5. Tests & Acceptance Criteria
- **E2E & hardening tests:**
  1. Live mTLS TLS 1.3 handshake: a valid CA-signed client certificate is accepted; foreign/self-signed/wrong-CA certificates are rejected.
  2. RBAC enforcement matrix: `viewer` may `Get`/`List`/`Watch` and gets an explicit permission error on `Put`/`Delete`; a namespace-scoped role is allowed in `team-a` and denied in `team-b`; `admin` is allowed everywhere; JSONL audit log entries verified.
  3. Multi-document Kubernetes YAML `apply` deploys a real `Deployment` + `Service` + `Pod` onto a live `tachyk serve --scheduler`.
- **Required checks:** `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `cargo test --workspace` (100% passing), `ps aux` (0 leftover processes).
- **Benchmark:** Real release-build measurements (mTLS TLS 1.3 vs. plaintext TCP 8T, RBAC ns/op over 100 rules + live mTLS+RBAC vs. mTLS only, bulk apply of 1,000 K8s YAML manifests) in `./benchmarks/2026-12-23-security-and-compat.md`.
