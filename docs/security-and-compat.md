# Security, Admission Control & Kubernetes 1.38 Compatibility (`tachyk-security`, `tachyk-compat`)

## 1. Overview & Target Metrics

`tachyk-security` and `tachyk-compat` provide transport security, authentication, lock-free RBAC, non-blocking audit logging, Kubernetes admission control (webhooks + in-process Rust CEL), release supply-chain verification, and Kubernetes 1.38 API compatibility.

- **Target latency:** In-memory RBAC evaluation (100 rules) < 500 ns/op (lock-free, zero heap allocation on the hot path).
- **Target throughput:** Bulk Kubernetes YAML `apply` (1,000 manifests) > 5,000 manifests/s.
- **Memory budget:** Combined `tachyk-security` + `tachyk-compat` RSS overhead < 5 MiB.

## 2. Transport Security & Built-In PKI (`tachyk-security/src/certs.rs`)

- **mTLS TLS 1.3 (`rustls` + `aws-lc-rs`):** Enforces TLS 1.3 with strict `WebPkiClientVerifier` against `--tls-client-ca`, extracting the verified client `CN` from the X.509 certificate during the handshake. Plaintext UDS/TCP remains available when `--tls-cert` is omitted.
- **Built-in CA and certificate issuance (`rcgen`, no external `openssl`):**
  - `tachyk cert init --out <dir>`: generates cluster CA (`ca.crt`, `ca.key`), server cert (`server.crt`, `server.key`), and default client certs (`admin`, `viewer`).
  - `tachyk cert issue --ca-dir <dir> --cn <subject> [--role <role>] --out <dir>`: signs client/node certificates with the cluster CA.

## 3. Authentication, RBAC & Audit Logging (`rbac.rs`, `audit.rs`, `http_shim.rs`)

- **HTTP Shim AuthN (`HttpAuthConfig`):** Supports static Bearer tokens (`--k8s-token <token=user>`), mTLS client certificate `CN`, and optional `X-Remote-User` proxy identity. Unauthenticated requests return standard Kubernetes `401 Unauthorized` `Status` payloads.
- **Sub-microsecond in-memory RBAC (`RbacEngine`, `--rbac`):**
  - Precompiled `Role`/`RoleBinding` rules stored in an atomically swappable `Arc<CompiledRbac>` behind `parking_lot::RwLock`.
  - Evaluates verbs (`Get`, `List`, `Watch`, `Put`, `Delete`, `Cluster`, `All`), resource prefixes, and namespaces without heap allocation; denied HTTP requests return standard Kubernetes `403 Forbidden` `Status` payloads.
- **Non-blocking JSONL audit log (`AuditLogger`, `--audit-log <path>`):** Ships structured `(ts_ms, subject, verb, resource, decision)` records over a bounded `crossbeam-channel` to a background writer thread.

## 4. Admission Webhooks & In-Process CEL (`tachyk-compat/src/admission.rs`)

- **Webhook admission:** Supports `MutatingWebhookConfiguration` and `ValidatingWebhookConfiguration` (`admissionregistration.k8s.io/v1`) with operation/group/version/resource matching (`RuleWithOperations`), HTTP webhook invocation, RFC 6902 JSON Patch mutation (`apply_json_patch`), and admission denial enforcement.
- **In-process Rust CEL (`ValidatingAdmissionPolicy`):** Built-in CEL parser and evaluator (`parse_cel`, `eval_cel`, `CelEnv`) evaluates `PolicyValidation` expressions directly inside `tachyk-compat` with zero external process hops, rejecting non-compliant mutations with `403 Forbidden` `Status` responses.

## 5. Kubernetes 1.38 API Parity & YAML Apply

- **Live HTTP/1.1 + HTTP/2 API shim (`--k8s-http`):** Covers core `v1`, `apps/v1`, `batch/v1`, `networking.k8s.io/v1`, `gateway.networking.k8s.io/v1`, `admissionregistration.k8s.io/v1`, dynamic CRDs (`apiextensions.k8s.io/v1`), `/status` isolation, all four `PATCH` modes including Server-Side Apply (`managedFields`), zero-copy `WatchHub` with `BOOKMARK`, `/openapi/v2` and `/openapi/v3`, `apidiscovery.k8s.io/v2` Aggregated Discovery, ServiceAccount `/token` (`TokenRequest` signed JWT via `aws-lc-rs`), `SubjectAccessReview`/`SelfSubjectAccessReview`/`LocalSubjectAccessReview`, `certificates.k8s.io/v1` & `v1beta1` (`CertificateSigningRequest`, `ClusterTrustBundle`, `PodCertificateRequest`), `MutatingAdmissionPolicy` (`admissionregistration.k8s.io/v1beta1`), and Prometheus `/metrics`.
- **Conformance suite:** 58/58 live API checks passing; see [docs/conformance.md](conformance.md) for the complete verification matrix and CNCF `hydrophone` bare-metal/VM guide.
- **Multi-document YAML import:** `tachyk apply -f <file.yaml> [--dry-run]` parses multi-document Kubernetes manifests and resource quantities (`100m`, `128Mi`, `1Gi`) into `tachyk-store`.

## 6. Supply Chain & Immutable Appliance Posture

- **Signed releases:** Every release tarball, `SHA256SUMS`, `SHA256SUMS-darwin`, the SPDX SBOM (`tachyk-<tag>-sbom.spdx.json`), the CycloneDX SBOM, and the SLSA provenance file (`tachyk-<version>.intoto.jsonl`) are signed with Sigstore Cosign keyless OIDC and ship with GitHub SLSA build provenance attestations (plus optional Apple Developer ID notarization for macOS). See [SECURITY.md](../SECURITY.md) for verification commands.
- **Read-only UKI appliance:** For hardened immutable node deployments, see [appliance/README.md](../appliance/README.md) (`tachyk OS` UEFI Secure Boot UKI + `EROFS`/`composefs`/`fs-verity` + TPM 2.0 PCR 7/11).

## 7. CLI Flags

- `tachyk serve ... [--tls-cert <p> --tls-key <p> --tls-client-ca <p>] [--k8s-http <addr>] [--rbac] [--k8s-token <token=user>] [--audit-log <p>]`
- `tachyk cert init|issue ...`, `tachyk apply -f <file.yaml> [--dry-run]`, `tachyk bench-security ...`
