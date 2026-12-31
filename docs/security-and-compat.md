# Security, Admission Control & Kubernetes 1.38 Compatibility (`tachyk-security`, `tachyk-compat`)

## 1. Overview & Target Metrics

`tachyk-security` and `tachyk-compat` provide transport security, authentication, lock-free RBAC, non-blocking audit logging, Kubernetes admission control (webhooks + in-process Rust CEL), release supply-chain verification, and Kubernetes 1.38 API compatibility.

- **Target latency:** In-memory RBAC evaluation (100 rules) < 500 ns/op (lock-free, zero heap allocation on the hot path).
- **Target throughput:** Bulk Kubernetes YAML `apply` (1,000 manifests) > 5,000 manifests/s.
- **Memory budget:** Combined `tachyk-security` + `tachyk-compat` RSS overhead < 5 MiB.

## 2. Transport Security & Built-In PKI (`tachyk-security/src/certs.rs`)

- **Kubernetes HTTP shim secure defaults (`--k8s-http`):** `tachyk serve --k8s-http` requires TLS and RBAC by default and refuses cleartext startup unless `--insecure-cleartext-http` is explicitly set for local development. Reverse-proxy identity headers (`X-Remote-User`) are disabled by default and require `--k8s-trust-proxy-headers` combined with mTLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`).
- **Secrets encryption at rest by default:** `tachyk serve` enables AES-256-GCM per-secret envelope encryption automatically on first start using an auto-generated `<data-dir>/secrets.key` (mode `0600`) unless `--encryption-provider-config`, `--secrets-encryption-key-file`, or `--insecure-plaintext-secrets` is specified (`tachyk doctor` flags plaintext secrets as a failure).

- **mTLS TLS 1.3 (`rustls` + `aws-lc-rs`):** Enforces TLS 1.3 with strict `WebPkiClientVerifier` against `--tls-client-ca`, extracting the verified client `CN` from the X.509 certificate during the handshake. Plaintext UDS/TCP remains available when `--tls-cert` is omitted. Optional Linux kernel TLS (`--ktls`, default `off`) is disabled in FIPS builds; see [Linux Kernel TLS (kTLS) Offload](ktls-offload.md).
- **Built-in CA and certificate issuance (`rcgen`, no external `openssl`):**
  - `tachyk cert init --out <dir>`: generates cluster CA (`ca.crt`, `ca.key`), server cert (`server.crt`, `server.key`), and default client certs (`admin`, `viewer`).
  - `tachyk cert issue --ca-dir <dir> --cn <subject> [--role <role>] --out <dir>`: signs client/node certificates with the cluster CA.
  - Both commands write private keys with mode `0600` and certificates with mode `0644` or more restrictive permissions, independently of the process umask.

### 2.1 Automatic mTLS Certificate Rotation (`tachyk-security/src/rotation.rs`)

- **Zero-downtime hot reload (`ReloadableServerCertResolver` + `CertRotator`):** `tachyk serve` builds its TLS server configuration through `build_reloadable_server_tls_config` and spawns `CertRotator` on a background poll interval (default 30 s). When the on-disk `--tls-cert` / `--tls-key` PEM files change, `CertRotator` atomically swaps the active `CertifiedKey` in memory so new TLS handshakes immediately present the rotated certificate without restarting `tachyk serve` or dropping active connections.
- **Graceful audit flushing (`AuditLogger::flush`):** Callers and shutdown paths can invoke `AuditLogger::flush()` to barrier-sync the background `tachyk-audit` writer thread so all queued JSONL records are persisted before exit.

### 2.2 FIPS 140-3 Build Profile (`tachyk-security/src/fips.rs`)

- **Policy-restricted TLS profile (`--features fips`):** Compiles `tachyk` with `FIPS_COMPILED = true`, restricting every `rustls` configuration built by `tachyk-security` to **TLS 1.3 only** with FIPS 140-3 approved AEAD cipher suites (`TLS13_AES_256_GCM_SHA384`, `TLS13_AES_128_GCM_SHA256`) and NIST key-exchange groups. Non-FIPS cipher suites (such as ChaCha20-Poly1305) and TLS 1.2 are disabled.
- **Validated AWS-LC FIPS C module (`--features fips-module`):** Extends `fips` by enabling `aws-lc-rs/fips` (via `rustls/fips`) so cryptographic primitives execute inside the validated AWS-LC FIPS module (`FipsStatus::module_active == true`).
- **Startup policy verification (`validate_fips_startup`):** `tachyk serve` validates the active cryptographic provider at startup and fails fast on any FIPS policy violation. Under FIPS builds, TLS remains in userspace inside the validated module (kernel TLS offload is not used).

## 3. Authentication, RBAC & Audit Logging (`rbac.rs`, `audit.rs`, `http_shim.rs`)

- **HTTP Shim AuthN (`HttpAuthConfig`):** Supports OpenID Connect (OIDC) JWT SSO (`--oidc-issuer-url`, `--oidc-client-id`, `--oidc-username-claim`, `--oidc-groups-claim`, `--oidc-required-claim`, `--oidc-ca-file` — see [OIDC / SSO Authentication](oidc-sso.md)), Kubernetes `ServiceAccount` JWTs, static Bearer tokens (`--k8s-token-file <path>` or `TACHYK_K8S_TOKENS`), mTLS client certificate `CN`, and optional `X-Remote-User` proxy identity. Unauthenticated requests return standard Kubernetes `401 Unauthorized` `Status` payloads.
- **Sub-microsecond in-memory RBAC (`RbacEngine`, `--rbac`):**
  - Precompiled `Role`/`RoleBinding` rules stored in an atomically swappable `Arc<CompiledRbac>` behind `parking_lot::RwLock`.
  - Evaluates verbs (`Get`, `List`, `Watch`, `Put`, `Delete`, `Cluster`, `All`), resource prefixes, and namespaces without heap allocation; denied HTTP requests return standard Kubernetes `403 Forbidden` `Status` payloads.
- **Non-blocking JSONL audit log (`AuditLogger`, `--audit-log <path>`):** Ships structured `(ts_ms, subject, verb, resource, decision)` records over a bounded `crossbeam-channel` to a background writer thread.

## Workload Security Defaults

`tachyk serve` applies Pod Security `restricted`, Seccomp `RuntimeDefault`, user namespaces where supported, and default-on audit logging. See [Secure Product Defaults](security/secure-defaults.md).

## Kubernetes API Defaults

In builds from the current source, `tachyk serve --k8s-http <addr>` refuses to start unless mutual TLS (`--tls-cert`, `--tls-key`, and `--tls-client-ca`) and authentication (`--rbac` or OIDC) are configured.

```sh
tachyk cert init --out /var/lib/tachyk/pki
tachyk serve --data-dir /var/lib/tachyk --k8s-http 127.0.0.1:6443 --rbac \
  --tls-cert /var/lib/tachyk/pki/server.crt \
  --tls-key /var/lib/tachyk/pki/server.key \
  --tls-client-ca /var/lib/tachyk/pki/ca.crt
```

Generate certificates only once for a new cluster; use the existing CA when the cluster already has one. Enabling TLS also protects the binary API, so connect node agents and CLI clients with the global `--tls-ca`, `--tls-cert`, and `--tls-key` options.

The server ignores `X-Remote-User` and `X-Remote-Group` by default. `--k8s-trust-proxy-headers` accepts them only when `--tls-cert`, `--tls-key`, and `--tls-client-ca` are set, so the reverse proxy must present a certificate signed by that CA.

`--insecure-cleartext-http` allows cleartext HTTP or operation without authentication. Use it only on an isolated local development machine or in automated tests. These defaults and flags were introduced in v0.5.1 (v0.5.0 did not include them).

## 4. Admission Webhooks & In-Process CEL (`tachyk-compat/src/admission.rs`)

- **Webhook admission:** Supports `MutatingWebhookConfiguration` and `ValidatingWebhookConfiguration` (`admissionregistration.k8s.io/v1`) with operation/group/version/resource matching (`RuleWithOperations`), HTTP webhook invocation, RFC 6902 JSON Patch mutation (`apply_json_patch`), and admission denial enforcement. Each `AdmissionReview` carries the authenticated (or impersonated) caller in `request.userInfo` (username, uid, groups, extra); requests without a resolved caller are reported as `system:anonymous`. Webhooks and CEL policies receive `username`, `uid`, `groups`, and `extra`. Impersonating a UID requires `impersonate` permission on `uids`, and impersonating extra attributes requires it on `userextras/<key>`, both in the `authentication.k8s.io` API group.
- **In-process Rust CEL (`ValidatingAdmissionPolicy`):** Built-in CEL parser and evaluator (`parse_cel`, `eval_cel`, `CelEnv`) evaluates `PolicyValidation` expressions directly inside `tachyk-compat` with zero external process hops, rejecting non-compliant mutations with `403 Forbidden` `Status` responses.

## 5. Kubernetes 1.38 API Parity & YAML Apply

- **Live HTTP/1.1 + HTTP/2 API shim (`--k8s-http`):** Covers core `v1`, `apps/v1`, `batch/v1`, `networking.k8s.io/v1`, `gateway.networking.k8s.io/v1`, `admissionregistration.k8s.io/v1`, dynamic CRDs (`apiextensions.k8s.io/v1`), `/status` isolation, all four `PATCH` modes including Server-Side Apply (`managedFields`), zero-copy `WatchHub` with `BOOKMARK`, `/openapi/v2` and `/openapi/v3`, `apidiscovery.k8s.io/v2` Aggregated Discovery, ServiceAccount `/token` (`TokenRequest` signed JWT via `aws-lc-rs`), `SubjectAccessReview`/`SelfSubjectAccessReview`/`LocalSubjectAccessReview`, `certificates.k8s.io/v1` & `v1beta1` (`CertificateSigningRequest`, `ClusterTrustBundle`, `PodCertificateRequest`), `MutatingAdmissionPolicy` (`admissionregistration.k8s.io/v1beta1`), and Prometheus `/metrics`.
- **Conformance suite:** 58/58 live API checks passing; see [docs/conformance.md](conformance.md) for the complete verification matrix and CNCF `hydrophone` bare-metal/VM guide.
- **Multi-document YAML import:** `tachyk apply -f <file.yaml> [--dry-run]` parses multi-document Kubernetes manifests and resource quantities (`100m`, `128Mi`, `1Gi`) into `tachyk-store`.

## 6. Supply Chain & Immutable Appliance Posture

- **Signed releases:** Every release tarball, `SHA256SUMS`, `SHA256SUMS-darwin`, the SPDX SBOM (`tachyk-<tag>-sbom.spdx.json`), the CycloneDX SBOM, and the SLSA provenance file (`tachyk-<version>.intoto.jsonl`) are signed with Sigstore Cosign keyless OIDC and ship with GitHub SLSA build provenance attestations (plus optional Apple Developer ID notarization for macOS). See [SECURITY.md](../SECURITY.md) for verification commands.
- **Defensive security CI:** Every pull request and push to `main` that changes product files runs Schemathesis API contract fuzzing with a live unauthenticated-request rejection gate, RBAC, NetworkPolicy, Seccomp-BPF, Landlock, and mTLS regression tests, and Kubescape and kube-bench posture scans. The required security gates perform dependency auditing on every pull request, and ClusterFuzzLite runs on `main`, daily, and on pull requests that change fuzzing. See [Defensive Security CI](defensive-security-ci.md).
- **Read-only UKI appliance:** For hardened immutable node deployments, see [appliance/README.md](../appliance/README.md) (`tachyk OS` UEFI Secure Boot UKI + `EROFS`/`composefs`/`fs-verity` + TPM 2.0 PCR 7/11).

## CVE coverage gate

`cargo xtask upstream-cve-check` checks the coverage files under `security/cve-coverage/`. Every non-Kubernetes advisory must have a recorded per-advisory assessment, and every protected Kubernetes CVE must reference a regression test named after that CVE. See [Security Policy](../SECURITY.md#kubernetes-and-upstream-cve-coverage) and [Defensive Security CI](defensive-security-ci.md#upstream-cve-coverage).

## 7. CLI Flags

- `tachyk serve ... [--tls-cert <p> --tls-key <p> --tls-client-ca <p>] [--k8s-http <addr>] [--rbac] [--k8s-token-file <path>] [--audit-log <p>]`
- `tachyk cert init|issue|rotate-ca <start|status|complete> ...`, `tachyk kubeconfig ...`, `tachyk apply -f <file.yaml> [--dry-run]`, `tachyk bench-security ...`

### 2.3 Workload Sandbox Confinement & Process Hardening

- **Per-Workload Landlock LSM (`tachyk agent --landlock`):** Pre-builds a per-pod Landlock ruleset in the parent process before `fork()` and enforces it inside `pre_exec` without heap allocation. Each workload receives read-write access only to its own `workdir`, private `TMPDIR` (`workdir/tmp`), volumes directory, and pseudo-devices, denying access to sibling pods and host secrets with `EACCES`.
- **Non-Dumpable & Capability Bounding-Set Hardening (`tachyk serve --no-dumpable`, `tachyk agent --landlock|--seccomp`):** Sets `PR_SET_DUMPABLE(0)` to block unprivileged `ptrace` attachment and core dumps, and best-effort drops dangerous capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, `CAP_BPF`, `CAP_NET_ADMIN`, etc.) via `PR_CAPBSET_DROP` in `pre_exec` before Landlock and Seccomp-BPF enforcement.

## 8. Hardening and Compliance Report (`tachyk doctor --profile hardening`)

`tachyk doctor --profile hardening [--format text|json|sarif] [--fail-on fail|warn|none]` evaluates the local control plane against a pluggable ruleset of hardening rules. Rules inspect file permissions, the running `tachyk serve` and `tachyk agent` processes, stored Secret records, and read-only API responses, and map to CIS Kubernetes Benchmark v2.0 control IDs where a control applies. Where CIS assumes kubeadm files, flags, or components that tachyk does not ship, the mapping is marked as a tachyk equivalent with a rationale. The command exits 1 when a rule fails (configurable with `--fail-on`), which makes it suitable as a CI gate. See [Diagnostics](diagnostics.md#hardening-profile).


## 9. Two-Phase Cluster CA Rotation

`tachyk` rotates both cluster Root CAs and per-Cell Root CAs in two phases so active mTLS connections between API servers, Raft peers, node agents, and admin clients do not drop:

1. **Phase 1 (`start`)**: generates a fresh ECDSA P-256 Root CA, writes a combined trust bundle containing both the new and previous CAs to `ca.crt`, and switches `ca.key` to the new CA. When run against a live cluster (`--addr`), `start` then waits until every cluster member reports that it has loaded the dual-CA bundle into its in-memory TLS state, and only afterwards reissues leaf certificates (`server.crt`, `admin.crt`, `viewer.crt`, and any node/Raft/agent leafs in the PKI directory) from the new CA. This ordering prevents a node that already presents a new-CA leaf from being rejected by a peer that still trusts only the old CA. If the wait times out after 60 seconds, no leaf certificates are reissued and rerunning `start` resumes the prepared rotation. Without `--addr`, or for a Cell, `start` waits three certificate poll intervals (see `TACHYK_CERT_POLL_MS`, default 2000 ms) instead. Live components hot-reload the dual-CA trust bundle and new leaf certificates automatically through `ReloadableCertResolver`, `ReloadableClientCertVerifier`, and `ReloadableServerCertVerifier`, and report their adoption state into the Raft-replicated store (`/tachyk/pki/ca-rotation/state` and `/tachyk/pki/ca-rotation/nodes/<node>/<component>`).
2. **Kubeconfig refresh**: during phase 1, operators refresh admin kubeconfigs so clients trust both CAs before phase 2 removes the old CA:
   ```bash
   tachyk kubeconfig --ca-dir /etc/tachyk/pki --server https://127.0.0.1:6443 --out ~/.kube/config --merge
   ```
3. **Status & readiness check**:
   ```bash
   tachyk cert rotate-ca status --ca-dir /etc/tachyk/pki
   ```
   Lists the current phase (`idle`, `prepared`, `completed`), old and new CA SHA-256 fingerprints, active bundle fingerprints, local leaf issuers, and per-node/component adoption status.
4. **Phase 2 (`complete`)**:
   ```bash
   tachyk cert rotate-ca complete --ca-dir /etc/tachyk/pki
   ```
   Refuses to remove the old CA while any reported node or local leaf certificate still depends on it (pass `--force` to override in emergencies). Once complete, `ca.crt` contains only the new CA, retired CA key material is removed, and certificates signed by the old CA are rejected.

Reissued leaf certificates keep their original subjects, roles, subject alternative names and usages. `--extra-san-ip` adds further IP addresses to server certificates. If `--addr` is given and the connection fails, the command exits with an error instead of falling back to local operation.

When control-plane servers run with mTLS, Raft peer traffic also uses mTLS. For Raft membership changes in such a cluster, pass `--tls-ca`, `--tls-cert` and `--tls-key` to `tachyk join` or `tachyk leave`.

For isolated Cells, pass `--cell <name>` to `tachyk cert rotate-ca start|status|complete` and `tachyk kubeconfig --cell <name>`. `tachyk doctor` also runs a `cluster.ca_rotation` check that warns if a rotation remains in phase 1 for more than 24 hours.

Verification: in a test rotation on a 3-node mTLS cluster under load, 34 requests completed with 0 errors. CI for this change ran 860 tests with 0 failures (7 ignored).

Terraform and OpenTofu: on clusters deployed with [tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk), CA rotation is a manual operation and adds no module variables. Run it on a control-plane node that holds the local CA key. If the module supplies its own certificates through `tls_ca_pem`, `tls_server_cert_pem`, and `tls_client_cert_pem`, update those values as well so that new nodes receive the current certificates.

## Linux kernel security and host firewall

`tachyk serve` and `tachyk agent` support `--strict-kernel` and `--apply-kernel-sysctls`. The `io_uring` WAL backend is off by default. `tachyk serve --host-firewall` enables the default-deny nftables host firewall. See [Linux Kernel Security Hardening](kernel-security.md).
