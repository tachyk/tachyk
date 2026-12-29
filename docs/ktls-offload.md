# Linux Kernel TLS (kTLS) Offload

tachyk supports optional Linux Kernel TLS (kTLS) symmetric record offload for its TLS data paths:

- **Native binary API server and client** (`tachyk-api`, agent/control-plane mTLS)
- **Kubernetes HTTPS API server and watch fan-out** (`tachyk-compat`)
- **Raft peer-to-peer mTLS** (`tachyk-raft`)

After `rustls` completes the TLS handshake in userspace (certificate verification, ALPN, peer CN extraction), tachyk installs the `tls` TCP Upper Layer Protocol (`TCP_ULP`) and passes the negotiated `TLS_TX` and `TLS_RX` session keys to the kernel via `setsockopt(SOL_TLS, ...)`. All subsequent symmetric record encryption and decryption runs in the kernel (or on kTLS-capable NIC hardware when available).

## Kernel and Build Requirements

- **Operating system:** Linux with `CONFIG_TLS=y` or the loadable `tls` kernel module (`modprobe tls`).
- **Minimum kernel versions** (per Linux [`Documentation/networking/tls.rst`](https://www.kernel.org/doc/html/latest/networking/tls.html)):
  - **Linux >= 5.2** for TLS 1.3 `AES-128-GCM` and `AES-256-GCM` (and TLS 1.2 AES-GCM).
  - **Linux >= 5.11** for TLS 1.3 and TLS 1.2 `ChaCha20-Poly1305`.
- **Non-FIPS builds only:** In FIPS 140-3 builds (`--features fips` / `--features fips-module`), kTLS is unconditionally disabled at compile time and runtime so all cryptographic operations remain inside the validated userspace cryptographic module. Passing `--ktls=on` on a FIPS build fails startup immediately; `--ktls=auto` silently resolves to `off`.

## Configuration

Enable kTLS on `tachyk serve` via CLI flag or environment variable:

```bash
# Default: userspace rustls
tachyk serve --ktls off ...

# Probe kernel capabilities at runtime; offload supported TLS connections
# and fall back cleanly to userspace rustls if the kernel or cipher is unsupported
tachyk serve --ktls auto ...

# Require kernel TLS ULP at startup (fails fast if unavailable or on FIPS builds)
tachyk serve --ktls on ...

# Equivalent environment variable
TACHYK_KTLS=auto tachyk serve ...
```

### Host Diagnostics

`tachyk doctor` includes a `host.ktls` check that probes the kernel for `TCP_ULP = "tls"` and each supported TLS 1.3 / TLS 1.2 cipher suite, reporting whether kTLS is ready, unavailable (with `modprobe tls` remediation), or blocked by a FIPS build.

### Prometheus Metrics

The `/metrics` endpoint exposes kTLS runtime status and connection counters:

- `tachyk_ktls_available` (gauge): `1` if Linux kTLS ULP and at least one supported cipher suite are available, else `0`.
- `tachyk_ktls_fips_blocked` (gauge): `1` in FIPS builds where kTLS is disabled by policy.
- `tachyk_ktls_offloaded_connections_total{component,cipher}` (counter): connections offloaded to kTLS (`component` in `api`, `k8s_api`, `raft_server`, `raft_client`; `cipher` in `aes_128_gcm`, `aes_256_gcm`, `chacha20_poly1305`).
- `tachyk_ktls_fallback_connections_total{component,reason}` (counter): connections kept in userspace `rustls` (`reason` in `disabled`, `fips`, `kernel_unsupported`, `cipher_unsupported`, `setup_error`).
- `tachyk_ktls_active_connections{component}` (gauge): currently open kTLS-offloaded connections.

## Handshake Framing, Interoperability, and KeyUpdate Handling

- **Interoperability with non-kTLS peers:** kTLS is wire-identical to standard TLS 1.3 / TLS 1.2 (RFC 8446). During the handshake, `CorkStream` frames incoming TLS records by their 5-byte record header so `rustls` never over-reads a partial post-handshake application-data record into its internal deframer before `SOL_TLS` is installed. This ensures clean interop even when a non-kTLS client immediately pipelines application data behind TLS 1.3 `Finished`.
- **TLS 1.3 `KeyUpdate` limitation:** Linux kernels earlier than 6.13 do not support rekeying an existing kTLS socket via repeated `setsockopt(SOL_TLS, TLS_RX/TLS_TX)` calls. If a peer sends a TLS 1.3 `KeyUpdate` handshake control record (RFC 8446 section 4.6.3, handshake type `24`), `KtlsStream` sends a TLS `close_notify` alert and closes the connection with `ConnectionReset` so the client reconnects cleanly rather than failing subsequent records with `EBADMSG`. Non-rekey post-handshake messages such as `NewSessionTicket` are ignored transparently.

## Measured Dedicated-CPU Benchmark (Software kTLS vs. Userspace rustls)

Measured on a dedicated-CPU server (4 dedicated AMD EPYC-Milan vCPUs, Debian 13, Linux `6.12.122+deb13-cloud-amd64`, `modprobe tls`, software kTLS with `TlsTxDevice=0` / `TlsRxDevice=0`, no hardware NIC crypto offload). Reproducible via:

```bash
cargo run --release -p tachyk-security --example ktls_bench -- --mib 512 --runs 5 --chunk-kib 64
cargo run --release -p tachyk-security --example ktls_bench -- --mib 512 --runs 5 --chunk-kib 16
```

Each value is the median of 5 runs transferring 512 MiB over TLS 1.3 loopback (server + client CPU combined via `getrusage(RUSAGE_SELF)`; verified `/proc/net/tls_stat` incremented `TlsTxSw`/`TlsRxSw` with `TlsDecryptError=0`):

| Chunk size | Mode | Median throughput | Total CPU (s/GiB) | Userspace CPU (s/GiB) | Kernel sys CPU (s/GiB) |
|---|---|---:|---:|---:|---:|
| 64 KiB | `--ktls=off` (userspace `rustls` / `aws-lc-rs`) | **1324.0 MiB/s** (1.29 GiB/s) | **1.399 s/GiB** | 0.758 s/GiB | 0.689 s/GiB |
| 64 KiB | `--ktls=on` (software Linux kTLS) | **1151.8 MiB/s** (1.12 GiB/s) | **1.644 s/GiB** | **0.019 s/GiB** (-97.5%) | 1.624 s/GiB |
| 16 KiB | `--ktls=off` (userspace `rustls` / `aws-lc-rs`) | **1358.5 MiB/s** (1.33 GiB/s) | **1.498 s/GiB** | 0.776 s/GiB | 0.737 s/GiB |
| 16 KiB | `--ktls=on` (software Linux kTLS) | **987.9 MiB/s** (0.96 GiB/s) | **2.077 s/GiB** | **0.186 s/GiB** (-76.0%) | 1.891 s/GiB |

### Guidance

- **Default remains `--ktls=off`:** On cloud VMs without NIC TLS hardware offload, `aws-lc-rs` SIMD-accelerated userspace AES-GCM delivers higher bulk throughput and lower total CPU than software kTLS.
- **When to enable `--ktls=auto` or `--ktls=on`:** Bare-metal hosts with kTLS-capable NICs (`TlsTxDevice`/`TlsRxDevice` hardware crypto offload), or workloads where moving symmetric TLS crypto off Tokio userspace worker threads (-76% to -97.5% userspace CPU per GiB) improves scheduling headroom.
