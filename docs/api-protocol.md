# Module Spec: Binary Low-Latency API Protocol (`api-protocol`)

> **Status:** Module 2 (`tachyk-api`, extends `tachyk-cli`)
> **Date:** 2026-12-23

---

## 1. Goal & Target Metrics

- **Scope:**
  A binary client/server API layer (`tachyk-api`) over **Unix domain sockets (UDS)** and **TCP (`TCP_NODELAY`)**, so `tachyk` can run as a standalone daemon (`tachyk serve`) on the network or a local socket and be addressed with `tachyk --addr ...`. No JSON, REST or Protobuf overhead on the critical path.
- **Target latency (p50 / p99 over the socket):**
  - UDS in-memory read (`Get`, 1T): p50 < 25 µs, p99 < 80 µs
  - TCP loopback in-memory read (`Get`, 1T): p50 < 40 µs, p99 < 120 µs
  - Hot-path write (async WAL, 1T): p50 < 50 µs
  - Durable write (`FLAG_DURABLE`, 8T group commit): p50 < 500 µs, p99 < 2 ms (well below current `etcd` / `kube-apiserver` on the same hardware)
- **Target throughput:**
  - In-memory reads (8T, UDS/TCP): > 150.000 ops/s
  - Hot-path writes (8T, UDS/TCP): > 100.000 ops/s
  - Durable group-commit writes (8T, UDS/TCP): > 25.000 ops/s
- **Memory budget (RAM):**
  - Daemon overhead including the Tokio runtime and 10.000 live keys: < 32 MiB RSS.

---

## 2. Hot Path (In-Memory & Zero-Overhead Framing)

- **Data structures & wire format (14-byte header + payload):**
  - Every frame is strictly length-prefixed:
    - `payload_len: u32` (LE, max `MAX_FRAME_LEN = 16 MiB`; guards against OOM/DoS from malformed frames)
    - `opcode: u8`
      - Request opcodes: `1 = Ping`, `2 = Get`, `3 = Put`, `4 = Delete`, `5 = ListPrefix`, `6 = Watch`, `7 = Snapshot`, `8 = Status`
      - Response opcodes: `0x80 = Ok`, `0x81 = NotFound`, `0x82 = WatchEvent`, `0xFF = Error`
    - `flags: u8`
      - `FLAG_DURABLE = 0x01` (on `Put`/`Delete`: waits asynchronously via `store.wait_durable(rev).await` without blocking the Tokio worker)
      - `FLAG_AT_REVISION = 0x02` (on `Get`: payload starts with a `u64` revision)
    - `request_id: u64` (LE, enables pipelining and request/response correlation)
    - `payload: [u8; payload_len]` (binary only: `u32` length prefixes for keys/values, `u64` LE for revisions/metrics, **no JSON**)
- **Concurrency / locking:**
  - Async `tokio` server: accepts connections on `UnixListener` (UDS) or `TcpListener` (with `set_nodelay(true)`).
  - Each connection runs in a lightweight Tokio task with reused `BytesMut` read/write buffers.
  - `Arc<Store>` is shared lock-free across connection tasks; all reads and hot-path writes go through the 64 shards without a global lock.
  - Watch connections stream events straight from `Store::watch(prefix)` over the same socket (including a lag notification under backpressure).
- **Zero-copy / allocation budget:**
  - Payload slices are passed as `Bytes` (refcounted slice from `BytesMut::freeze()`) directly into `Store::put` and from `Store::get` into the socket write buffer. No JSON serialization, no Base64 encoding.

---

## 3. Durability Path (Async, Zero Data Loss)

- **Decoupling in the server:**
  - `Put` / `Delete` without `FLAG_DURABLE`: updates the in-memory store, enqueues to the WAL without blocking and replies immediately with `(revision, durable_revision)`.
  - `Put` / `Delete` with `FLAG_DURABLE`: calls `store.wait_durable(receipt.revision).await` (via `tokio::sync::watch`, does not block an OS thread of the Tokio executor) and sends `Ok` only after the group-commit writer has confirmed `fdatasync`.
- **Snapshot & recovery:**
  - `Opcode::Snapshot` runs `store.snapshot()` in `spawn_blocking`, so no Tokio worker thread blocks.
  - After a hard `SIGKILL` of the `tachyk serve` process, restart via `tachyk-wal` + `tachyk-store` restores 100 % of client writes acknowledged with `FLAG_DURABLE`.

---

## 4. Interfaces & CLI (`tachyk`)

- **Internal Rust API (`tachyk-api`):**
  - `Endpoint::Tcp(SocketAddr)` | `Endpoint::Unix(PathBuf)` (parsed via `Endpoint::parse("unix:///tmp/tachyk.sock")` or `"127.0.0.1:7443"`)
  - `Server::bind(endpoint, Arc<Store>) -> Result<Server>` + `Server::serve(shutdown)`
  - `Client::connect(endpoint) -> Result<Client>` with `ping`, `get`, `get_at_revision`, `put(k, v, durable)`, `delete(k, durable)`, `list_prefix`, `watch(prefix)`, `snapshot`, `status`
  - `ClientPool` for parallel multi-connection clients / benchmarks
- **CLI commands (`tachyk`):**
  - `tachyk serve --data-dir <PATH> --listen <unix:///path | host:port>`
  - Global flag `--addr <unix:///path | host:port>` (env: `TACHYK_ADDR`) for `put`, `get`, `delete`, `list`, `watch`, `status`, `snapshot` and `bench` (without `--addr` it falls back to the local in-process store).

---

## 5. Tests & Acceptance Criteria

- **Unit/integration tests:**
  - Frame codec tests (all opcodes, flags, max frame size guard).
  - Full CRUD, MVCC get, prefix list, watch, snapshot and status round trips over **UDS** and **TCP**.
- **Hardening tests:**
  - Parallel multi-client load over TCP & UDS.
  - Abrupt client disconnects mid-frame and mid-watch-stream (server stays up, no panics or leaks).
  - Malformed / oversized frames (> `MAX_FRAME_LEN`) are rejected cleanly; the server stays healthy for other clients.
  - Real `SIGKILL` of a running `tachyk serve` child process under active `FLAG_DURABLE` client write load → server restart → **0 lost acknowledged client writes**.
- **Benchmark scenario & baseline:**
  - Direct over-socket benchmark (`tachyk` TCP loopback & UDS, hot path & durable) against current official Kubernetes releases (1.37 / 1.38) and current `etcd` on the same hardware.
