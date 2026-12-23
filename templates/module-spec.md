# Module Specification: <Module Name>

## 1. Goal & Target Metrics
- Module purpose:
- Target latency (p50 / p99):
- Target throughput:
- Memory budget (RAM):

## 2. Hot Path (In-Memory)
- Data structures & memory layout:
- Concurrency / locking strategy:
- Zero-copy / allocation budget:

## 3. Durability Path (Asynchronous, Zero Data Loss)
- WAL format & batching / `io_uring` integration:
- Snapshot strategy:
- Crash-recovery flow:

## 4. Interfaces & CLI (`tachyk`)
- Internal Rust traits / API:
- CLI commands / flags:

## 5. Tests & Acceptance Criteria
- Unit / integration tests:
- Crash / recovery test:
- Benchmark scenario & baseline:
