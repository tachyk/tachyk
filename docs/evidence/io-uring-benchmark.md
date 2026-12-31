# io_uring A/B benchmark

- Date: 2026-12-30
- tachyk version: 0.5.0 (source at `c941e99a` plus the kernel security hardening changes)
- Hardware: Hetzner Cloud `cx23` (2 shared vCPU, 4 GiB RAM), location nbg1
- OS and kernel: Debian 13, Linux `6.12.122+deb13-cloud-amd64`
- Conditions: single-node `tachyk serve` on loopback, release build, `tachyk bench --addr <endpoint> --ops 10000 --threads 4 --durable-ops 4000`, 256-byte values. One run per mode. `kernel.io_uring_disabled=0` during the WAL comparison so the io_uring backend could start. The network comparison kept the WAL on `pwrite+fdatasync`.
- Raw logs: [live-debian13.log](live-debian13.log) and [io-uring-wal-bench.log](io-uring-wal-bench.log).

## WAL backend

| Mode | remote_read (MT) | remote_hot_write_async (MT) | remote_durable_write (1T) | remote_durable_write (MT) |
|---|---:|---:|---:|---:|
| io_uring on | 109,976 ops/s | 71,709 ops/s | 8,756 ops/s (p99 543.6 us) | 35,070 ops/s (p99 224.9 us) |
| io_uring off (pwrite+fdatasync) | 97,866 ops/s | 111,544 ops/s | 18,955 ops/s (p99 100.6 us) | 46,567 ops/s (p99 177.0 us) |

## Network receive path

| Mode | remote_read (MT) | remote_hot_write_async (MT) | remote_durable_write (1T) | remote_durable_write (MT) |
|---|---:|---:|---:|---:|
| `--io-uring-net on` | 40,607 ops/s | 51,219 ops/s | 13,659 ops/s | 36,299 ops/s |
| `--io-uring-net off` (Tokio/epoll) | 87,854 ops/s | 77,560 ops/s | 12,997 ops/s | 37,728 ops/s |

## Decision

Turning io_uring off did not cause a decisive performance loss. On durable writes and multi-threaded asynchronous writes, the non-io_uring paths were faster. Both the WAL backend and the network receive path therefore stay off by default. The WAL backend is enabled only with `--enable-io-uring` (or `TACHYK_ENABLE_IO_URING=true`), and the receive path only with `--io-uring-net on` or `auto`. These single runs on shared vCPUs show the direction, not a precise ratio.
