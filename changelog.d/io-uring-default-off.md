section: Changed

- **Breaking: `io_uring` WAL backend is now off by default**: To reduce Linux kernel attack surface and match live Hetzner A/B benchmarks where `pwrite+fdatasync` outperformed `io_uring` by 33%–116% on durable and multi-threaded writes, `WalConfig::enable_io_uring` now defaults to `false`. Pass `--enable-io-uring` (or `TACHYK_ENABLE_IO_URING=true`) to explicitly opt in; `--disable-io-uring` remains accepted for backwards compatibility. See [Linux Kernel Security Hardening](docs/kernel-security.md).
