# Scaleway GP1-S Full Real-Hardware Benchmark Report (`fr-par-1`)

- **Date:** 2026-12-23 (Europe/Berlin, UTC+1)
- **Hardware:** Scaleway `GP1-S` (`fr-par-1`), AMD EPYC 7401P (8 vCPU), 31 GiB RAM, Ubuntu 24.04 LTS (Linux `6.8.0-155-generic`), 279.4 GiB `instance_local` virtio ext4
- **Storage (`fio`):** 4K `io_uring` QD32 RandRead **63,873 IOPS** (`250 MiB/s`, p50 `457 µs`) / RandWrite **50,010 IOPS** (`195 MiB/s`, p50 `545 µs`); 4K `sync+fsync=1` barrier: QD1 **32 IOPS** (p50 `27.66 ms`), QD4 **51 IOPS** (p50 `68.68 ms`), QD8 **112 IOPS** (p50 `69.73 ms`).
- **Live `crun 1.14.1` OCI Cold-Start (Fixed Bundle Generator):**
  - `oci:crun`: sequential 25 pods **55.9 pods/s** (**p50 `15.74 ms`**, p95 `29.27 ms`, p99 `32.32 ms`), 100-pod burst **110.2 pods/s** (`907 ms` total), Agent RSS **11.8 -> 16.0 MiB**.
  - `linux-ns`: sequential **220.9 pods/s** (p50 `4.63 ms`), 100-pod burst **450.3 pods/s** (`222 ms`).
  - `sandbox`: sequential **259.4 pods/s** (p50 `3.58 ms`), 100-pod burst **405.6 pods/s** (`247 ms`).
- **Control-Plane 8T Scaling:** `tachyk` UDS Read **85,170 ops/s** (Hot Write **91,564 ops/s**, Durable Write **355 ops/s**, Idle RSS **17.7 MiB**), `tachyk` TCP Read **60,698 ops/s**, `tachyk` mTLS+RBAC Read **59,444 ops/s** (Durable Write **341 ops/s**) vs. `etcd v3.7.5` Read **892.9 ops/s** (Durable Write **225.3 ops/s**, RSS **28.0 -> 48.6 MiB**) vs. `kube-apiserver v1.38.0` Read **152.8 ops/s** (Durable Write **106.9 ops/s**, RSS **208.7 -> 209.9 MiB**).
- **3-Node Raft HA & 5x `SIGKILL` Failover:** `tachyk` 8T Quorum-Lease Reads **48,198 ops/s** (44.7x vs. 3-Node `etcd v3.7.5` `1,077.6 ops/s`), Hot-Batch Writes **8,672 ops/s**, Durable Quorum Writes **74 ops/s** vs. `etcd` **82.7 ops/s** at 30% less cluster RAM (**76.6 MiB** vs. **109.7 MiB**). 5x Leader `SIGKILL` Failover: `436, 328, 338, 538, 308 ms` (min **308 ms**, median **338 ms**, max **538 ms**, 0 lost commits).
- **Raw JSON:** `./benchmarks/scaleway-gp1s-full/data.json`
- **Scaleway Cleanup:** 100% terminated and verified (`0` servers, `0` unattached volumes, `0` unattached IPs, `0` temp IAM SSH keys).