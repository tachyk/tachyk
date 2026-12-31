# Security defaults benchmark: PR #186 and PR #193

- Date: 2026-12-31 (runs from 16:16 to 16:50 UTC, 17:16 to 17:50 Europe/Berlin)
- Builds, all `cargo build --release -p tachyk-cli` with rustc 1.100.1:
  - `0300eb2c27f535661bbbbca22da72d8cb3a6581c`: parent of the #186 merge, tachyk 0.5.0
  - `73d01135b04f9b85580fcef476e3b84ef4d3a7dc`: #186 merge, tachyk 0.5.0
  - `c00471f46954d507380241c6c167ef0d5d82e8f9`: parent of the #193 merge, tachyk 0.5.1
  - `3fa6e96d3696fd3c1124f79c797599776eaa46c7`: #193 merge, tachyk 0.5.1
  - `c8cfeaa9cab773c17a8b1f23bad400f91d4112ef`: main at build time, tachyk 0.5.1
- Hardware: Hetzner Cloud `cx23` (2 shared vCPU, AMD EPYC-Rome, 3826 MiB RAM), location nbg1, the same server type and location as [the io_uring benchmark](io-uring-benchmark.md)
- OS and kernel: Debian 13.8, Linux `6.12.122+deb13-cloud-amd64`, `kernel.io_uring_disabled=0`
- Runs: 5 rounds per build, interleaved and rotated so each build ran at a different position in each round. Every cell shows the median of 5 runs, with the minimum and maximum in parentheses.
- Raw files: [pr-186-193-benchmark/](pr-186-193-benchmark/)

## What the pull requests change that can affect performance

- #186 makes Pod Security Admission `restricted` the cluster-wide default, applies seccomp `RuntimeDefault` and `hostUsers: false` to pods that do not set them, and turns on the JSONL audit log by default.
- #193 turns the io_uring WAL backend off by default, adds workload hardening (Landlock, MDWE, masked `/proc`), and adds an opt-in host firewall.

## Native store benchmark

`tachyk serve --listen 127.0.0.1:17443` and `tachyk bench --addr 127.0.0.1:17443 --ops 10000 --threads 4 --durable-ops 4000`, 256-byte values, the same command as the io_uring benchmark. The native API does not pass through Kubernetes admission, so #186 admission defaults do not apply here.

| Metric | `0300eb2` (before #186) | `73d0113` (#186 merge) | `c00471f` (before #193) | `3fa6e96` (#193 merge) | `c8cfeaa` (main) |
| --- | ---: | ---: | ---: | ---: | ---: |
| remote_read (MT), ops/s | 63562 (56600 to 75147) | 68110 (55203 to 87765) | 56547 (48948 to 65853) | 64775 (54353 to 80562) | 60054 (55322 to 78602) |
| remote_hot_write_async (MT), ops/s | 51566 (47973 to 54674) | 45802 (40171 to 48101) | 47291 (36992 to 53975) | 40968 (33763 to 53204) | 43094 (31915 to 52603) |
| remote_durable_write (1T), ops/s | 2275 (2077 to 2372) | 2318 (2158 to 2515) | 2189 (2029 to 2261) | 2483 (2234 to 2663) | 2327 (933 to 2801) |
| remote_durable_write (MT), ops/s | 5395 (5121 to 5752) | 5469 (5191 to 6590) | 5771 (5423 to 5889) | 6595 (6119 to 7107) | 6808 (5250 to 7629) |
| remote_durable_write (MT) p99, us | 1487.87 (1014.04 to 2199.28) | 1099.59 (882.42 to 2474.52) | 1014.47 (964.01 to 1303.04) | 1057.76 (831.70 to 1467.47) | 1086.67 (737.49 to 5426.75) |

## Kubernetes API

`tachyk serve --k8s-http 127.0.0.1:6443 --rbac` with mutual TLS, client certificate `admin`. Pod create sends 300 restricted-compliant Pods (`runAsNonRoot`, `runAsUser: 65534`, seccomp `RuntimeDefault`, `allowPrivilegeEscalation: false`, capabilities dropped) with `/bin/sleep 3600`, without an agent, so Pods stay Pending and the measurement covers admission and storage only.

Lifecycle measures 30 sequential Pods running `/bin/true` from create to `Succeeded`, with `tachyk agent --runtime auto` (linux-ns) connected through a loopback Unix-socket proxy that presents the admin client certificate, because the agent has no TLS client and the Unix socket subject is not authorized when RBAC is on. The image `127.0.0.1:5000/busybox:bench` was served by a local registry built from the cached busybox rootfs, with `imagePullPolicy: IfNotPresent`. No image pull errors were logged in any run.

| Metric | `0300eb2` (before #186) | `73d0113` (#186 merge) | `c00471f` (before #193) | `3fa6e96` (#193 merge) | `c8cfeaa` (main) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Pod create, 8 clients, pods/s | 3074 (2609 to 3610) | 3087 (2983 to 3866) | 3186 (2911 to 3323) | 3060 (2666 to 3271) | 3119 (2988 to 3547) |
| Pod create, 8 clients, p50 ms | 2.083 (1.730 to 2.506) | 1.994 (1.547 to 2.262) | 2.007 (1.887 to 2.132) | 2.074 (1.976 to 2.457) | 1.915 (1.810 to 2.008) |
| Pod create, 1 client, pods/s | 1942 (1918 to 2232) | 2252 (1992 to 2512) | 2094 (2038 to 2185) | 2079 (1993 to 2335) | 2215 (1837 to 2412) |
| Pod create, 1 client, p50 ms | 0.473 (0.449 to 0.488) | 0.428 (0.385 to 0.484) | 0.440 (0.438 to 0.470) | 0.447 (0.402 to 0.477) | 0.431 (0.386 to 0.508) |
| Pod create to Succeeded, p50 ms | 125.655 (119.199 to 139.347) | 125.897 (119.405 to 128.830) | 130.780 (121.811 to 140.480) | 128.874 (126.157 to 271.996) | 66.164 (56.531 to 66.299) |
| Pod create to Succeeded, p95 ms | 164.943 (141.870 to 181.569) | 158.682 (144.231 to 247.172) | 158.117 (144.902 to 162.236) | 159.644 (152.291 to 2897.655) | 97.670 (86.515 to 109.499) |

## Native pod cold start through the agent

`tachyk serve --scheduler --no-history` on a Unix socket, `tachyk agent`, and `tachyk bench-agent`, 50 sequential Pods and a 100-pod burst, command `/bin/true`, as in [the node-agent benchmark](../../benchmarks/2026-12-23-node-agent.md).

| Metric | `0300eb2` (before #186) | `73d0113` (#186 merge) | `c00471f` (before #193) | `3fa6e96` (#193 merge) | `c8cfeaa` (main) |
| --- | ---: | ---: | ---: | ---: | ---: |
| linux-ns sequential, pods/s | 5.500 (5.200 to 5.700) | 5.500 (5.300 to 5.600) | 5.500 (0.600 to 5.700) | 5.500 (1.400 to 5.800) | 8.100 (5.900 to 8.600) |
| linux-ns sequential, p50 ms | 101.700 (95.780 to 110.410) | 98.060 (96.090 to 102.360) | 98.350 (97.080 to 1887.420) | 100.220 (97.260 to 113.780) | 35.250 (31.290 to 35.930) |
| linux-ns 100-pod burst, pods/s | 10.100 (9.200 to 10.100) | 10.100 (9.600 to 10.100) | 9.900 (8.300 to 9.900) | 9.800 (8.300 to 10.000) | 28.700 (27.800 to 30.000) |
| sandbox sequential, pods/s | 9.700 (1.800 to 10.400) | 0.800 (0.600 to 9.700) | 1.500 (0.700 to 10.200) | 1.700 (1.500 to 10.400) | 21.400 (9.900 to 22.900) |
| sandbox sequential, p50 ms | 103.520 (92.750 to 111.640) | 1286.030 (102.630 to 1922.800) | 119.020 (97.950 to 1536.710) | 111.640 (95.850 to 114.190) | 29.930 (27.820 to 34.770) |
| sandbox 100-pod burst, pods/s | 9.800 (8.100 to 10.100) | 8.700 (7.900 to 9.700) | 8.500 (8.200 to 10.100) | 8.400 (8.000 to 10.000) | 29.700 (27.500 to 31.400) |

## Observations

- #186: Kubernetes Pod create throughput and Pod create-to-Succeeded latency are within run-to-run spread of the parent commit. linux-ns cold start is unchanged (median 5.5 pods/s sequential before and after). The sandbox sequential benchmark is bimodal on this host: some runs complete at about 100 ms p50 and others stall for 1 to 2 seconds per Pod, in builds before and after both pull requests. Its medians therefore do not support a conclusion, and the linux-ns and Kubernetes lifecycle results are the reliable pod startup comparison.
- #186: native `remote_hot_write_async (MT)` median went from 51,566 to 45,802 ops/s (-11.18%). The ranges overlap only slightly (before: 47,973 to 54,674; after: 40,171 to 48,101). Native reads and durable writes did not slow down. The audit log file stayed empty during the Kubernetes create benchmark, so the cause was not isolated in this run.
- #193: durable writes improved with io_uring off by default: single-thread durable writes from 2,189 to 2,483 ops/s (+13.43%) and multi-thread durable writes from 5,771 to 6,595 ops/s (+14.28%). This matches the direction of the earlier io_uring comparison. Native `remote_hot_write_async (MT)` median went from 47,291 to 40,968 ops/s (-13.37%), with overlapping ranges (36,992 to 53,975 before, 33,763 to 53,204 after), so this is not separated from noise. Kubernetes and linux-ns pod results are within spread.
- main `c8cfeaa` is faster on pod startup (linux-ns sequential median 8.1 pods/s, Kubernetes lifecycle p50 66.164 ms). That difference comes from later commits, not from #186 or #193; `7661abb` (#217, per-pod netns with rtnetlink) is one candidate and was not isolated here.
- Shared vCPUs: these numbers compare builds on one host. They are not comparable with the dedicated-server results in the benchmarks repository.

## Raw values per run

### store remote_read (MT) ops/s

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 66244 | 62929 | 56600 | 63562 | 75147 |
| post186 | 87765 | 70179 | 55203 | 65812 | 68110 |
| pre193 | 65853 | 54943 | 48948 | 63988 | 56547 |
| post193 | 54353 | 80507 | 80562 | 64775 | 54919 |
| main | 55322 | 56047 | 72972 | 78602 | 60054 |

### store remote_hot_write_async (MT) ops/s

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 51566 | 51376 | 47973 | 52232 | 54674 |
| post186 | 45802 | 40656 | 48101 | 40171 | 46034 |
| pre193 | 53975 | 36992 | 47291 | 52801 | 37489 |
| post193 | 33763 | 41093 | 53204 | 36851 | 40968 |
| main | 31915 | 40880 | 52603 | 46912 | 43094 |

### store remote_durable_write (1T) ops/s

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 2077 | 2108 | 2275 | 2372 | 2362 |
| post186 | 2515 | 2318 | 2326 | 2170 | 2158 |
| pre193 | 2259 | 2189 | 2139 | 2029 | 2261 |
| post193 | 2388 | 2234 | 2498 | 2663 | 2483 |
| main | 933 | 1511 | 2801 | 2554 | 2327 |

### store remote_durable_write (MT) ops/s

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 5395 | 5208 | 5121 | 5752 | 5739 |
| post186 | 6590 | 5640 | 5191 | 5446 | 5469 |
| pre193 | 5771 | 5423 | 5889 | 5570 | 5849 |
| post193 | 6119 | 6595 | 6947 | 7107 | 6511 |
| main | 5751 | 5250 | 6808 | 7629 | 7481 |

### store durable MT p99 us

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 1487.87 | 1664.26 | 2199.28 | 1014.04 | 1097.7 |
| post186 | 882.42 | 1099.59 | 2474.52 | 1068.93 | 1124.97 |
| pre193 | 964.01 | 1136.17 | 1014.47 | 1303.04 | 975.77 |
| post193 | 1321.48 | 1057.76 | 1467.47 | 831.7 | 933.7 |
| main | 5426.75 | 1723.1 | 1086.67 | 737.49 | 811.87 |

### agent-seq pods/s

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 1.8 | 9.9 | 2.1 | 9.7 | 10.4 |
| post186 | 0.7 | 9.7 | 3.6 | 0.8 | 0.6 |
| pre193 | 0.7 | 1.9 | 1.5 | 10.2 | 1.2 |
| post193 | 2 | 1.5 | 10.4 | 1.7 | 1.7 |
| main | 22.9 | 15.5 | 9.9 | 21.4 | 22.6 |

### agent-seq p50 ms

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 106.38 | 100.34 | 111.64 | 103.52 | 92.75 |
| post186 | 1653.01 | 102.64 | 102.63 | 1286.03 | 1922.8 |
| pre193 | 1536.71 | 102.97 | 119.02 | 97.95 | 416.04 |
| post193 | 112.05 | 114.19 | 95.85 | 108.13 | 111.64 |
| main | 27.82 | 34.77 | 29.93 | 29.82 | 31.37 |

### agent-burst pods/s

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 8.1 | 10 | 9 | 9.8 | 10.1 |
| post186 | 8.8 | 9.7 | 8.7 | 7.9 | 8.7 |
| pre193 | 8.5 | 8.2 | 8.2 | 10.1 | 8.6 |
| post193 | 8.5 | 8.4 | 10 | 8.4 | 8 |
| main | 31.4 | 27.5 | 29.7 | 31 | 27.6 |

### agent-burst p50 ms

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 7495.07 | 4855.75 | 6369.85 | 5124.9 | 5019.95 |
| post186 | 6254.02 | 5143.07 | 6642.51 | 7717.43 | 6711.83 |
| pre193 | 6493.36 | 6882.87 | 6971.91 | 5106.4 | 6799.49 |
| post193 | 6803.27 | 6365.58 | 4991.96 | 7136.5 | 7396.65 |
| main | 1509.55 | 1856.35 | 1652.92 | 1574.85 | 1874.52 |

### agentns-seq pods/s

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 5.6 | 5.2 | 5.4 | 5.5 | 5.7 |
| post186 | 5.6 | 5.5 | 5.3 | 5.5 | 5.6 |
| pre193 | 5.7 | 0.6 | 0.7 | 5.7 | 5.5 |
| post193 | 5.8 | 1.9 | 1.4 | 5.6 | 5.5 |
| main | 7.8 | 8.1 | 8.5 | 5.9 | 8.6 |

### agentns-seq p50 ms

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 98.04 | 110.41 | 102.71 | 101.7 | 95.78 |
| post186 | 96.09 | 97.88 | 102.36 | 101.15 | 98.06 |
| pre193 | 97.08 | 1887.42 | 1684.97 | 98.35 | 98.02 |
| post193 | 97.26 | 112.49 | 113.78 | 98.35 | 100.22 |
| main | 32.28 | 35.93 | 31.29 | 35.25 | 35.43 |

### agentns-burst pods/s

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 9.8 | 9.2 | 10.1 | 10.1 | 10.1 |
| post186 | 10.1 | 9.9 | 10.1 | 10.1 | 9.6 |
| pre193 | 9.9 | 8.6 | 8.3 | 9.9 | 9.9 |
| post193 | 10 | 8.3 | 8.6 | 10 | 9.8 |
| main | 28.7 | 30 | 29 | 28.1 | 27.8 |

### agentns-burst p50 ms

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 5153.38 | 5443.35 | 4833.48 | 5112.91 | 5012.49 |
| post186 | 5044.04 | 4946.55 | 4887.18 | 4818.09 | 5177.14 |
| pre193 | 5118.75 | 6489.56 | 6695.54 | 5130.27 | 5081.17 |
| post193 | 4855.47 | 6615.42 | 6597.81 | 5009.12 | 5011.62 |
| main | 1780.82 | 1700.81 | 1772.11 | 1551.65 | 1783.86 |

### k8s create c=8 pods/s

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 3610.1946 | 2734.9527 | 3316.9203 | 3073.601 | 2609.0795 |
| post186 | 3375.5914 | 3086.6273 | 3003.1536 | 3865.793 | 2983.3573 |
| pre193 | 3186.4373 | 3291.873 | 3000.2296 | 2911.2582 | 3323.207 |
| post193 | 3060.1876 | 3132.5353 | 2705.6677 | 3271.0818 | 2666.2793 |
| main | 2988.162 | 3119.3248 | 3030.5383 | 3546.898 | 3288.048 |

### k8s create c=8 p50 ms

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 1.7301 | 2.4229 | 1.8612 | 2.0826 | 2.5056 |
| post186 | 1.8912 | 2.009 | 1.9937 | 1.5469 | 2.2625 |
| pre193 | 1.944 | 2.0068 | 2.0423 | 2.132 | 1.8874 |
| post193 | 2.074 | 1.9757 | 2.2541 | 1.9905 | 2.4572 |
| main | 2.0082 | 1.9746 | 1.9097 | 1.8096 | 1.9145 |

### k8s create c=1 pods/s

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 2231.742 | 2015.0828 | 1942.1513 | 1939.2377 | 1917.871 |
| post186 | 2512.0584 | 2252.1063 | 2132.231 | 2403.6256 | 1991.5577 |
| pre193 | 2168.6991 | 2075.191 | 2038.2128 | 2094.3279 | 2185.2799 |
| post193 | 2246.6143 | 2078.5382 | 1992.6346 | 2335.0227 | 2072.6713 |
| main | 2137.5121 | 2214.9481 | 1836.7942 | 2412.4485 | 2315.2151 |

### k8s create c=1 p50 ms

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 0.4488 | 0.4875 | 0.4802 | 0.4733 | 0.4727 |
| post186 | 0.3855 | 0.4284 | 0.4494 | 0.3859 | 0.4841 |
| pre193 | 0.4391 | 0.4686 | 0.4697 | 0.4399 | 0.4385 |
| post193 | 0.4274 | 0.4606 | 0.4766 | 0.4024 | 0.4469 |
| main | 0.4461 | 0.4307 | 0.5076 | 0.3857 | 0.3994 |

### k8s lifecycle p50 ms

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 121.1261 | 139.3474 | 128.0102 | 119.1986 | 125.6545 |
| post186 | 126.1613 | 128.8298 | 122.7172 | 119.4053 | 125.8967 |
| pre193 | 121.8108 | 140.4803 | 130.7802 | 127.3191 | 134.6687 |
| post193 | 127.1553 | 131.4796 | 126.1567 | 271.9956 | 128.8741 |
| main | 66.1638 | 57.0381 | 66.2988 | 66.231 | 56.5312 |

### k8s lifecycle p95 ms

| Build | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pre186 | 141.8696 | 165.9164 | 164.9431 | 153.1028 | 181.5691 |
| post186 | 158.6817 | 149.147 | 247.1722 | 163.1894 | 144.2309 |
| pre193 | 144.9025 | 155.8305 | 162.2355 | 158.1167 | 161.6151 |
| post193 | 159.6442 | 173.3589 | 154.6919 | 2897.6553 | 152.2909 |
| main | 104.8859 | 97.6695 | 109.4994 | 86.5146 | 88.5318 |

