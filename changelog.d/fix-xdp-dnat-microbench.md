section: Fixed

- **XDP microbenchmark:** Fixed `xdp_nodeport_bench --mode microbench`, which previously reused a rewritten packet across repeated kernel executions and therefore mostly measured the PASS path. It now sends a fresh packet for every iteration, measures ClusterIP DNAT and PASS separately, and asserts the packet counters. The documented figures were corrected accordingly.
