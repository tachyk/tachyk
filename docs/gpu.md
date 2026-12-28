# Zero-Config NVIDIA CDI & GPU Scheduling

`tachyk` includes native, pure-Rust Container Device Interface (CDI) parsing, host NVIDIA GPU auto-detection, GPU time-slicing, MIG profile discovery, device-aware scheduling, and OCI runtime injection for AI/ML workloads—with zero extra device-plugin DaemonSets and zero overhead on CPU-only nodes.

## How Auto-Detection Works

When `tachyk agent` or `tachyk join` starts (with `--enable-gpu-cdi=true`, the default), `tachyk-agent::gpu` discovers local accelerators in order:

1. **Standard CDI specifications**: Scans `/etc/cdi` and `/var/run/cdi` (configurable via `--gpu-cdi-dir` or `TACHYK_GPU_CDI_DIR`) for standard CNCF CDI `.json`, `.yaml`, and `.yml` specs (v0.3–v0.8). Aggregate aliases such as `all` are excluded from physical device counts so GPUs are never double-counted. Later directories override earlier entries for the same device ID.
2. **Native host NVIDIA fallback**: If no `nvidia.com/gpu` CDI spec is present, `tachyk-agent` probes `/proc/driver/nvidia/gpus/*/information` and `/dev/nvidia[0-9]+` (along with shared control nodes `/dev/nvidiactl`, `/dev/nvidia-modeset`, `/dev/nvidia-uvm`, `/dev/nvidia-uvm-tools`) and synthesizes standard CDI device edits automatically.
3. **Zero-overhead CPU-only fallback**: On hosts with no CDI specs and no NVIDIA devices, discovery returns immediately without adding any GPU labels or extended resources.

## Generating NVIDIA CDI Specs (Recommended for Production)

On Linux hosts with the NVIDIA Container Toolkit installed, generate a standard CDI spec in `/etc/cdi/nvidia.yaml`:

```bash
sudo nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml
```

`tachyk agent` and `tachyk join` automatically pick up `/etc/cdi/nvidia.yaml` on startup.

## Node Advertising & Labels

Nodes with discovered GPUs automatically advertise extended resources in `status.capacity` and `status.allocatable` (for example `nvidia.com/gpu`, plus any discovered MIG profiles such as `nvidia.com/mig-1g.5gb` or other CDI vendor kinds) and attach standard node labels:

| Label | Example Value | Description |
| --- | --- | --- |
| `tachyk.dev/gpu.present` | `true` | Present when one or more GPUs or CDI accelerators are detected. |
| `tachyk.dev/gpu.count` | `4` | Physical GPU count detected on the node. |
| `tachyk.dev/gpu.vendor` | `nvidia` | Primary accelerator vendor extracted from the CDI kind or driver. |
| `tachyk.dev/gpu.product` | `NVIDIA-H100-80GB-HBM3` | Sanitized GPU model when `/proc/driver/nvidia/gpus/*/information` is readable. |
| `tachyk.dev/gpu.mig` | `true` | Present when MIG profiles are discovered in CDI specifications. |
| `tachyk.dev/gpu.replicas` | `4` | Present when `--gpu-time-slicing-replicas > 1`. |

## Requesting GPUs in Pods

Request GPUs with standard Kubernetes `resources.limits` (or `resources.requests`):

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: cuda-inference
  namespace: default
spec:
  containers:
    - name: cuda
      image: nvcr.io/nvidia/cuda:12.4.1-base-ubuntu22.04
      resources:
        limits:
          cpu: "4"
          memory: "16Gi"
          nvidia.com/gpu: "1"
```

The scheduler enforces strict extended-resource bin-packing across both the native binary scheduler (`tachyk-scheduler`) and the Kubernetes HTTP API shim (`tachyk-compat`):
- Pods requesting `nvidia.com/gpu` are scheduled only onto Ready nodes with sufficient unallocated GPU slots.
- When all GPU slots are allocated, additional GPU Pods remain `Pending` with `PodScheduled=False` (`Insufficient nvidia.com/gpu`) until capacity frees up.
- When a container starts on an OCI runtime (`crun`/`runc`), `tachyk-agent` injects the resolved CDI `linux.devices`, `linux.resources.devices` cgroup allow rules, bind `mounts`, lifecycle `hooks`, and environment variables (`NVIDIA_VISIBLE_DEVICES`, `NVIDIA_DRIVER_CAPABILITIES`, etc.) directly into `config.json`.
- When the Pod exits or is deleted, its allocated GPU slots are released automatically via an RAII guard.

## GPU Time-Slicing

To share each physical GPU across multiple concurrent workloads (for example development notebooks or small inference models), set `--gpu-time-slicing-replicas <N>` (or `TACHYK_GPU_TIME_SLICING_REPLICAS=<N>`):

```bash
tachyk join --addr https://10.0.0.10:6443 --node gpu-worker-1 --gpu-time-slicing-replicas 4
```

A 2-GPU host with `--gpu-time-slicing-replicas 4` advertises `nvidia.com/gpu: "8"` and distributes incoming GPU Pods least-loaded across physical GPUs.

## CLI Flags & Environment Variables

Available on `tachyk agent` and `tachyk join`:

| Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--enable-gpu-cdi <true\|false>` | `TACHYK_ENABLE_GPU_CDI` | `true` | Enable zero-config NVIDIA CDI and host GPU auto-detection. |
| `--gpu-cdi-dir <PATH>` | `TACHYK_GPU_CDI_DIR` | `/etc/cdi,/var/run/cdi` | Override CDI spec search directories (comma-separated or repeatable). |
| `--gpu-time-slicing-replicas <N>` | `TACHYK_GPU_TIME_SLICING_REPLICAS` | `1` | Number of logical schedulable replicas per physical GPU. |

## Prometheus Metrics

Exposed on the control-plane `/metrics` endpoint:

| Metric | Type | Description |
| --- | --- | --- |
| `tachyk_gpu_devices_total` | `gauge` | Total allocatable GPU device slots advertised across Ready cluster nodes. |
| `tachyk_gpu_devices_allocated` | `gauge` | Currently allocated GPU device slots across active scheduled and running Pods. |
