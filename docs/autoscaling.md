# Autoscaling: Pod HPA and Cluster Node Autoscaler

`tachyk` provides both **Horizontal Pod Autoscaling (HPA)** and a pure-Rust
**Cluster Node Autoscaler** that provisions blank Linux OS cloud VMs on demand,
bootstraps them from scratch via Cloud-Init, joins them to the cluster, and
cordons, drains, and deletes idle nodes after a cooldown.

Both controllers run out-of-band against cluster state and never place locks on
the `tachyk-store` hot read/write path.

---

## 1. Horizontal Pod Autoscaling (HPA)

The active `HorizontalPodAutoscaler` reconciler in `crates/tachyk-compat/src/hpa.rs`
supports both `autoscaling/v1` and `autoscaling/v2`:

- **Resource metrics source:** `tachyk-agent` samples live Linux `cgroup v2` and
  `procfs` CPU and memory usage into the side-channel `metrics.k8s.io/v1beta1`
  API.
- **Reconciliation cadence:** 15-second loop with a 10% tolerance band
  (`DEFAULT_HPA_TOLERANCE = 0.1`).
- **Stabilization windows:** 0 s scale-up and 300 s scale-down stabilization
  (`DEFAULT_SCALE_DOWN_STABILIZATION_SECS = 300`) to prevent flapping.
- **Target scaling:** Updates `Deployment`, `ReplicaSet`, and `StatefulSet`
  replica counts via the `/scale` subresource.

---

## 2. Cluster Node Autoscaler

When HPA or user deployments create `Pending` pods that cannot be scheduled on
existing nodes, the pure-Rust **Node Autoscaler**
(`crates/tachyk-compat/src/autoscaler.rs`) automatically scales worker capacity:

1. **Scale-up on unschedulable `Pending` pods:** Sums CPU and memory requests
   across unschedulable `Pending` pods whose `nodeSelector` matches a pool's
   labels, computes required nodes from `node_cpu_millis` / `node_memory_mib`,
   subtracts already-booting in-flight VMs to avoid duplicate provisioning, and
   respects `min_nodes` and `max_nodes`.
2. **Blank-OS Cloud-Init bootstrap:** For every new VM, `generate_cloud_init_user_data`
   generates a `#cloud-config` YAML payload for a completely blank Linux OS
   (Ubuntu, Debian, Rocky, Fedora — no preinstalled `tachyk` or Docker required):
   - Detects CPU architecture (`x86_64` -> `amd64`, `aarch64` -> `arm64`).
   - Downloads the configured `tachyk` release from `download_base_url` (defaults
     to GitHub Releases).
   - Verifies the SHA-256 checksum when `sha256_amd64` or `sha256_arm64` is set.
   - Installs `/usr/local/bin/tachyk` (`0755`).
   - Writes `/etc/tachyk/join.env` (`0600`, `root:root`) when a join token is
     configured, keeping secrets out of the world-readable unit file.
   - Writes `/etc/systemd/system/tachyk-agent.service` running `tachyk join`
     with `--url`, `--node-name`, `--runtime`, the join token from `TACHYK_JOIN_TOKEN` in `/etc/tachyk/join.env`,
     `--overlay-mode`, `--seccomp`, `--landlock`, and pool `--label` flags,
     with `Restart=always`.
   - Reloads `systemd` and enables/starts `tachyk-agent.service`.
   - All interpolated values are validated and POSIX/systemd-escaped to prevent
     shell or YAML injection.
3. **Cloud provider trait (`CloudNodeProvider`):**
   - `HetznerCloudProvider`: native Hetzner Cloud REST API v1 client
     (`POST /v1/servers`, `GET /v1/servers?label_selector=tachyk.dev/node-pool=<pool>`,
     `DELETE /v1/servers/{id}`) using `HCLOUD_TOKEN` (redacted in all debug output).
   - `OpenStackNovaProvider` (`provider: openstack`): creates and removes
     OpenStack Nova servers using Keystone v3 authentication. Supports flavor and
     image names or UUIDs, Neutron networks, security groups, and server groups.
     See [Native Nova and Keystone Integration](openstack.md#9-native-nova-and-keystone-integration).
   - `MockCloudProvider`: deterministic in-memory provider for local testing and
     `--dry-run` verification.
4. **Scale-down with cordon, drain, and cooldown:** Tracks when each managed
   node (labeled `tachyk.dev/node-pool=<pool>`) has zero active non-DaemonSet,
   non-mirror pods. Once idle for `>= scale_down_cooldown_secs` and pool size
   exceeds `min_nodes`, the autoscaler:
   - Cordons the Kubernetes `Node` (`spec.unschedulable = true`),
   - Evicts/drains any remaining evictable pods,
   - Deletes the Kubernetes `Node` object, and
   - Deletes the underlying cloud VM via `CloudNodeProvider::delete_node`.

---

## 3. Configuration (`node-pools.yaml` / `node-pools.json`)

```yaml
pools:
  - name: workers-fsn1
    provider: hetzner
    min_nodes: 1
    max_nodes: 8
    server_type: cx23
    location: fsn1
    image: ubuntu-24.04
    ssh_keys:
      - ops-ed25519
    join_url: 10.0.0.10:7443
    join_token_env: TACHYK_JOIN_TOKEN
    tachyk_version: v0.5.1
    runtime: auto
    enable_seccomp: true
    overlay_mode: wireguard
    labels:
      tier: compute
    scale_down_cooldown_secs: 300
    provisioning_timeout_secs: 300
    node_cpu_millis: 2000
    node_memory_mib: 4096
```

---

## 4. CLI Usage

```bash
# Inspect the generated blank-OS #cloud-config bootstrap payload (also reusable in Terraform/OpenTofu)
tachyk autoscaler cloud-init --config node-pools.yaml --node-name workers-fsn1-01

# Check configured pools and live cloud instances
export HCLOUD_TOKEN=...
tachyk autoscaler status --config node-pools.yaml

# Run the active autoscaler loop against the Kubernetes HTTP shim
export TACHYK_JOIN_TOKEN=...
tachyk autoscaler run --config node-pools.yaml --api http://127.0.0.1:8080 --interval-secs 15

# Dry-run a single reconciliation pass and print Prometheus metrics
tachyk autoscaler run --config node-pools.yaml --api http://127.0.0.1:8080 --dry-run --once --print-metrics
```

---

## 5. Prometheus Metrics

`AutoscalerMetrics::render_prometheus()` exposes the following series:

| Metric | Type | Description |
| --- | --- | --- |
| `tachyk_autoscaler_scale_up_total` | counter | Total worker nodes provisioned by the autoscaler |
| `tachyk_autoscaler_scale_down_total` | counter | Total idle worker nodes terminated by the autoscaler |
| `tachyk_autoscaler_managed_nodes` | gauge | Current worker nodes managed across all pools |
| `tachyk_autoscaler_provisioning_nodes` | gauge | Current cloud VMs booting and not yet `Ready` |
| `tachyk_autoscaler_errors_total` | counter | Total reconciliation or cloud provider errors |
