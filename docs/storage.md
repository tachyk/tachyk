# Built-in Local-Path CSI Driver and VolumeSnapshot Support

`tachyk` ships with a built-in, zero-dependency pure-Rust local-path CSI driver (`local-path.csi.tachyk.io`) and a native `snapshot.storage.k8s.io/v1` snapshot controller. Stateful workloads can dynamically provision persistent volumes, expand claims online, take atomic point-in-time snapshots with SHA-256 integrity verification, and restore new claims directly from snapshots out of the box without installing external provisioners or sidecar containers.

## Default Resources

When `--enable-local-csi` is enabled (the default), `tachyk serve --k8s-http` automatically bootstraps three cluster-scoped resources:

| Resource | API Version | Name | Defaults |
| --- | --- | --- | --- |
| `StorageClass` | `storage.k8s.io/v1` | `tachyk-local-path` | Default class (`storageclass.kubernetes.io/is-default-class: "true"`), `provisioner: local-path.csi.tachyk.io`, `reclaimPolicy: Delete`, `volumeBindingMode: WaitForFirstConsumer`, `allowVolumeExpansion: true` |
| `CSIDriver` | `storage.k8s.io/v1` | `local-path.csi.tachyk.io` | `attachRequired: false`, `podInfoOnMount: true`, `volumeLifecycleModes: ["Persistent"]` |
| `VolumeSnapshotClass` | `snapshot.storage.k8s.io/v1` | `tachyk-local-path-snapclass` | Default class (`snapshot.storage.kubernetes.io/is-default-class: "true"`), `driver: local-path.csi.tachyk.io`, `deletionPolicy: Delete` |

## CLI Flags

The following flags are available on `tachyk serve`, `tachyk agent`, and `tachyk join`:

| Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--local-storage-path <PATH>` | `TACHYK_LOCAL_STORAGE_PATH` | `/var/lib/tachyk/local-path-provisioner` | Root directory on local disk containing `volumes/` and `snapshots/`. |
| `--enable-local-csi[=<BOOL>]` | `TACHYK_ENABLE_LOCAL_CSI` | `true` | Enable or disable the built-in local-path CSI driver, default `StorageClass`, and `VolumeSnapshot` controller. Set `--enable-local-csi=false` to rely exclusively on external CSI drivers. |

**Where the path takes effect:** the built-in provisioner and snapshot controller run inside the control plane (`tachyk serve --k8s-http`). They create `<local-storage-path>/volumes/<volume-handle>` and record that absolute path in each `PersistentVolume`. Node agents mount the path stored in the `PersistentVolume`. On `tachyk agent` and `tachyk join`, `--local-storage-path` only creates the `volumes/` and `snapshots/` directories; it does not change where volumes are provisioned. To place local persistent volumes on a specific disk, pass `--local-storage-path` to `tachyk serve` (or set `TACHYK_LOCAL_STORAGE_PATH` for the control-plane process). On multi-node clusters, the recorded path must exist, or be creatable, on the node that runs the Pod.

**Runtime support:** both the OCI runtime and the linux-ns runtime bind-mount PVC-backed local volumes into containers, including `subPath` and read-only mounts.

## Dynamic PersistentVolume Provisioning

- **Volume binding modes:** Supports both `WaitForFirstConsumer` (default on `tachyk-local-path`, deferring PV creation until a Pod references the PVC and binding `nodeAffinity` to the consumer's node) and `Immediate` (provisioning immediately on PVC creation).
- **Node affinity:** Every dynamically provisioned `PersistentVolume` includes a required `spec.nodeAffinity` rule matching `kubernetes.io/hostname` to the selected node.
- **Reclaim policies:**
  - `Delete` (default): deleting the `PersistentVolumeClaim` removes the backing directory under `<local-storage-path>/volumes/<volume-handle>` and deletes the `PersistentVolume` object.
  - `Retain`: deleting the `PersistentVolumeClaim` transitions the `PersistentVolume` to `Released` while preserving all data on disk.
- **Online volume expansion:** When `StorageClass.allowVolumeExpansion` is `true`, increasing `PVC.spec.resources.requests.storage` updates both the bound `PersistentVolume` and `PVC.status.capacity.storage` while enforcing configured storage quotas.
- **Pod mounting:** Pods referencing a bound `persistentVolumeClaim` volume have the PV's local backing directory automatically materialized into the Pod's volume mount tree (`tachyk-agent::runtime::materialize_pod_volumes`) and bind-mounted into the container by the OCI and linux-ns runtimes.

### Example: Dynamic PVC and Pod

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: app-data
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 1Gi
---
apiVersion: v1
kind: Pod
metadata:
  name: app-writer
spec:
  containers:
    - name: app
      image: busybox:1.36
      command: ["sh", "-c", "echo ok > /data/state && sleep 3600"]
      volumeMounts:
        - name: data
          mountPath: /data
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: app-data
```

## VolumeSnapshot and Restore (`snapshot.storage.k8s.io/v1`)

The built-in snapshot controller supports `VolumeSnapshotClass`, `VolumeSnapshot`, and `VolumeSnapshotContent` resources:

1. **Atomic point-in-time capture:** Snapshots are staged in a temporary directory under `<local-storage-path>/snapshots/.tmp-*` and atomically renamed into `<local-storage-path>/snapshots/<snapshot-handle>` once complete.
2. **Copy-on-write reflinks with safe fallback:** On Linux filesystems supporting `FICLONE` (Btrfs, XFS, bcachefs), files are cloned via copy-on-write reflinks (`ioctl(FICLONE)`). On filesystems without reflink support (such as ext4 or tmpfs), the driver falls back to a full pure-Rust byte copy so subsequent writes to the live volume never mutate the snapshot.
3. **SHA-256 manifest verification:** Every snapshot writes a `manifest.json` recording per-file SHA-256 digests, sizes, modes, symlinks, and a deterministic `root_sha256` (also stored in the `storage.tachyk.io/snapshot-sha256` annotation on both `VolumeSnapshot` and `VolumeSnapshotContent`). Restoring a volume verifies every file against the manifest before committing the restored volume.
4. **Restore via `PVC.spec.dataSource`:** Creating a `PersistentVolumeClaim` whose `spec.dataSource` (or `spec.dataSourceRef`) references a ready `VolumeSnapshot` (`apiGroup: snapshot.storage.k8s.io`, `kind: VolumeSnapshot`) provisions a new PV populated with the verified point-in-time bytes.
5. **Deletion and garbage collection:** Deleting a `VolumeSnapshot` enforces the bound `VolumeSnapshotContent`'s `deletionPolicy` (`Delete` removes both the `VolumeSnapshotContent` and the on-disk snapshot directory; `Retain` preserves both).

### Example: Snapshot and Restore Workflow

```yaml
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata:
  name: app-data-snap-1
spec:
  volumeSnapshotClassName: tachyk-local-path-snapclass
  source:
    persistentVolumeClaimName: app-data
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: app-data-restored
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 1Gi
  dataSource:
    apiGroup: snapshot.storage.k8s.io
    kind: VolumeSnapshot
    name: app-data-snap-1
```

## Prometheus Metrics

`GET /metrics` exposes built-in CSI and snapshot telemetry:

| Metric | Type | Description |
| --- | --- | --- |
| `tachyk_csi_volumes_total` | Gauge | Number of provisioned local-path CSI persistent volumes. |
| `tachyk_csi_volume_bytes` | Gauge | Total provisioned capacity in bytes across local-path CSI volumes. |
| `tachyk_csi_snapshots_total` | Gauge | Number of local-path CSI volume snapshots. |
| `tachyk_csi_operations_total{operation,result}` | Counter | Total CSI operations (`provision`, `expand`, `delete_volume`, `release_volume`, `snapshot_create`, `snapshot_restore`, `snapshot_delete`, `snapshot_retain`) by result (`ok` or `error`). |
| `tachyk_csi_operation_errors_total{operation}` | Counter | Total failed CSI operations by operation type. |
| `tachyk_csi_operation_duration_seconds` | Summary | Cumulative CSI operation latency (`_sum` and `_count`). |
