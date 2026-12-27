//! Built-in Local-Path CSI Provisioner and VolumeSnapshot (`snapshot.storage.k8s.io/v1`) controller.
//!
//! Provides out-of-the-box dynamic `PersistentVolume` provisioning for `tachyk-local-path`
//! (`WaitForFirstConsumer` and `Immediate` binding modes, node affinity, `Delete`/`Retain`
//! reclaim policies, quota enforcement, and online volume expansion) alongside atomic
//! point-in-time `VolumeSnapshot` creation, SHA-256 manifest verification, restore via
//! `PVC.spec.dataSource`, and snapshot garbage collection.

use crate::bootstrap::{now_rfc3339, synthetic_uid};
use serde_json::{Map, Value, json};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tachyk_agent::csi::{
    CsiMetrics, DEFAULT_LOCAL_STORAGE_PATH, DEFAULT_STORAGE_CLASS_NAME,
    DEFAULT_VOLUME_SNAPSHOT_CLASS_NAME, LOCAL_PATH_CSI_DRIVER, LocalPathCsiDriver,
};
use tachyk_store::Store;

pub const DEFAULT_SC_ANNOTATION: &str = "storageclass.kubernetes.io/is-default-class";
pub const DEFAULT_VSC_ANNOTATION: &str = "snapshot.storage.kubernetes.io/is-default-class";
pub const SNAPSHOT_SHA256_ANNOTATION: &str = "storage.tachyk.io/snapshot-sha256";
pub const SELECTED_NODE_ANNOTATION: &str = "volume.kubernetes.io/selected-node";
pub const SNAPSHOT_API_GROUP: &str = "snapshot.storage.k8s.io";
pub const SNAPSHOT_API_VERSION: &str = "snapshot.storage.k8s.io/v1";

/// Configuration for the built-in local-path CSI provisioner and snapshot controller.
#[derive(Debug, Clone)]
pub struct LocalStorageConfig {
    /// Enable or disable built-in local-path CSI provisioning and default StorageClass/SnapshotClass.
    pub enabled: bool,
    /// Root directory on local disk holding `volumes/` and `snapshots/`.
    pub root_dir: PathBuf,
    /// Name of the default StorageClass seeded at startup.
    pub default_storage_class: String,
    /// Name of the default VolumeSnapshotClass seeded at startup.
    pub default_snapshot_class: String,
    /// Optional explicit node name fallback when no Ready Kubernetes Node exists yet.
    pub node_name: Option<String>,
    /// Optional cluster-wide local-path capacity quota in bytes (`None` = unlimited).
    pub max_total_capacity_bytes: Option<u64>,
}

impl Default for LocalStorageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            root_dir: PathBuf::from(DEFAULT_LOCAL_STORAGE_PATH),
            default_storage_class: DEFAULT_STORAGE_CLASS_NAME.to_string(),
            default_snapshot_class: DEFAULT_VOLUME_SNAPSHOT_CLASS_NAME.to_string(),
            node_name: None,
            max_total_capacity_bytes: None,
        }
    }
}

/// Controller managing built-in local-path PV provisioning and `snapshot.storage.k8s.io/v1` snapshots.
pub struct LocalStorageController {
    config: LocalStorageConfig,
    driver: OnceLock<Result<LocalPathCsiDriver, String>>,
    metrics: Arc<CsiMetrics>,
}

impl LocalStorageController {
    pub fn new(config: LocalStorageConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            driver: OnceLock::new(),
            metrics: CsiMetrics::new(),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn config(&self) -> &LocalStorageConfig {
        &self.config
    }

    pub fn metrics(&self) -> &Arc<CsiMetrics> {
        &self.metrics
    }

    fn driver(&self) -> Result<&LocalPathCsiDriver, String> {
        self.driver
            .get_or_init(|| {
                LocalPathCsiDriver::new(self.config.root_dir.clone()).map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Seeds default `StorageClass`, `CSIDriver`, and `VolumeSnapshotClass` when enabled.
    pub fn bootstrap(&self, store: &Store) {
        if !self.config.enabled {
            return;
        }
        let _ = self.driver();
        let ts = now_rfc3339();

        let sc_name = &self.config.default_storage_class;
        let sc_key = format!("k8s/storage.k8s.io/v1/storageclasses/_cluster/{sc_name}");
        if store.get(sc_key.as_bytes()).is_none() {
            let sc = json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "StorageClass",
                "metadata": {
                    "name": sc_name,
                    "uid": synthetic_uid(&format!("sc:{sc_name}")),
                    "creationTimestamp": ts,
                    "annotations": {
                        DEFAULT_SC_ANNOTATION: "true"
                    }
                },
                "provisioner": LOCAL_PATH_CSI_DRIVER,
                "reclaimPolicy": "Delete",
                "volumeBindingMode": "WaitForFirstConsumer",
                "allowVolumeExpansion": true
            });
            put_json(store, &sc_key, sc);
        }

        let drv_key = format!("k8s/storage.k8s.io/v1/csidrivers/_cluster/{LOCAL_PATH_CSI_DRIVER}");
        if store.get(drv_key.as_bytes()).is_none() {
            let drv = json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "CSIDriver",
                "metadata": {
                    "name": LOCAL_PATH_CSI_DRIVER,
                    "uid": synthetic_uid(&format!("csidriver:{LOCAL_PATH_CSI_DRIVER}")),
                    "creationTimestamp": ts
                },
                "spec": {
                    "attachRequired": false,
                    "podInfoOnMount": true,
                    "volumeLifecycleModes": ["Persistent"]
                }
            });
            put_json(store, &drv_key, drv);
        }

        let vsc_name = &self.config.default_snapshot_class;
        let vsc_key =
            format!("k8s/{SNAPSHOT_API_VERSION}/volumesnapshotclasses/_cluster/{vsc_name}");
        if store.get(vsc_key.as_bytes()).is_none() {
            let vsc = json!({
                "apiVersion": SNAPSHOT_API_VERSION,
                "kind": "VolumeSnapshotClass",
                "metadata": {
                    "name": vsc_name,
                    "uid": synthetic_uid(&format!("vsc:{vsc_name}")),
                    "creationTimestamp": ts,
                    "annotations": {
                        DEFAULT_VSC_ANNOTATION: "true"
                    }
                },
                "driver": LOCAL_PATH_CSI_DRIVER,
                "deletionPolicy": "Delete"
            });
            put_json(store, &vsc_key, vsc);
        }

        self.refresh_metrics(store);
    }

    /// Reconciles a single PersistentVolumeClaim: dynamic provisioning (including restore from
    /// VolumeSnapshot via `spec.dataSource`) and online volume expansion.
    pub fn reconcile_pvc(&self, store: &Store, ns: &str, name: &str, ts: &str) {
        if !self.config.enabled {
            return;
        }
        let pvc_key = format!("k8s/v1/persistentvolumeclaims/{ns}/{name}");
        let Some(mut pvc) = get_json(store, &pvc_key) else {
            return;
        };

        let phase = pvc
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            .unwrap_or("Pending");

        if phase == "Bound" {
            self.reconcile_pvc_expansion(store, &pvc_key, &mut pvc, ts);
            return;
        }

        let Some((sc_name, sc_obj)) = resolve_storage_class(store, &pvc) else {
            return;
        };
        let provisioner = sc_obj
            .get("provisioner")
            .and_then(Value::as_str)
            .unwrap_or("");
        if provisioner != LOCAL_PATH_CSI_DRIVER {
            return;
        }

        let binding_mode = sc_obj
            .get("volumeBindingMode")
            .and_then(Value::as_str)
            .unwrap_or("Immediate");

        let selected_node = if binding_mode == "WaitForFirstConsumer" {
            let annotated = pvc
                .get("metadata")
                .and_then(|m| m.get("annotations"))
                .and_then(|a| a.get(SELECTED_NODE_ANNOTATION))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if let Some(node) = annotated {
                Some(node)
            } else {
                find_consumer_pod_node(store, ns, name, self.config.node_name.as_deref())
            }
        } else {
            Some(select_default_node(store, self.config.node_name.as_deref()))
        };

        let Some(node_name) = selected_node else {
            return;
        };

        let requested_str = pvc
            .get("spec")
            .and_then(|s| s.get("resources"))
            .and_then(|r| r.get("requests"))
            .and_then(|req| req.get("storage"))
            .and_then(Value::as_str)
            .unwrap_or("1Gi")
            .to_string();
        let Some(requested_bytes) = parse_storage_bytes(&requested_str) else {
            self.metrics
                .record_operation("provision", false, Instant::now().elapsed());
            set_pvc_condition(
                &mut pvc,
                "ProvisioningFailed",
                "True",
                "InvalidCapacity",
                &format!("invalid storage quantity '{requested_str}'"),
                ts,
            );
            put_json(store, &pvc_key, pvc);
            return;
        };

        if let Some(limit) = self.config.max_total_capacity_bytes {
            let used = total_local_pv_capacity_bytes(store);
            if used.saturating_add(requested_bytes) > limit {
                self.metrics
                    .record_operation("provision", false, Instant::now().elapsed());
                set_pvc_condition(
                    &mut pvc,
                    "ProvisioningFailed",
                    "True",
                    "QuotaExceeded",
                    &format!(
                        "requested {requested_bytes} bytes would exceed local-path quota ({used}/{limit} bytes)"
                    ),
                    ts,
                );
                put_json(store, &pvc_key, pvc);
                return;
            }
        }

        let pvc_uid = pvc
            .get("metadata")
            .and_then(|m| m.get("uid"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| synthetic_uid(&format!("pvc:{ns}:{name}")));
        let pv_name = format!("pvc-{pvc_uid}");

        let started = Instant::now();
        let driver = match self.driver() {
            Ok(d) => d,
            Err(err) => {
                self.metrics
                    .record_operation("provision", false, started.elapsed());
                set_pvc_condition(
                    &mut pvc,
                    "ProvisioningFailed",
                    "True",
                    "DriverInitError",
                    &err,
                    ts,
                );
                put_json(store, &pvc_key, pvc);
                return;
            }
        };

        let snapshot_source = extract_snapshot_datasource(&pvc);
        let backing_dir = if let Some(snap_name) = snapshot_source {
            let snap_key = format!("k8s/{SNAPSHOT_API_VERSION}/volumesnapshots/{ns}/{snap_name}");
            let Some(snap_obj) = get_json(store, &snap_key) else {
                return;
            };
            let ready = snap_obj
                .get("status")
                .and_then(|s| s.get("readyToUse"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let Some(vsc_name) = snap_obj
                .get("status")
                .and_then(|s| s.get("boundVolumeSnapshotContentName"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return;
            };
            if !ready {
                return;
            }
            let vsc_key =
                format!("k8s/{SNAPSHOT_API_VERSION}/volumesnapshotcontents/_cluster/{vsc_name}");
            let Some(vsc_obj) = get_json(store, &vsc_key) else {
                return;
            };
            let Some(snap_handle) = vsc_obj
                .get("status")
                .and_then(|s| s.get("snapshotHandle"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return;
            };

            match driver.restore_volume_from_snapshot(snap_handle, &pv_name) {
                Ok(dir) => {
                    self.metrics
                        .record_operation("snapshot_restore", true, started.elapsed());
                    dir
                }
                Err(err) => {
                    self.metrics
                        .record_operation("snapshot_restore", false, started.elapsed());
                    set_pvc_condition(
                        &mut pvc,
                        "ProvisioningFailed",
                        "True",
                        "SnapshotRestoreFailed",
                        &err.to_string(),
                        ts,
                    );
                    put_json(store, &pvc_key, pvc);
                    return;
                }
            }
        } else {
            match driver.provision_volume(&pv_name) {
                Ok(dir) => dir,
                Err(err) => {
                    self.metrics
                        .record_operation("provision", false, started.elapsed());
                    set_pvc_condition(
                        &mut pvc,
                        "ProvisioningFailed",
                        "True",
                        "ProvisionError",
                        &err.to_string(),
                        ts,
                    );
                    put_json(store, &pvc_key, pvc);
                    return;
                }
            }
        };

        let reclaim_policy = sc_obj
            .get("reclaimPolicy")
            .and_then(Value::as_str)
            .unwrap_or("Delete");
        let access_modes = pvc
            .get("spec")
            .and_then(|s| s.get("accessModes"))
            .and_then(Value::as_array)
            .cloned()
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| vec![Value::String("ReadWriteOnce".to_string())]);
        let backing_str = backing_dir.to_string_lossy().into_owned();

        let pv_key = format!("k8s/v1/persistentvolumes/_cluster/{pv_name}");
        let pv = json!({
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "metadata": {
                "name": pv_name,
                "uid": synthetic_uid(&format!("pv:{pv_name}")),
                "creationTimestamp": ts,
                "annotations": {
                    "pv.kubernetes.io/provisioned-by": LOCAL_PATH_CSI_DRIVER
                }
            },
            "spec": {
                "capacity": {
                    "storage": requested_str
                },
                "accessModes": access_modes,
                "persistentVolumeReclaimPolicy": reclaim_policy,
                "storageClassName": sc_name,
                "volumeMode": "Filesystem",
                "csi": {
                    "driver": LOCAL_PATH_CSI_DRIVER,
                    "volumeHandle": pv_name,
                    "volumeAttributes": {
                        "path": backing_str,
                        "capacityBytes": requested_bytes.to_string()
                    }
                },
                "local": {
                    "path": backing_str
                },
                "claimRef": {
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "namespace": ns,
                    "name": name,
                    "uid": pvc_uid
                },
                "nodeAffinity": {
                    "required": {
                        "nodeSelectorTerms": [{
                            "matchExpressions": [{
                                "key": "kubernetes.io/hostname",
                                "operator": "In",
                                "values": [node_name]
                            }]
                        }]
                    }
                }
            },
            "status": {
                "phase": "Bound"
            }
        });
        put_json(store, &pv_key, pv);

        if let Some(root) = pvc.as_object_mut() {
            let md = root
                .entry("metadata".to_string())
                .or_insert_with(|| json!({}));
            if let Some(mdm) = md.as_object_mut() {
                let ann = mdm
                    .entry("annotations".to_string())
                    .or_insert_with(|| json!({}));
                if let Some(am) = ann.as_object_mut() {
                    am.insert(
                        "volume.beta.kubernetes.io/storage-provisioner".to_string(),
                        Value::String(LOCAL_PATH_CSI_DRIVER.to_string()),
                    );
                    am.insert(
                        "pv.kubernetes.io/bind-completed".to_string(),
                        Value::String("yes".to_string()),
                    );
                    am.insert(
                        "pv.kubernetes.io/bound-by-controller".to_string(),
                        Value::String("yes".to_string()),
                    );
                    am.insert(
                        SELECTED_NODE_ANNOTATION.to_string(),
                        Value::String(node_name),
                    );
                }
            }
            let spec = root.entry("spec".to_string()).or_insert_with(|| json!({}));
            if let Some(sm) = spec.as_object_mut() {
                sm.insert("volumeName".to_string(), Value::String(pv_name));
                sm.insert("storageClassName".to_string(), Value::String(sc_name));
            }
            let status = root
                .entry("status".to_string())
                .or_insert_with(|| json!({}));
            if let Some(stm) = status.as_object_mut() {
                stm.insert("phase".to_string(), Value::String("Bound".to_string()));
                stm.insert("accessModes".to_string(), Value::Array(access_modes));
                stm.insert("capacity".to_string(), json!({ "storage": requested_str }));
            }
        }
        put_json(store, &pvc_key, pvc);
        self.metrics
            .record_operation("provision", true, started.elapsed());
        self.refresh_metrics(store);
    }

    fn reconcile_pvc_expansion(&self, store: &Store, pvc_key: &str, pvc: &mut Value, ts: &str) {
        let Some(pv_name) = pvc
            .get("spec")
            .and_then(|s| s.get("volumeName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
        else {
            return;
        };
        let requested_str = pvc
            .get("spec")
            .and_then(|s| s.get("resources"))
            .and_then(|r| r.get("requests"))
            .and_then(|req| req.get("storage"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let current_str = pvc
            .get("status")
            .and_then(|s| s.get("capacity"))
            .and_then(|c| c.get("storage"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let (Some(req_bytes), Some(cur_bytes)) = (
            parse_storage_bytes(&requested_str),
            parse_storage_bytes(&current_str),
        ) else {
            return;
        };
        if req_bytes <= cur_bytes {
            return;
        }

        let Some((_sc_name, sc_obj)) = resolve_storage_class(store, pvc) else {
            return;
        };
        if sc_obj.get("provisioner").and_then(Value::as_str) != Some(LOCAL_PATH_CSI_DRIVER) {
            return;
        }
        if !sc_obj
            .get("allowVolumeExpansion")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return;
        }

        let started = Instant::now();
        let delta = req_bytes.saturating_sub(cur_bytes);
        if let Some(limit) = self.config.max_total_capacity_bytes {
            let used = total_local_pv_capacity_bytes(store);
            if used.saturating_add(delta) > limit {
                self.metrics
                    .record_operation("expand", false, started.elapsed());
                set_pvc_condition(
                    pvc,
                    "Resizing",
                    "False",
                    "QuotaExceeded",
                    &format!(
                        "expansion by {delta} bytes exceeds local-path quota ({used}/{limit})"
                    ),
                    ts,
                );
                put_json(store, pvc_key, pvc.clone());
                return;
            }
        }

        let pv_key = format!("k8s/v1/persistentvolumes/_cluster/{pv_name}");
        let Some(mut pv) = get_json(store, &pv_key) else {
            return;
        };
        if let Some(spec) = pv.get_mut("spec").and_then(Value::as_object_mut) {
            spec.insert("capacity".to_string(), json!({ "storage": requested_str }));
            if let Some(attrs) = spec
                .get_mut("csi")
                .and_then(|c| c.get_mut("volumeAttributes"))
                .and_then(Value::as_object_mut)
            {
                attrs.insert(
                    "capacityBytes".to_string(),
                    Value::String(req_bytes.to_string()),
                );
            }
        }
        put_json(store, &pv_key, pv);

        if let Some(stm) = pvc.get_mut("status").and_then(Value::as_object_mut) {
            stm.insert("capacity".to_string(), json!({ "storage": requested_str }));
        }
        put_json(store, pvc_key, pvc.clone());
        self.metrics
            .record_operation("expand", true, started.elapsed());
        self.refresh_metrics(store);
    }

    /// Triggers `WaitForFirstConsumer` provisioning for any Pending PVCs referenced by `pod`.
    /// Returns `true` if at least one referenced PVC became `Bound`.
    pub fn on_pod_changed(&self, store: &Store, ns: &str, pod: &Value, ts: &str) -> bool {
        if !self.config.enabled {
            return false;
        }
        let Some(vols) = pod
            .get("spec")
            .and_then(|s| s.get("volumes"))
            .and_then(Value::as_array)
        else {
            return false;
        };
        let pod_node = pod
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let mut bound_any = false;
        for vol in vols {
            let Some(claim_name) = vol
                .get("persistentVolumeClaim")
                .and_then(|p| p.get("claimName"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let pvc_key = format!("k8s/v1/persistentvolumeclaims/{ns}/{claim_name}");
            let Some(mut pvc) = get_json(store, &pvc_key) else {
                continue;
            };
            let was_bound = pvc
                .get("status")
                .and_then(|s| s.get("phase"))
                .and_then(Value::as_str)
                == Some("Bound");
            if was_bound {
                continue;
            }
            if let Some(ref node) = pod_node
                && let Some(md) = pvc.get_mut("metadata").and_then(Value::as_object_mut)
            {
                let ann = md
                    .entry("annotations".to_string())
                    .or_insert_with(|| json!({}));
                if let Some(am) = ann.as_object_mut() {
                    am.entry(SELECTED_NODE_ANNOTATION.to_string())
                        .or_insert_with(|| Value::String(node.clone()));
                }
                put_json(store, &pvc_key, pvc);
            }
            self.reconcile_pvc(store, ns, claim_name, ts);
            if get_json(store, &pvc_key)
                .and_then(|v| {
                    v.get("status")
                        .and_then(|s| s.get("phase"))
                        .and_then(Value::as_str)
                        .map(|p| p == "Bound")
                })
                .unwrap_or(false)
            {
                bound_any = true;
            }
        }
        bound_any
    }

    /// Handles PVC deletion according to the bound PV's `persistentVolumeReclaimPolicy`.
    pub fn on_pvc_deleted(&self, store: &Store, _ns: &str, pvc_obj: &Value, _ts: &str) {
        if !self.config.enabled {
            return;
        }
        let Some(pv_name) = pvc_obj
            .get("spec")
            .and_then(|s| s.get("volumeName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        let pv_key = format!("k8s/v1/persistentvolumes/_cluster/{pv_name}");
        let Some(mut pv) = get_json(store, &pv_key) else {
            return;
        };
        if pv
            .get("spec")
            .and_then(|s| s.get("csi"))
            .and_then(|c| c.get("driver"))
            .and_then(Value::as_str)
            != Some(LOCAL_PATH_CSI_DRIVER)
        {
            return;
        }

        let reclaim = pv
            .get("spec")
            .and_then(|s| s.get("persistentVolumeReclaimPolicy"))
            .and_then(Value::as_str)
            .unwrap_or("Retain");
        let vol_handle = pv
            .get("spec")
            .and_then(|s| s.get("csi"))
            .and_then(|c| c.get("volumeHandle"))
            .and_then(Value::as_str)
            .unwrap_or(pv_name);

        let started = Instant::now();
        if reclaim == "Delete" {
            let ok = match self.driver() {
                Ok(drv) => drv.delete_volume(vol_handle).is_ok(),
                Err(_) => false,
            };
            let _ = store.delete(pv_key.as_bytes());
            self.metrics
                .record_operation("delete_volume", ok, started.elapsed());
        } else {
            if let Some(root) = pv.as_object_mut() {
                let st = root
                    .entry("status".to_string())
                    .or_insert_with(|| json!({}));
                if let Some(stm) = st.as_object_mut() {
                    stm.insert("phase".to_string(), Value::String("Released".to_string()));
                }
            }
            put_json(store, &pv_key, pv);
            self.metrics
                .record_operation("release_volume", true, started.elapsed());
        }
        self.refresh_metrics(store);
    }

    /// Reconciles a `snapshot.storage.k8s.io/v1` `VolumeSnapshot`: takes an atomic point-in-time
    /// local snapshot with SHA-256 manifest verification and creates the bound `VolumeSnapshotContent`.
    pub fn reconcile_volume_snapshot(&self, store: &Store, ns: &str, name: &str, ts: &str) {
        if !self.config.enabled {
            return;
        }
        let vs_key = format!("k8s/{SNAPSHOT_API_VERSION}/volumesnapshots/{ns}/{name}");
        let Some(mut vs) = get_json(store, &vs_key) else {
            return;
        };
        if vs
            .get("status")
            .and_then(|s| s.get("readyToUse"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && vs
                .get("status")
                .and_then(|s| s.get("boundVolumeSnapshotContentName"))
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        {
            return;
        }

        let Some((vsc_class_name, vsc_class_obj)) = resolve_snapshot_class(store, &vs) else {
            return;
        };
        if vsc_class_obj.get("driver").and_then(Value::as_str) != Some(LOCAL_PATH_CSI_DRIVER) {
            return;
        }

        let Some(src_pvc_name) = vs
            .get("spec")
            .and_then(|s| s.get("source"))
            .and_then(|src| src.get("persistentVolumeClaimName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return;
        };

        let pvc_key = format!("k8s/v1/persistentvolumeclaims/{ns}/{src_pvc_name}");
        let Some(pvc) = get_json(store, &pvc_key) else {
            return;
        };
        if pvc
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            != Some("Bound")
        {
            return;
        }
        let Some(pv_name) = pvc
            .get("spec")
            .and_then(|s| s.get("volumeName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        let pv_key = format!("k8s/v1/persistentvolumes/_cluster/{pv_name}");
        let Some(pv) = get_json(store, &pv_key) else {
            return;
        };
        if pv
            .get("spec")
            .and_then(|s| s.get("csi"))
            .and_then(|c| c.get("driver"))
            .and_then(Value::as_str)
            != Some(LOCAL_PATH_CSI_DRIVER)
        {
            return;
        }
        let vol_handle = pv
            .get("spec")
            .and_then(|s| s.get("csi"))
            .and_then(|c| c.get("volumeHandle"))
            .and_then(Value::as_str)
            .unwrap_or(pv_name);

        let vs_uid = vs
            .get("metadata")
            .and_then(|m| m.get("uid"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| synthetic_uid(&format!("vs:{ns}:{name}")));
        let content_name = format!("snapcontent-{vs_uid}");
        let snap_handle = format!("snap-{vs_uid}");

        let started = Instant::now();
        let driver = match self.driver() {
            Ok(d) => d,
            Err(err) => {
                self.metrics
                    .record_operation("snapshot_create", false, started.elapsed());
                set_vs_error(&mut vs, &err, ts);
                put_json(store, &vs_key, vs);
                return;
            }
        };

        let manifest = match driver.create_snapshot(vol_handle, &snap_handle) {
            Ok(m) => m,
            Err(err) => {
                self.metrics
                    .record_operation("snapshot_create", false, started.elapsed());
                set_vs_error(&mut vs, &err.to_string(), ts);
                put_json(store, &vs_key, vs);
                return;
            }
        };

        let deletion_policy = vsc_class_obj
            .get("deletionPolicy")
            .and_then(Value::as_str)
            .unwrap_or("Delete");
        let creation_nanos = manifest.created_unix_secs.saturating_mul(1_000_000_000);

        let content_key =
            format!("k8s/{SNAPSHOT_API_VERSION}/volumesnapshotcontents/_cluster/{content_name}");
        let content = json!({
            "apiVersion": SNAPSHOT_API_VERSION,
            "kind": "VolumeSnapshotContent",
            "metadata": {
                "name": content_name,
                "uid": synthetic_uid(&format!("vsc-obj:{content_name}")),
                "creationTimestamp": ts,
                "annotations": {
                    SNAPSHOT_SHA256_ANNOTATION: manifest.root_sha256
                }
            },
            "spec": {
                "deletionPolicy": deletion_policy,
                "driver": LOCAL_PATH_CSI_DRIVER,
                "source": {
                    "volumeHandle": vol_handle
                },
                "volumeSnapshotClassName": vsc_class_name,
                "volumeSnapshotRef": {
                    "apiVersion": SNAPSHOT_API_VERSION,
                    "kind": "VolumeSnapshot",
                    "namespace": ns,
                    "name": name,
                    "uid": vs_uid
                }
            },
            "status": {
                "creationTime": creation_nanos,
                "readyToUse": true,
                "restoreSize": manifest.total_bytes,
                "snapshotHandle": snap_handle
            }
        });
        put_json(store, &content_key, content);

        if let Some(root) = vs.as_object_mut() {
            let md = root
                .entry("metadata".to_string())
                .or_insert_with(|| json!({}));
            if let Some(mdm) = md.as_object_mut() {
                let ann = mdm
                    .entry("annotations".to_string())
                    .or_insert_with(|| json!({}));
                if let Some(am) = ann.as_object_mut() {
                    am.insert(
                        SNAPSHOT_SHA256_ANNOTATION.to_string(),
                        Value::String(manifest.root_sha256),
                    );
                }
            }
            if let Some(spec) = root.get_mut("spec").and_then(Value::as_object_mut) {
                spec.entry("volumeSnapshotClassName".to_string())
                    .or_insert_with(|| Value::String(vsc_class_name));
            }
            root.insert(
                "status".to_string(),
                json!({
                    "boundVolumeSnapshotContentName": content_name,
                    "creationTime": ts,
                    "readyToUse": true,
                    "restoreSize": manifest.total_bytes.to_string()
                }),
            );
        }
        put_json(store, &vs_key, vs);
        self.metrics
            .record_operation("snapshot_create", true, started.elapsed());
        self.refresh_metrics(store);
    }

    /// Garbage-collects a deleted `VolumeSnapshot` and its bound `VolumeSnapshotContent`
    /// according to `deletionPolicy` (`Delete` or `Retain`).
    pub fn on_volume_snapshot_deleted(&self, store: &Store, ns: &str, vs_obj: &Value) {
        if !self.config.enabled {
            return;
        }
        let content_name = vs_obj
            .get("status")
            .and_then(|s| s.get("boundVolumeSnapshotContentName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                let vs_name = vs_obj
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)?;
                find_vsc_for_snapshot(store, ns, vs_name)
            });

        let Some(content_name) = content_name else {
            return;
        };
        let content_key =
            format!("k8s/{SNAPSHOT_API_VERSION}/volumesnapshotcontents/_cluster/{content_name}");
        let Some(content) = get_json(store, &content_key) else {
            return;
        };
        if content
            .get("spec")
            .and_then(|s| s.get("driver"))
            .and_then(Value::as_str)
            != Some(LOCAL_PATH_CSI_DRIVER)
        {
            return;
        }

        let deletion_policy = content
            .get("spec")
            .and_then(|s| s.get("deletionPolicy"))
            .and_then(Value::as_str)
            .unwrap_or("Delete");
        let started = Instant::now();
        if deletion_policy == "Delete" {
            let ok = if let Some(handle) = content
                .get("status")
                .and_then(|s| s.get("snapshotHandle"))
                .and_then(Value::as_str)
            {
                match self.driver() {
                    Ok(drv) => drv.delete_snapshot(handle).is_ok(),
                    Err(_) => false,
                }
            } else {
                true
            };
            let _ = store.delete(content_key.as_bytes());
            self.metrics
                .record_operation("snapshot_delete", ok, started.elapsed());
        } else {
            self.metrics
                .record_operation("snapshot_retain", true, started.elapsed());
        }
        self.refresh_metrics(store);
    }

    /// Cleans up on-disk snapshot data when a `VolumeSnapshotContent` is deleted directly.
    pub fn on_volume_snapshot_content_deleted(&self, store: &Store, vsc_obj: &Value) {
        if !self.config.enabled {
            return;
        }
        if vsc_obj
            .get("spec")
            .and_then(|s| s.get("driver"))
            .and_then(Value::as_str)
            != Some(LOCAL_PATH_CSI_DRIVER)
        {
            return;
        }
        let deletion_policy = vsc_obj
            .get("spec")
            .and_then(|s| s.get("deletionPolicy"))
            .and_then(Value::as_str)
            .unwrap_or("Delete");
        if deletion_policy == "Delete"
            && let Some(handle) = vsc_obj
                .get("status")
                .and_then(|s| s.get("snapshotHandle"))
                .and_then(Value::as_str)
            && let Ok(drv) = self.driver()
        {
            let _ = drv.delete_snapshot(handle);
        }
        self.refresh_metrics(store);
    }

    /// Recomputes live Prometheus gauges from the store.
    pub fn refresh_metrics(&self, store: &Store) {
        let mut volumes_total = 0u64;
        let mut volume_bytes = 0u64;
        for entry in store.list_prefix(b"k8s/v1/persistentvolumes/_cluster/") {
            if let Ok(pv) = serde_json::from_slice::<Value>(&entry.value)
                && pv
                    .get("spec")
                    .and_then(|s| s.get("csi"))
                    .and_then(|c| c.get("driver"))
                    .and_then(Value::as_str)
                    == Some(LOCAL_PATH_CSI_DRIVER)
            {
                volumes_total += 1;
                if let Some(cap) = pv
                    .get("spec")
                    .and_then(|s| s.get("capacity"))
                    .and_then(|c| c.get("storage"))
                    .and_then(Value::as_str)
                    .and_then(parse_storage_bytes)
                {
                    volume_bytes = volume_bytes.saturating_add(cap);
                }
            }
        }

        let mut snapshots_total = 0u64;
        let vsc_prefix = format!("k8s/{SNAPSHOT_API_VERSION}/volumesnapshotcontents/_cluster/");
        for entry in store.list_prefix(vsc_prefix.as_bytes()) {
            if let Ok(vsc) = serde_json::from_slice::<Value>(&entry.value)
                && vsc
                    .get("spec")
                    .and_then(|s| s.get("driver"))
                    .and_then(Value::as_str)
                    == Some(LOCAL_PATH_CSI_DRIVER)
            {
                snapshots_total += 1;
            }
        }

        self.metrics
            .set_gauges(volumes_total, volume_bytes, snapshots_total);
    }
}

/// Parses a Kubernetes storage quantity (e.g. `10Gi`, `512Mi`, `1024Ki`, `100M`, `4096`) into bytes.
pub fn parse_storage_bytes(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let suffixes: [(&str, u64); 12] = [
        ("Ki", 1024),
        ("Mi", 1024 * 1024),
        ("Gi", 1024 * 1024 * 1024),
        ("Ti", 1024 * 1024 * 1024 * 1024),
        ("Pi", 1024 * 1024 * 1024 * 1024 * 1024),
        ("K", 1_000),
        ("k", 1_000),
        ("M", 1_000_000),
        ("G", 1_000_000_000),
        ("T", 1_000_000_000_000),
        ("P", 1_000_000_000_000_000),
        ("B", 1),
    ];
    for (suf, mult) in suffixes {
        if let Some(num) = s.strip_suffix(suf) {
            let val: u64 = num.trim().parse().ok()?;
            return (val > 0).then(|| val.saturating_mul(mult));
        }
    }
    let val: u64 = s.parse().ok()?;
    (val > 0).then_some(val)
}

fn get_json(store: &Store, key: &str) -> Option<Value> {
    let entry = store.get(key.as_bytes())?;
    serde_json::from_slice(&entry.value).ok()
}

fn put_json(store: &Store, key: &str, mut obj: Value) {
    let next_rev = store.status().revision + 1;
    if let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert(
            "resourceVersion".to_string(),
            Value::String(next_rev.to_string()),
        );
    }
    if let Ok(encoded) = serde_json::to_vec(&obj) {
        let _ = store.put(key.as_bytes().to_vec(), encoded);
    }
}

fn resolve_storage_class(store: &Store, pvc: &Value) -> Option<(String, Value)> {
    if let Some(name) = pvc
        .get("spec")
        .and_then(|s| s.get("storageClassName"))
        .and_then(Value::as_str)
    {
        if name.is_empty() {
            return None;
        }
        let key = format!("k8s/storage.k8s.io/v1/storageclasses/_cluster/{name}");
        return get_json(store, &key).map(|v| (name.to_string(), v));
    }
    for entry in store.list_prefix(b"k8s/storage.k8s.io/v1/storageclasses/_cluster/") {
        if let Ok(sc) = serde_json::from_slice::<Value>(&entry.value)
            && sc
                .get("metadata")
                .and_then(|m| m.get("annotations"))
                .and_then(|a| a.get(DEFAULT_SC_ANNOTATION))
                .and_then(Value::as_str)
                == Some("true")
            && let Some(name) = sc
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
        {
            return Some((name.to_string(), sc));
        }
    }
    None
}

fn resolve_snapshot_class(store: &Store, vs: &Value) -> Option<(String, Value)> {
    if let Some(name) = vs
        .get("spec")
        .and_then(|s| s.get("volumeSnapshotClassName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let key = format!("k8s/{SNAPSHOT_API_VERSION}/volumesnapshotclasses/_cluster/{name}");
        return get_json(store, &key).map(|v| (name.to_string(), v));
    }
    let prefix = format!("k8s/{SNAPSHOT_API_VERSION}/volumesnapshotclasses/_cluster/");
    for entry in store.list_prefix(prefix.as_bytes()) {
        if let Ok(vsc) = serde_json::from_slice::<Value>(&entry.value)
            && vsc
                .get("metadata")
                .and_then(|m| m.get("annotations"))
                .and_then(|a| a.get(DEFAULT_VSC_ANNOTATION))
                .and_then(Value::as_str)
                == Some("true")
            && let Some(name) = vsc
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
        {
            return Some((name.to_string(), vsc));
        }
    }
    None
}

fn extract_snapshot_datasource(pvc: &Value) -> Option<String> {
    let spec = pvc.get("spec")?;
    for field in ["dataSource", "dataSourceRef"] {
        if let Some(ds) = spec.get(field).and_then(Value::as_object) {
            let api_group = ds.get("apiGroup").and_then(Value::as_str).unwrap_or("");
            let kind = ds.get("kind").and_then(Value::as_str).unwrap_or("");
            let name = ds.get("name").and_then(Value::as_str).unwrap_or("");
            if api_group == SNAPSHOT_API_GROUP && kind == "VolumeSnapshot" && !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn find_consumer_pod_node(
    store: &Store,
    ns: &str,
    claim_name: &str,
    fallback_node: Option<&str>,
) -> Option<String> {
    let prefix = format!("k8s/v1/pods/{ns}/");
    for entry in store.list_prefix(prefix.as_bytes()) {
        let Ok(pod) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let references = pod
            .get("spec")
            .and_then(|s| s.get("volumes"))
            .and_then(Value::as_array)
            .is_some_and(|vols| {
                vols.iter().any(|v| {
                    v.get("persistentVolumeClaim")
                        .and_then(|p| p.get("claimName"))
                        .and_then(Value::as_str)
                        == Some(claim_name)
                })
            });
        if references {
            if let Some(node) = pod
                .get("spec")
                .and_then(|s| s.get("nodeName"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                return Some(node.to_string());
            }
            return Some(select_default_node(store, fallback_node));
        }
    }
    None
}

fn select_default_node(store: &Store, fallback_node: Option<&str>) -> String {
    for entry in store.list_prefix(b"k8s/v1/nodes/_cluster/") {
        if let Ok(node) = serde_json::from_slice::<Value>(&entry.value)
            && let Some(name) = node
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            return name.to_string();
        }
    }
    fallback_node
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_string()
}

fn total_local_pv_capacity_bytes(store: &Store) -> u64 {
    let mut total = 0u64;
    for entry in store.list_prefix(b"k8s/v1/persistentvolumes/_cluster/") {
        if let Ok(pv) = serde_json::from_slice::<Value>(&entry.value)
            && pv
                .get("spec")
                .and_then(|s| s.get("csi"))
                .and_then(|c| c.get("driver"))
                .and_then(Value::as_str)
                == Some(LOCAL_PATH_CSI_DRIVER)
            && let Some(cap) = pv
                .get("spec")
                .and_then(|s| s.get("capacity"))
                .and_then(|c| c.get("storage"))
                .and_then(Value::as_str)
                .and_then(parse_storage_bytes)
        {
            total = total.saturating_add(cap);
        }
    }
    total
}

fn find_vsc_for_snapshot(store: &Store, ns: &str, name: &str) -> Option<String> {
    let prefix = format!("k8s/{SNAPSHOT_API_VERSION}/volumesnapshotcontents/_cluster/");
    for entry in store.list_prefix(prefix.as_bytes()) {
        if let Ok(vsc) = serde_json::from_slice::<Value>(&entry.value) {
            let r = vsc.get("spec").and_then(|s| s.get("volumeSnapshotRef"));
            if r.and_then(|v| v.get("namespace")).and_then(Value::as_str) == Some(ns)
                && r.and_then(|v| v.get("name")).and_then(Value::as_str) == Some(name)
                && let Some(cname) = vsc
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
            {
                return Some(cname.to_string());
            }
        }
    }
    None
}

fn set_pvc_condition(
    pvc: &mut Value,
    cond_type: &str,
    status: &str,
    reason: &str,
    message: &str,
    ts: &str,
) {
    let Some(root) = pvc.as_object_mut() else {
        return;
    };
    let st = root
        .entry("status".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(stm) = st.as_object_mut() {
        stm.insert(
            "conditions".to_string(),
            json!([{
                "type": cond_type,
                "status": status,
                "reason": reason,
                "message": message,
                "lastTransitionTime": ts
            }]),
        );
    }
}

fn set_vs_error(vs: &mut Value, message: &str, ts: &str) {
    if let Some(root) = vs.as_object_mut() {
        root.insert(
            "status".to_string(),
            json!({
                "readyToUse": false,
                "error": {
                    "time": ts,
                    "message": message
                }
            }),
        );
    }
}
