use crate::admission::{ADMISSION_GROUP_VERSION, AdmissionRegistry};
use crate::crd::{CRD_GROUP_VERSION, CRD_PLURAL, CrdRegistry};
use crate::protobuf::decode_request_body;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use tachyk_store::Store;

pub(crate) const FOREGROUND_DELETION_FINALIZER: &str = "foregroundDeletion";

const PROTECTED_NAMESPACES: &[&str] = &["default", "kube-system", "kube-public", "kube-node-lease"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PropagationPolicy {
    Background,
    Foreground,
    Orphan,
}

impl PropagationPolicy {
    pub(crate) fn parse(query: &HashMap<String, String>, body: &[u8]) -> Result<Self, String> {
        let body_val = if !body.is_empty() {
            decode_request_body(None, body, "meta.k8s.io/v1", "DeleteOptions").ok()
        } else {
            None
        };
        let raw = if let Some(q) = query.get("propagationPolicy") {
            Some(q.clone())
        } else if let Some(p) = body_val
            .as_ref()
            .and_then(|v| v.get("propagationPolicy").and_then(Value::as_str))
        {
            Some(p.to_string())
        } else if query.get("orphanDependents").map(String::as_str) == Some("true")
            || body_val
                .as_ref()
                .and_then(|v| v.get("orphanDependents").and_then(Value::as_bool))
                == Some(true)
        {
            Some("Orphan".to_string())
        } else {
            None
        };

        match raw.as_deref() {
            None | Some("") | Some("Background") => Ok(Self::Background),
            Some("Foreground") => Ok(Self::Foreground),
            Some("Orphan") => Ok(Self::Orphan),
            Some(other) => Err(format!(
                "invalid propagationPolicy '{other}' (expected Background, Foreground, or Orphan)"
            )),
        }
    }
}

pub(crate) fn is_protected_namespace(name: &str) -> bool {
    PROTECTED_NAMESPACES.contains(&name)
}

pub(crate) fn has_finalizers(obj: &Value) -> bool {
    obj.get("metadata")
        .and_then(|m| m.get("finalizers"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
}

pub(crate) fn has_namespace_spec_finalizers(obj: &Value) -> bool {
    obj.get("spec")
        .and_then(|s| s.get("finalizers"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
}

pub(crate) fn has_namespace_finalizers(obj: &Value) -> bool {
    has_finalizers(obj) || has_namespace_spec_finalizers(obj)
}

pub(crate) fn remove_namespace_spec_finalizer(obj: &mut Value, finalizer: &str) {
    if let Some(list) = obj
        .get_mut("spec")
        .and_then(Value::as_object_mut)
        .and_then(|s| s.get_mut("finalizers"))
        .and_then(Value::as_array_mut)
    {
        list.retain(|v| v.as_str() != Some(finalizer));
    }
}

pub(crate) fn has_deletion_timestamp(obj: &Value) -> bool {
    obj.get("metadata")
        .and_then(|m| m.get("deletionTimestamp"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

pub(crate) fn set_deletion_timestamp(obj: &mut Value, ts: &str) {
    if let Some(root) = obj.as_object_mut() {
        let md = root
            .entry("metadata".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(m) = md.as_object_mut() {
            let needs_ts = m
                .get("deletionTimestamp")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty);
            if needs_ts {
                m.insert(
                    "deletionTimestamp".to_string(),
                    Value::String(ts.to_string()),
                );
            }
        }
    }
}

pub(crate) fn add_finalizer(obj: &mut Value, finalizer: &str) {
    if let Some(root) = obj.as_object_mut() {
        let md = root
            .entry("metadata".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(m) = md.as_object_mut() {
            let arr = m
                .entry("finalizers".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(list) = arr.as_array_mut()
                && !list.iter().any(|v| v.as_str() == Some(finalizer))
            {
                list.push(Value::String(finalizer.to_string()));
            }
        }
    }
}

pub(crate) fn remove_finalizer(obj: &mut Value, finalizer: &str) {
    if let Some(list) = obj
        .get_mut("metadata")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut("finalizers"))
        .and_then(Value::as_array_mut)
    {
        list.retain(|v| v.as_str() != Some(finalizer));
    }
}

pub(crate) fn set_namespace_phase(obj: &mut Value, phase: &str) {
    if let Some(root) = obj.as_object_mut() {
        let status = root
            .entry("status".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(st) = status.as_object_mut() {
            st.insert("phase".to_string(), Value::String(phase.to_string()));
        }
    }
}

pub(crate) fn extract_uid(obj: &Value) -> Option<String> {
    obj.get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(crate) fn extract_owner_uids(obj: &Value) -> Vec<String> {
    obj.get("metadata")
        .and_then(|m| m.get("ownerReferences"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r.get("uid").and_then(Value::as_str))
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn object_owned_by(obj: &Value, parent_uid: &str) -> bool {
    obj.get("metadata")
        .and_then(|m| m.get("ownerReferences"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|r| r.get("uid").and_then(Value::as_str) == Some(parent_uid))
        })
}

fn cleanup_side_registries(
    store: &Store,
    key: &str,
    crds: &CrdRegistry,
    admission: &AdmissionRegistry,
) {
    let Some(rest) = key.strip_prefix("k8s/") else {
        return;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() == 4 && parts[0] == "v1" && parts[1] == "pods" {
        crate::pod_bridge::delete_bridged_native_pod(store, parts[2], parts[3]);
    } else if parts.len() == 4
        && parts[0] == "admissionregistration.k8s.io"
        && (parts[1] == "v1" || parts[1] == "v1beta1")
    {
        let _ = ADMISSION_GROUP_VERSION;
        admission.remove_by_name(parts[2], parts[3]);
    } else if parts.len() == 4
        && parts[0] == "apiextensions.k8s.io"
        && parts[1] == "v1"
        && parts[2] == CRD_PLURAL
    {
        let _ = CRD_GROUP_VERSION;
        crds.remove_by_crd_name(parts[3]);
    }
}

/// Cascade-deletes all dependent objects whose metadata.ownerReferences point to `parent_uid`.
/// Respects dependents' own finalizers (setting deletionTimestamp instead of deleting).
/// Returns `true` if any dependent still remains blocked on a finalizer.
pub(crate) fn cascade_delete_dependents(
    store: &Store,
    crds: &CrdRegistry,
    admission: &AdmissionRegistry,
    parent_uid: &str,
    ts: &str,
) -> bool {
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    queue.push_back(parent_uid.to_string());
    visited.insert(parent_uid.to_string());

    let mut remaining_dependents = false;

    while let Some(uid) = queue.pop_front() {
        let entries = store.list_prefix(b"k8s/");
        let mut live_owners = HashSet::new();
        for entry in &entries {
            if let Ok(obj) = serde_json::from_slice::<Value>(&entry.value)
                && !has_deletion_timestamp(&obj)
                && let Some(obj_uid) = extract_uid(&obj)
                && !visited.contains(&obj_uid)
            {
                live_owners.insert(obj_uid);
            }
        }
        for entry in entries {
            let Ok(mut dep) = serde_json::from_slice::<Value>(&entry.value) else {
                continue;
            };
            if !object_owned_by(&dep, &uid) {
                continue;
            }
            // If another ownerReference still points to an existing, non-deleting owner,
            // preserve the dependent and strip only the stale ownerReference.
            let has_other_live_owner = extract_owner_uids(&dep)
                .iter()
                .any(|other_uid| other_uid != &uid && live_owners.contains(other_uid));
            if has_other_live_owner {
                if let Some(refs) = dep
                    .get_mut("metadata")
                    .and_then(|m| m.get_mut("ownerReferences"))
                    .and_then(Value::as_array_mut)
                {
                    refs.retain(|r| r.get("uid").and_then(Value::as_str) != Some(uid.as_str()));
                }
                if let Ok(encoded) = serde_json::to_vec(&dep) {
                    let _ = store.put(entry.key.clone(), encoded);
                }
                continue;
            }
            let key_str = String::from_utf8_lossy(&entry.key).into_owned();
            if has_finalizers(&dep) {
                if !has_deletion_timestamp(&dep) {
                    set_deletion_timestamp(&mut dep, ts);
                    let encoded = serde_json::to_vec(&dep).unwrap_or_default();
                    let _ = store.put(entry.key.clone(), encoded);
                }
                remaining_dependents = true;
            } else {
                if let Some(dep_uid) = extract_uid(&dep)
                    && visited.insert(dep_uid.clone())
                {
                    queue.push_back(dep_uid);
                }
                let _ = store.delete(&entry.key);
                cleanup_side_registries(store, &key_str, crds, admission);
            }
        }
    }

    remaining_dependents
}

fn is_workload_controller_key(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("k8s/") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() < 4 {
        return false;
    }
    matches!(
        (parts[0], parts[1], parts[2]),
        (
            "apps",
            "v1",
            "deployments" | "replicasets" | "statefulsets" | "daemonsets"
        ) | ("batch", "v1", "jobs" | "cronjobs")
    ) || (parts[0] == "v1" && parts[1] == "replicationcontrollers")
}

/// Sets standard Kubernetes namespace-controller deletion conditions on a Terminating Namespace.
pub(crate) fn set_namespace_deletion_conditions(ns_obj: &mut Value, ts: &str, remaining: usize) {
    let Some(root) = ns_obj.as_object_mut() else {
        return;
    };
    let status = root
        .entry("status".to_string())
        .or_insert_with(|| json!({}));
    if let Some(st) = status.as_object_mut() {
        st.insert(
            "phase".to_string(),
            Value::String("Terminating".to_string()),
        );
        let content_rem_status = if remaining > 0 { "True" } else { "False" };
        let content_rem_reason = if remaining > 0 {
            "SomeResourcesRemain"
        } else {
            "ContentRemoved"
        };
        let content_rem_msg = if remaining > 0 {
            format!("Some resources are remaining: {remaining} object(s)")
        } else {
            "All content successfully removed".to_string()
        };
        st.insert(
            "conditions".to_string(),
            json!([
                {
                    "type": "NamespaceDeletionDiscoveryFailure",
                    "status": "False",
                    "lastTransitionTime": ts,
                    "reason": "ResourcesDiscovered",
                    "message": "All resources successfully discovered"
                },
                {
                    "type": "NamespaceDeletionGroupVersionParsingFailure",
                    "status": "False",
                    "lastTransitionTime": ts,
                    "reason": "ParsedGroupVersions",
                    "message": "All legacy kube types successfully parsed"
                },
                {
                    "type": "NamespaceDeletionContentFailure",
                    "status": "False",
                    "lastTransitionTime": ts,
                    "reason": "ContentDeleted",
                    "message": "All content successfully deleted, may be waiting on finalization"
                },
                {
                    "type": "NamespaceContentRemaining",
                    "status": content_rem_status,
                    "lastTransitionTime": ts,
                    "reason": content_rem_reason,
                    "message": content_rem_msg
                },
                {
                    "type": "NamespaceFinalizersRemaining",
                    "status": content_rem_status,
                    "lastTransitionTime": ts,
                    "reason": if remaining > 0 { "SomeFinalizersRemain" } else { "ContentHasNoFinalizers" },
                    "message": if remaining > 0 {
                        "Some content in the namespace has finalizers remaining"
                    } else {
                        "All content-preserving finalizers finished"
                    }
                }
            ]),
        );
    }
}

/// Deletes all namespaced resources inside `ns_name`, respecting KEP-5080 ordered namespace
/// deletion (Pods are deleted before all other resources) and object finalizers.
/// If any Pod remains held by a finalizer, non-Pod resources are left intact until all Pods
/// in the namespace have been removed.
/// Returns the count of resources that remain in `ns_name`.
pub(crate) fn purge_namespace_resources(
    store: &Store,
    crds: &CrdRegistry,
    admission: &AdmissionRegistry,
    ns_name: &str,
    ts: &str,
) -> usize {
    let entries = store.list_prefix(b"k8s/");
    let pod_prefix = format!("k8s/v1/pods/{ns_name}/");
    let mut pods = Vec::new();
    let mut controllers = Vec::new();
    let mut others = Vec::new();

    for entry in entries {
        let Ok(obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let is_in_ns = obj
            .get("metadata")
            .and_then(|m| m.get("namespace"))
            .and_then(Value::as_str)
            == Some(ns_name);
        if !is_in_ns {
            continue;
        }
        let key_str = String::from_utf8_lossy(&entry.key).into_owned();
        if key_str.starts_with(&pod_prefix) {
            pods.push((entry.key, key_str, obj));
        } else if is_workload_controller_key(&key_str) {
            controllers.push((entry.key, key_str, obj));
        } else {
            others.push((entry.key, key_str, obj));
        }
    }

    // Phase 1 (KEP-5080): delete Pods first. If any Pod remains due to finalizers,
    // defer deletion of all other resources (ConfigMaps, Secrets, etc.) until Pods are gone.
    let mut remaining_pods = 0usize;
    for (key, key_str, mut obj) in pods {
        if has_finalizers(&obj) {
            if !has_deletion_timestamp(&obj) {
                set_deletion_timestamp(&mut obj, ts);
                let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                let _ = store.put(key, encoded);
            }
            remaining_pods += 1;
        } else {
            let _ = store.delete(&key);
            cleanup_side_registries(store, &key_str, crds, admission);
        }
    }
    if remaining_pods > 0 {
        return remaining_pods + controllers.len() + others.len();
    }

    // Phase 2: all Pods are gone; purge workload controllers first so they cannot recreate Pods,
    // then purge all remaining resources in the namespace.
    let mut remaining = 0usize;
    for (key, key_str, mut obj) in controllers.into_iter().chain(others) {
        if has_finalizers(&obj) {
            if !has_deletion_timestamp(&obj) {
                set_deletion_timestamp(&mut obj, ts);
                let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                let _ = store.put(key, encoded);
            }
            remaining += 1;
        } else {
            let _ = store.delete(&key);
            cleanup_side_registries(store, &key_str, crds, admission);
        }
    }

    // A controller that started before deletion may have created Pods after the
    // first pass. Its controllers are now gone, so remove those late Pods.
    for entry in store.list_prefix(pod_prefix.as_bytes()) {
        let Ok(mut pod) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let key_str = String::from_utf8_lossy(&entry.key).into_owned();
        if has_finalizers(&pod) {
            if !has_deletion_timestamp(&pod) {
                set_deletion_timestamp(&mut pod, ts);
                let encoded = serde_json::to_vec(&pod).unwrap_or_default();
                let _ = store.put(entry.key, encoded);
            }
            remaining += 1;
        } else {
            let _ = store.delete(&entry.key);
            cleanup_side_registries(store, &key_str, crds, admission);
        }
    }

    // Purge any remaining native bridged pod/container records for this namespace so
    // tachyk-agent tears down every container even if a K8s Pod record was already gone.
    let native_pod_prefix = format!("pods/{ns_name}/");
    for entry in store.list_prefix(native_pod_prefix.as_bytes()) {
        let _ = store.delete(&entry.key);
    }
    let native_containers_prefix = format!("pod_containers/{ns_name}/");
    for entry in store.list_prefix(native_containers_prefix.as_bytes()) {
        let _ = store.delete(&entry.key);
    }

    remaining
}

fn count_namespace_resources(store: &Store, ns_name: &str) -> usize {
    store
        .list_prefix(b"k8s/")
        .into_iter()
        .filter(|entry| {
            serde_json::from_slice::<Value>(&entry.value)
                .ok()
                .and_then(|v| {
                    v.get("metadata")
                        .and_then(|m| m.get("namespace"))
                        .and_then(Value::as_str)
                        .map(|n| n == ns_name)
                })
                .unwrap_or(false)
        })
        .count()
}

/// If `ns_name` is in Terminating state, advances ordered namespace deletion and removes
/// the Namespace object once no finalizers and no remaining resources exist.
pub(crate) fn try_finalize_terminating_namespace(
    store: &Store,
    crds: &CrdRegistry,
    admission: &AdmissionRegistry,
    ns_name: &str,
    ts: &str,
) {
    let ns_key = format!("k8s/v1/namespaces/_cluster/{ns_name}");
    let Some(entry) = store.get(ns_key.as_bytes()) else {
        return;
    };
    let Ok(mut ns_obj) = serde_json::from_slice::<Value>(&entry.value) else {
        return;
    };
    if !has_deletion_timestamp(&ns_obj) {
        return;
    }
    let remaining = purge_namespace_resources(store, crds, admission, ns_name, ts);
    let total_remaining = if remaining == 0 {
        count_namespace_resources(store, ns_name)
    } else {
        remaining
    };
    if total_remaining == 0 {
        remove_namespace_spec_finalizer(&mut ns_obj, "kubernetes");
    }
    if !has_namespace_finalizers(&ns_obj) && total_remaining == 0 {
        let _ = store.delete(ns_key.as_bytes());
    } else {
        set_namespace_deletion_conditions(&mut ns_obj, ts, remaining);
        let encoded = serde_json::to_vec(&ns_obj).unwrap_or_default();
        let _ = store.put(ns_key.into_bytes(), encoded);
    }
}

fn has_any_dependent(store: &Store, owner_uid: &str) -> bool {
    store.list_prefix(b"k8s/").into_iter().any(|entry| {
        serde_json::from_slice::<Value>(&entry.value)
            .ok()
            .is_some_and(|v| object_owned_by(&v, owner_uid))
    })
}

/// After a dependent object is finalized, checks whether any of its owners were waiting on
/// `foregroundDeletion` and finalizes them if no dependents remain.
pub(crate) fn try_finalize_foreground_owners(
    store: &Store,
    crds: &CrdRegistry,
    admission: &AdmissionRegistry,
    owner_uids: &[String],
) {
    if owner_uids.is_empty() {
        return;
    }
    let entries = store.list_prefix(b"k8s/");
    for owner_uid in owner_uids {
        for entry in &entries {
            let Ok(mut obj) = serde_json::from_slice::<Value>(&entry.value) else {
                continue;
            };
            if extract_uid(&obj).as_deref() != Some(owner_uid.as_str()) {
                continue;
            }
            if !has_deletion_timestamp(&obj) {
                continue;
            }
            let has_fg = obj
                .get("metadata")
                .and_then(|m| m.get("finalizers"))
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|v| v.as_str() == Some(FOREGROUND_DELETION_FINALIZER))
                });
            if !has_fg {
                continue;
            }
            if !has_any_dependent(store, owner_uid) {
                remove_finalizer(&mut obj, FOREGROUND_DELETION_FINALIZER);
                let key_str = String::from_utf8_lossy(&entry.key).into_owned();
                if !has_finalizers(&obj) {
                    let _ = store.delete(&entry.key);
                    cleanup_side_registries(store, &key_str, crds, admission);
                    let grand_owners = extract_owner_uids(&obj);
                    try_finalize_foreground_owners(store, crds, admission, &grand_owners);
                } else {
                    let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                    let _ = store.put(entry.key.clone(), encoded);
                }
            }
        }
    }
}

/// Removes `ownerReferences` entries referencing `deleted_owner_uid` from all objects in the store
/// when a parent is deleted with `PropagationPolicy::Orphan`.
pub(crate) fn orphan_dependents(store: &Store, deleted_owner_uid: &str) {
    if deleted_owner_uid.is_empty() {
        return;
    }
    for entry in store.list_prefix(b"k8s/") {
        let Ok(mut obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let changed = if let Some(refs) = obj
            .get_mut("metadata")
            .and_then(|m| m.get_mut("ownerReferences"))
            .and_then(Value::as_array_mut)
        {
            let before = refs.len();
            refs.retain(|r| r.get("uid").and_then(Value::as_str) != Some(deleted_owner_uid));
            let after = refs.len();
            if after == 0
                && before > 0
                && let Some(md) = obj.get_mut("metadata").and_then(Value::as_object_mut)
            {
                md.remove("ownerReferences");
            }
            after != before
        } else {
            false
        };
        if changed && let Ok(encoded) = serde_json::to_vec(&obj) {
            let _ = store.put(entry.key, encoded);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tachyk_store::StoreConfig;
    use tempfile::TempDir;

    #[test]
    fn propagation_policy_parses_query_and_body() {
        let mut q = HashMap::new();
        assert_eq!(
            PropagationPolicy::parse(&q, b"").unwrap(),
            PropagationPolicy::Background
        );
        q.insert("propagationPolicy".to_string(), "Orphan".to_string());
        assert_eq!(
            PropagationPolicy::parse(&q, b"").unwrap(),
            PropagationPolicy::Orphan
        );
        let empty_q = HashMap::new();
        assert_eq!(
            PropagationPolicy::parse(&empty_q, br#"{"propagationPolicy":"Foreground"}"#).unwrap(),
            PropagationPolicy::Foreground
        );
        assert!(PropagationPolicy::parse(&empty_q, br#"{"propagationPolicy":"Invalid"}"#).is_err());
    }

    #[test]
    fn cascade_delete_respects_finalizers_and_deletes_unblocked_dependents() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let crds = CrdRegistry::new();
        let admission = AdmissionRegistry::new();

        let dep_plain = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "dep-plain",
                "namespace": "default",
                "uid": "uid-dep-1",
                "ownerReferences": [{ "uid": "uid-parent" }]
            }
        });
        let dep_fin = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "dep-fin",
                "namespace": "default",
                "uid": "uid-dep-2",
                "finalizers": ["example.com/hold"],
                "ownerReferences": [{ "uid": "uid-parent" }]
            }
        });
        store
            .put(
                b"k8s/v1/configmaps/default/dep-plain".to_vec(),
                serde_json::to_vec(&dep_plain).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/configmaps/default/dep-fin".to_vec(),
                serde_json::to_vec(&dep_fin).unwrap(),
            )
            .unwrap();

        let remaining = cascade_delete_dependents(
            &store,
            &crds,
            &admission,
            "uid-parent",
            "2026-12-23T00:00:01Z",
        );
        assert!(remaining);
        assert!(store.get(b"k8s/v1/configmaps/default/dep-plain").is_none());
        let held = store.get(b"k8s/v1/configmaps/default/dep-fin").unwrap();
        let held_val: Value = serde_json::from_slice(&held.value).unwrap();
        assert_eq!(
            held_val["metadata"]["deletionTimestamp"],
            "2026-12-23T00:00:01Z"
        );
    }

    #[test]
    fn protected_namespaces_are_identified() {
        assert!(is_protected_namespace("default"));
        assert!(is_protected_namespace("kube-system"));
        assert!(is_protected_namespace("kube-public"));
        assert!(is_protected_namespace("kube-node-lease"));
        assert!(!is_protected_namespace("team-a"));
    }

    #[test]
    fn purge_namespace_resources_removes_bridged_native_pods_and_containers() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let crds = CrdRegistry::new();
        let admission = AdmissionRegistry::new();

        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "conformance-pod", "namespace": "conformance" }
        });
        store
            .put(
                b"k8s/v1/pods/conformance/conformance-pod".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"pods/conformance/conformance-pod".to_vec(),
                b"native".to_vec(),
            )
            .unwrap();
        store
            .put(
                b"pod_containers/conformance/conformance-pod".to_vec(),
                b"[]".to_vec(),
            )
            .unwrap();

        let remaining = purge_namespace_resources(
            &store,
            &crds,
            &admission,
            "conformance",
            "2026-12-23T00:00:01Z",
        );
        assert_eq!(remaining, 0);
        assert!(
            store
                .get(b"k8s/v1/pods/conformance/conformance-pod")
                .is_none()
        );
        assert!(store.get(b"pods/conformance/conformance-pod").is_none());
        assert!(
            store
                .get(b"pod_containers/conformance/conformance-pod")
                .is_none()
        );
    }
    #[test]
    fn purge_namespace_resources_deletes_controllers_pods_and_orphaned_native_pods() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let crds = CrdRegistry::new();
        let admission = AdmissionRegistry::new();

        let dep = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "marker", "namespace": "ephemeral-ns" }
        });
        let rs = json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": { "name": "marker-rs", "namespace": "ephemeral-ns" }
        });
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "marker-pod", "namespace": "ephemeral-ns" }
        });
        let keep_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "keep-pod", "namespace": "other-ns" }
        });
        store
            .put(
                b"k8s/apps/v1/deployments/ephemeral-ns/marker".to_vec(),
                serde_json::to_vec(&dep).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/apps/v1/replicasets/ephemeral-ns/marker-rs".to_vec(),
                serde_json::to_vec(&rs).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/pods/ephemeral-ns/marker-pod".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/pods/other-ns/keep-pod".to_vec(),
                serde_json::to_vec(&keep_pod).unwrap(),
            )
            .unwrap();
        // Seed both a bridged native pod and an orphaned native pod in ephemeral-ns.
        store
            .put(
                b"pods/ephemeral-ns/marker-pod".to_vec(),
                b"native1".to_vec(),
            )
            .unwrap();
        store
            .put(
                b"pods/ephemeral-ns/orphan-pod".to_vec(),
                b"native2".to_vec(),
            )
            .unwrap();
        store
            .put(
                b"pod_containers/ephemeral-ns/orphan-pod".to_vec(),
                b"[]".to_vec(),
            )
            .unwrap();
        store
            .put(b"pods/other-ns/keep-pod".to_vec(), b"keep".to_vec())
            .unwrap();

        let remaining = purge_namespace_resources(
            &store,
            &crds,
            &admission,
            "ephemeral-ns",
            "2026-12-23T23:00:00Z",
        );
        assert_eq!(remaining, 0);
        assert!(store.list_prefix(b"pods/ephemeral-ns/").is_empty());
        assert!(
            store
                .list_prefix(b"pod_containers/ephemeral-ns/")
                .is_empty()
        );
        assert!(
            store
                .get(b"k8s/apps/v1/deployments/ephemeral-ns/marker")
                .is_none()
        );
        assert!(
            store
                .get(b"k8s/apps/v1/replicasets/ephemeral-ns/marker-rs")
                .is_none()
        );
        assert!(store.get(b"k8s/v1/pods/ephemeral-ns/marker-pod").is_none());
        // Other namespace untouched.
        assert!(store.get(b"k8s/v1/pods/other-ns/keep-pod").is_some());
        assert!(store.get(b"pods/other-ns/keep-pod").is_some());
    }

    #[test]
    fn ordered_namespace_deletion_removes_pods_before_configmaps() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let crds = CrdRegistry::new();
        let admission = AdmissionRegistry::new();
        let ts = "2026-12-24T15:00:00Z";

        let ns = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "ord-ns", "deletionTimestamp": ts },
            "status": { "phase": "Terminating" }
        });
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "p1",
                "namespace": "ord-ns",
                "finalizers": ["e2e.example.com/finalizer"]
            }
        });
        let cm = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "cm1", "namespace": "ord-ns" },
            "data": { "k": "v" }
        });
        store
            .put(
                b"k8s/v1/namespaces/_cluster/ord-ns".to_vec(),
                serde_json::to_vec(&ns).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/pods/ord-ns/p1".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/configmaps/ord-ns/cm1".to_vec(),
                serde_json::to_vec(&cm).unwrap(),
            )
            .unwrap();

        try_finalize_terminating_namespace(&store, &crds, &admission, "ord-ns", ts);

        // Pod must have deletionTimestamp; ConfigMap must still exist; Namespace must have condition.
        let pod_after: Value =
            serde_json::from_slice(&store.get(b"k8s/v1/pods/ord-ns/p1").unwrap().value).unwrap();
        assert!(has_deletion_timestamp(&pod_after));
        assert!(
            store.get(b"k8s/v1/configmaps/ord-ns/cm1").is_some(),
            "ConfigMap must wait for Pod deletion"
        );
        let ns_after: Value = serde_json::from_slice(
            &store
                .get(b"k8s/v1/namespaces/_cluster/ord-ns")
                .unwrap()
                .value,
        )
        .unwrap();
        let conds = ns_after["status"]["conditions"].as_array().unwrap();
        assert!(
            conds
                .iter()
                .any(|c| c["type"] == "NamespaceDeletionContentFailure")
        );

        // Remove Pod (simulating finalizer removal) -> ConfigMap and Namespace are now purged.
        store.delete(b"k8s/v1/pods/ord-ns/p1").unwrap();
        try_finalize_terminating_namespace(&store, &crds, &admission, "ord-ns", ts);
        assert!(store.get(b"k8s/v1/configmaps/ord-ns/cm1").is_none());
        assert!(store.get(b"k8s/v1/namespaces/_cluster/ord-ns").is_none());
    }

    #[test]
    fn cascade_delete_preserves_dependents_with_another_live_owner() {
        let dir = TempDir::new().expect("tempdir");
        let store = Store::open(dir.path(), StoreConfig::default()).expect("store");
        let crds = CrdRegistry::new();
        let admission = AdmissionRegistry::new();

        // Owner 1 (being deleted) and Owner 2 (remains live)
        let rc1 = json!({
            "apiVersion": "v1",
            "kind": "ReplicationController",
            "metadata": { "name": "rc1", "namespace": "default", "uid": "uid-rc1" }
        });
        let rc2 = json!({
            "apiVersion": "v1",
            "kind": "ReplicationController",
            "metadata": { "name": "rc2", "namespace": "default", "uid": "uid-rc2" }
        });
        let pod_single = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "pod-single",
                "namespace": "default",
                "uid": "uid-pod-single",
                "ownerReferences": [{ "apiVersion": "v1", "kind": "ReplicationController", "name": "rc1", "uid": "uid-rc1" }]
            }
        });
        let pod_shared = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "pod-shared",
                "namespace": "default",
                "uid": "uid-pod-shared",
                "ownerReferences": [
                    { "apiVersion": "v1", "kind": "ReplicationController", "name": "rc1", "uid": "uid-rc1" },
                    { "apiVersion": "v1", "kind": "ReplicationController", "name": "rc2", "uid": "uid-rc2" }
                ]
            }
        });

        store
            .put(
                b"k8s/v1/replicationcontrollers/default/rc1".to_vec(),
                serde_json::to_vec(&rc1).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/replicationcontrollers/default/rc2".to_vec(),
                serde_json::to_vec(&rc2).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/pods/default/pod-single".to_vec(),
                serde_json::to_vec(&pod_single).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/pods/default/pod-shared".to_vec(),
                serde_json::to_vec(&pod_shared).unwrap(),
            )
            .unwrap();

        let remaining =
            cascade_delete_dependents(&store, &crds, &admission, "uid-rc1", "2026-12-24T00:00:00Z");
        assert!(!remaining, "rc1 should not remain blocked by shared pod");
        assert!(
            store.get(b"k8s/v1/pods/default/pod-single").is_none(),
            "single-owner pod must be deleted"
        );

        let shared_entry = store
            .get(b"k8s/v1/pods/default/pod-shared")
            .expect("shared pod must survive");
        let shared_val: Value = serde_json::from_slice(&shared_entry.value).unwrap();
        assert!(
            shared_val["metadata"].get("deletionTimestamp").is_none(),
            "shared pod must have nil deletionTimestamp"
        );
        let refs = shared_val["metadata"]["ownerReferences"]
            .as_array()
            .unwrap();
        assert_eq!(refs.len(), 1, "stale ownerReference must be removed");
        assert_eq!(refs[0]["uid"], "uid-rc2");
    }
}
