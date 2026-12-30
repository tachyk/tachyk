use crate::lifecycle::{extract_uid, has_deletion_timestamp};
use crate::networking::{on_pod_changed, on_pod_deleted};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use tachyk_net::EndpointRegistry;
use tachyk_store::Store;

static CTRL_UID_COUNTER: AtomicU64 = AtomicU64::new(1);
static POD_IP_COUNTER: AtomicU64 = AtomicU64::new(10);

static JOB_POD_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_job_pod_seq() -> usize {
    JOB_POD_SEQ.fetch_add(1, Ordering::Relaxed) as usize
}

/// Scans for terminated (Failed / Succeeded) pods owned by a StatefulSet
/// and reconciles their owning StatefulSets so evicted or rejected pods are
/// promptly deleted and recreated. Returns true if any StatefulSet was
/// reconciled.
pub(crate) fn reconcile_failed_statefulset_pods(
    store: &Store,
    registry: &EndpointRegistry,
    ts: &str,
) -> bool {
    let mut owners: BTreeSet<(String, String)> = BTreeSet::new();
    for (_key, pod) in list_json(store, "k8s/v1/pods/") {
        if !pod_is_terminated(&pod) || has_deletion_timestamp(&pod) {
            continue;
        }
        let ns = pod
            .get("metadata")
            .and_then(|m| m.get("namespace"))
            .and_then(Value::as_str)
            .unwrap_or("default");
        if let Some(refs) = pod
            .get("metadata")
            .and_then(|m| m.get("ownerReferences"))
            .and_then(Value::as_array)
        {
            for r in refs {
                if r.get("kind").and_then(Value::as_str) == Some("StatefulSet")
                    && let Some(owner_name) = r.get("name").and_then(Value::as_str)
                {
                    owners.insert((ns.to_string(), owner_name.to_string()));
                }
            }
        }
    }
    if owners.is_empty() {
        return false;
    }
    for (ns, name) in owners {
        reconcile_statefulset(store, registry, &ns, &name, ts);
    }
    true
}

fn next_ctrl_uid(prefix: &str) -> String {
    let seq = CTRL_UID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("tk-ctrl-{prefix}-{nanos:x}-{seq:x}")
}

fn next_pod_ip() -> String {
    let n = POD_IP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let b2 = ((n / 250) % 250) as u8;
    let b3 = ((n % 250) + 2) as u8;
    format!("10.244.{b2}.{b3}")
}

fn store_key(group: &str, plural: &str, ns: Option<&str>, name: &str) -> String {
    match ns {
        Some(n) => format!("k8s/{group}/{plural}/{n}/{name}"),
        None => format!("k8s/{group}/{plural}/{name}"),
    }
}

fn store_prefix(group: &str, plural: &str, ns: Option<&str>) -> String {
    match ns {
        Some(n) => format!("k8s/{group}/{plural}/{n}/"),
        None => format!("k8s/{group}/{plural}/"),
    }
}

fn get_json(store: &Store, key: &str) -> Option<Value> {
    let entry = store.get(key.as_bytes())?;
    serde_json::from_slice(&entry.value).ok()
}

fn fill_missing_fields(current: &mut Value, snapshot: &Value) {
    let (Some(current), Some(snapshot)) = (current.as_object_mut(), snapshot.as_object()) else {
        return;
    };
    for (key, value) in snapshot {
        match current.get_mut(key) {
            Some(existing) => fill_missing_fields(existing, value),
            None => {
                current.insert(key.clone(), value.clone());
            }
        }
    }
}

/// Writes controller-owned status, and optionally selected annotations, onto the
/// latest stored object. A reconcile works from a snapshot taken at its start.
/// Writing that snapshot back would restore spec fields, such as replicas, that
/// a concurrent API update changed in the meantime.
fn put_status_preserving_spec(
    store: &Store,
    key: &str,
    expected_uid: &str,
    snapshot: &Value,
    annotation_keys: &[&str],
) {
    let Some(mut current) = get_json(store, key) else {
        return;
    };
    if extract_uid(&current).as_deref() != Some(expected_uid) {
        return;
    }
    if let Some(status) = snapshot.get("status").cloned()
        && let Some(root) = current.as_object_mut()
    {
        root.insert("status".to_string(), status);
    }
    // Persist defaults the reconcile filled in, without replacing spec fields
    // that a concurrent update already set.
    if let Some(snapshot_spec) = snapshot.get("spec") {
        if let Some(current_spec) = current.get_mut("spec") {
            fill_missing_fields(current_spec, snapshot_spec);
        } else if let Some(root) = current.as_object_mut() {
            root.insert("spec".to_string(), snapshot_spec.clone());
        }
    }
    if !annotation_keys.is_empty() {
        let source = snapshot
            .get("metadata")
            .and_then(|m| m.get("annotations"))
            .and_then(Value::as_object);
        if let Some(source) = source
            && let Some(md) = current.get_mut("metadata").and_then(Value::as_object_mut)
        {
            let ann = md
                .entry("annotations".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(ann) = ann.as_object_mut() {
                for key_name in annotation_keys {
                    if let Some(value) = source.get(*key_name) {
                        ann.insert((*key_name).to_string(), value.clone());
                    }
                }
            }
        }
    }
    put_existing_json(store, key, expected_uid, &mut current);
}

fn put_json(store: &Store, key: &str, obj: &mut Value) {
    let next_rev = store.status().revision + 1;
    if let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert(
            "resourceVersion".to_string(),
            Value::String(next_rev.to_string()),
        );
    }
    let encoded = serde_json::to_vec(obj).unwrap_or_default();
    if let Ok(rec) = store.put(key.as_bytes().to_vec(), encoded)
        && let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut)
    {
        m.insert(
            "resourceVersion".to_string(),
            Value::String(rec.revision.to_string()),
        );
    }
}

/// Updates an existing object only if the key is still present with the same UID and
/// has not started deletion concurrently, preventing status reconciliation from resurrecting
/// objects deleted by concurrent GC or DELETE requests.
fn put_existing_json(store: &Store, key: &str, expected_uid: &str, obj: &mut Value) -> bool {
    let next_rev = store.status().revision + 1;
    if let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert(
            "resourceVersion".to_string(),
            Value::String(next_rev.to_string()),
        );
    }
    let encoded = serde_json::to_vec(&*obj).unwrap_or_default();
    // The existence, UID, and deletion-timestamp checks run atomically with the
    // write, so a concurrent delete (for example during `helm uninstall` or
    // namespace deletion) can never be undone by this status update.
    store
        .put_if(key.as_bytes().to_vec(), encoded, |current| {
            let Ok(current) = serde_json::from_slice::<Value>(current) else {
                return false;
            };
            if extract_uid(&current).as_deref() != Some(expected_uid) {
                return false;
            }
            !(has_deletion_timestamp(&current) && !has_deletion_timestamp(obj))
        })
        .unwrap_or(false)
}

fn list_json(store: &Store, prefix: &str) -> Vec<(String, Value)> {
    store
        .list_prefix(prefix.as_bytes())
        .into_iter()
        .filter_map(|e| {
            let key = String::from_utf8(e.key.to_vec()).ok()?;
            let val: Value = serde_json::from_slice(&e.value).ok()?;
            Some((key, val))
        })
        .collect()
}

/// Canonical deterministic hash used for pod-template-hash and ControllerRevision naming.
pub(crate) fn deterministic_hash(value: &Value) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    fn feed(h: &mut u64, bytes: &[u8]) {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x100000001b3);
        }
    }
    fn walk(h: &mut u64, v: &Value) {
        match v {
            Value::Null => feed(h, b"null;"),
            Value::Bool(b) => feed(h, if *b { b"true;" } else { b"false;" }),
            Value::Number(n) => {
                feed(h, b"num:");
                feed(h, n.to_string().as_bytes());
                feed(h, b";");
            }
            Value::String(s) => {
                feed(h, b"str:");
                feed(h, s.as_bytes());
                feed(h, b";");
            }
            Value::Array(arr) => {
                feed(h, b"[");
                for item in arr {
                    walk(h, item);
                }
                feed(h, b"]");
            }
            Value::Object(map) => {
                feed(h, b"{");
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for k in keys {
                    feed(h, k.as_bytes());
                    feed(h, b"=");
                    walk(h, &map[k]);
                }
                feed(h, b"}");
            }
        }
    }
    walk(&mut hash, value);
    const ALPHABET: &[u8] = b"bcdfghjklmnpqrstvwxz2456789";
    let mut out = String::with_capacity(10);
    let mut x = hash;
    for _ in 0..9 {
        out.push(ALPHABET[(x as usize) % ALPHABET.len()] as char);
        x /= ALPHABET.len() as u64;
        if x == 0 {
            x = hash.rotate_left(17) ^ 0x9e3779b97f4a7c15;
        }
    }
    out
}

fn short_suffix(seed: &str, idx: usize) -> String {
    let h = deterministic_hash(&json!({ "seed": seed, "idx": idx }));
    h.chars().take(5).collect()
}

fn build_owner_ref(api_version: &str, kind: &str, owner: &Value) -> Option<Value> {
    let name = owner
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)?;
    let uid = extract_uid(owner)?;
    Some(json!({
        "apiVersion": api_version,
        "kind": kind,
        "name": name,
        "uid": uid,
        "controller": true,
        "blockOwnerDeletion": true
    }))
}

fn is_owned_by(obj: &Value, owner_uid: &str) -> bool {
    obj.get("metadata")
        .and_then(|m| m.get("ownerReferences"))
        .and_then(Value::as_array)
        .is_some_and(|refs| {
            refs.iter()
                .any(|r| r.get("uid").and_then(Value::as_str) == Some(owner_uid))
        })
}

fn is_controlled_by(obj: &Value, owner_uid: &str) -> bool {
    obj.get("metadata")
        .and_then(|m| m.get("ownerReferences"))
        .and_then(Value::as_array)
        .is_some_and(|refs| {
            refs.iter().any(|r| {
                r.get("uid").and_then(Value::as_str) == Some(owner_uid)
                    && r.get("controller").and_then(Value::as_bool) == Some(true)
            })
        })
}

fn extract_controller_owner(obj: &Value) -> Option<(String, String, String)> {
    let refs = obj
        .get("metadata")
        .and_then(|m| m.get("ownerReferences"))
        .and_then(Value::as_array)?;
    for r in refs {
        let is_ctrl = r
            .get("controller")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if is_ctrl
            && let (Some(av), Some(kind), Some(name)) = (
                r.get("apiVersion").and_then(Value::as_str),
                r.get("kind").and_then(Value::as_str),
                r.get("name").and_then(Value::as_str),
            )
        {
            return Some((av.to_string(), kind.to_string(), name.to_string()));
        }
    }
    None
}

fn observed_generation(obj: &Value) -> i64 {
    obj.get("metadata")
        .and_then(|m| m.get("generation"))
        .and_then(Value::as_i64)
        .unwrap_or(1)
}

fn pod_is_ready(pod: &Value) -> bool {
    let phase = pod
        .get("status")
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        .unwrap_or("Pending");
    if phase != "Running" {
        return false;
    }
    if let Some(conds) = pod
        .get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
    {
        for c in conds {
            if c.get("type").and_then(Value::as_str) == Some("Ready") {
                return c.get("status").and_then(Value::as_str) == Some("True");
            }
        }
    }
    true
}

fn pod_is_terminated(pod: &Value) -> bool {
    matches!(
        pod.get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str),
        Some("Succeeded" | "Failed")
    )
}

#[allow(clippy::too_many_arguments)]
fn has_real_nodes(store: &Store) -> bool {
    !store.list_prefix(b"nodes/").is_empty()
}

#[allow(clippy::too_many_arguments)]
fn build_pod_from_template(
    store: &Store,
    ns: &str,
    name: &str,
    template: &Value,
    extra_labels: &BTreeMap<String, String>,
    owner_ref: Value,
    node_name: Option<&str>,
    hostname: Option<&str>,
    subdomain: Option<&str>,
    ts: &str,
) -> Value {
    let mut labels = Map::new();
    if let Some(tl) = template
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
    {
        for (k, v) in tl {
            labels.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in extra_labels {
        labels.insert(k.clone(), Value::String(v.clone()));
    }

    let mut metadata = Map::new();
    metadata.insert("name".to_string(), Value::String(name.to_string()));
    metadata.insert("namespace".to_string(), Value::String(ns.to_string()));
    metadata.insert("uid".to_string(), Value::String(next_ctrl_uid("pod")));
    metadata.insert(
        "creationTimestamp".to_string(),
        Value::String(ts.to_string()),
    );
    metadata.insert("labels".to_string(), Value::Object(labels));
    if let Some(ann) = template
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(Value::as_object)
        && !ann.is_empty()
    {
        metadata.insert("annotations".to_string(), Value::Object(ann.clone()));
    }
    metadata.insert("ownerReferences".to_string(), Value::Array(vec![owner_ref]));

    let mut spec = template
        .get("spec")
        .cloned()
        .unwrap_or_else(|| json!({ "containers": [] }));
    if let Some(spec_obj) = spec.as_object_mut() {
        if let Some(node) = node_name {
            spec_obj.insert("nodeName".to_string(), Value::String(node.to_string()));
        }
        if let Some(host) = hostname {
            spec_obj.insert("hostname".to_string(), Value::String(host.to_string()));
        }
        if let Some(sub) = subdomain
            && !sub.is_empty()
        {
            spec_obj.insert("subdomain".to_string(), Value::String(sub.to_string()));
        }
    }

    if has_real_nodes(store) {
        return json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": Value::Object(metadata),
            "spec": spec,
            "status": {
                "phase": "Pending",
                "conditions": [
                    {
                        "type": "Ready",
                        "status": "False",
                        "lastTransitionTime": ts
                    }
                ]
            }
        });
    }
    let pod_ip = next_pod_ip();
    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": Value::Object(metadata),
        "spec": spec,
        "status": {
            "phase": "Running",
            "podIP": pod_ip,
            "startTime": ts,
            "conditions": [
                {
                    "type": "Ready",
                    "status": "True",
                    "lastTransitionTime": ts
                }
            ]
        }
    })
}

/// Formats a selector object into Kubernetes Scale status.selector format ("k1=v1,k2=v2").
fn format_selector_string(obj: &Value, is_rc: bool) -> String {
    let mut pairs: BTreeMap<String, String> = BTreeMap::new();
    let map_opt = if is_rc {
        obj.get("spec")
            .and_then(|s| s.get("selector"))
            .and_then(Value::as_object)
    } else {
        obj.get("spec")
            .and_then(|s| s.get("selector"))
            .and_then(|sel| sel.get("matchLabels"))
            .and_then(Value::as_object)
    };
    if let Some(m) = map_opt {
        for (k, v) in m {
            if let Some(vs) = v.as_str() {
                pairs.insert(k.clone(), vs.to_string());
            }
        }
    }
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Builds an autoscaling/v1 Scale projection from a scalable workload object.
pub(crate) fn build_scale_object(obj: &Value, plural: &str) -> Value {
    let md = obj.get("metadata").cloned().unwrap_or_else(|| json!({}));
    let mut scale_md = Map::new();
    for field in [
        "name",
        "namespace",
        "uid",
        "resourceVersion",
        "creationTimestamp",
    ] {
        if let Some(v) = md.get(field) {
            scale_md.insert(field.to_string(), v.clone());
        }
    }
    let spec_replicas = obj
        .get("spec")
        .and_then(|s| s.get("replicas"))
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let status_replicas = obj
        .get("status")
        .and_then(|s| s.get("replicas"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let selector = format_selector_string(obj, plural == "replicationcontrollers");
    json!({
        "apiVersion": "autoscaling/v1",
        "kind": "Scale",
        "metadata": Value::Object(scale_md),
        "spec": {
            "replicas": spec_replicas
        },
        "status": {
            "replicas": status_replicas,
            "selector": selector
        }
    })
}

/// Extracts and validates spec.replicas from a Scale payload.
pub(crate) fn extract_scale_replicas(scale: &Value) -> Result<i64, String> {
    let Some(replicas_val) = scale.get("spec").and_then(|s| s.get("replicas")) else {
        return Ok(0);
    };
    let Some(n) = replicas_val.as_i64() else {
        return Err("spec.replicas must be an integer".to_string());
    };
    if n < 0 {
        return Err("spec.replicas must be greater than or equal to 0".to_string());
    }
    Ok(n)
}

/// Returns true if `ns` is active (not terminating and not deleted from a bootstrapped store).
pub(crate) fn namespace_is_active(store: &Store, ns: &str) -> bool {
    let ns_key = format!("k8s/v1/namespaces/_cluster/{ns}");
    if let Some(ns_obj) = get_json(store, &ns_key) {
        if has_deletion_timestamp(&ns_obj) {
            return false;
        }
        if ns_obj
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            == Some("Terminating")
        {
            return false;
        }
        return true;
    }
    store.list_prefix(b"k8s/v1/namespaces/_cluster/").is_empty()
}

/// Removes Pods left behind in namespaces that no longer exist.
pub(crate) fn cleanup_pods_in_deleted_namespaces(
    store: &Store,
    registry: &EndpointRegistry,
    ts: &str,
) {
    if store.list_prefix(b"k8s/v1/namespaces/_cluster/").is_empty() {
        return;
    }
    for (key, pod) in list_json(store, "k8s/v1/pods/") {
        let Some(ns) = pod.pointer("/metadata/namespace").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = pod.pointer("/metadata/name").and_then(Value::as_str) else {
            continue;
        };
        if crate::lifecycle::is_protected_namespace(ns) || crate::lifecycle::has_finalizers(&pod) {
            continue;
        }
        let ns_key = format!("k8s/v1/namespaces/_cluster/{ns}");
        if store.get(ns_key.as_bytes()).is_none() {
            let _ = store.delete(key.as_bytes());
            crate::pod_bridge::delete_bridged_native_pod(store, ns, name);
            on_pod_deleted(store, registry, ns, name, ts);
        }
    }
}

/// Reconciles a workload object after a create or update.
pub(crate) fn reconcile_workload(
    store: &Store,
    registry: &EndpointRegistry,
    group: &str,
    plural: &str,
    ns: &str,
    name: &str,
    ts: &str,
) {
    if !namespace_is_active(store, ns) {
        return;
    }
    match (group, plural) {
        ("apps/v1", "deployments") => reconcile_deployment(store, registry, ns, name, ts),
        ("apps/v1", "replicasets") => {
            reconcile_replicaset_or_rc(
                store,
                registry,
                "apps/v1",
                "replicasets",
                "ReplicaSet",
                ns,
                name,
                ts,
            );
            let key = store_key("apps/v1", "replicasets", Some(ns), name);
            if let Some(rs) = get_json(store, &key)
                && let Some((av, kind, owner_name)) = extract_controller_owner(&rs)
                && av == "apps/v1"
                && kind == "Deployment"
            {
                reconcile_deployment(store, registry, ns, &owner_name, ts);
            }
        }
        ("v1", "replicationcontrollers") => {
            reconcile_replicaset_or_rc(
                store,
                registry,
                "v1",
                "replicationcontrollers",
                "ReplicationController",
                ns,
                name,
                ts,
            );
        }
        ("apps/v1", "statefulsets") => reconcile_statefulset(store, registry, ns, name, ts),
        ("apps/v1", "daemonsets") => reconcile_daemonset(store, registry, ns, name, ts),
        ("batch/v1", "jobs") => {
            reconcile_job(store, registry, ns, name, ts);
            let key = store_key("batch/v1", "jobs", Some(ns), name);
            if let Some(job) = get_json(store, &key)
                && let Some((av, kind, owner_name)) = extract_controller_owner(&job)
                && av == "batch/v1"
                && kind == "CronJob"
            {
                reconcile_cronjob_active_list(store, ns, &owner_name);
            }
        }
        ("batch/v1", "cronjobs") => reconcile_cronjob(store, registry, ns, name, ts, true),
        _ => {}
    }
}

/// Reconciles the owning controller when a Pod is created, updated, or its status changes.
pub(crate) fn reconcile_on_pod_event(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    pod: &Value,
    ts: &str,
) {
    if !namespace_is_active(store, ns) {
        return;
    }
    if let Some((av, kind, owner_name)) = extract_controller_owner(pod) {
        let plural = match (av.as_str(), kind.as_str()) {
            ("apps/v1", "ReplicaSet") => "replicasets",
            ("v1", "ReplicationController") => "replicationcontrollers",
            ("apps/v1", "StatefulSet") => "statefulsets",
            ("apps/v1", "DaemonSet") => "daemonsets",
            ("batch/v1", "Job") => "jobs",
            _ => return,
        };
        reconcile_workload(store, registry, &av, plural, ns, &owner_name, ts);
        return;
    }
    // Orphan pod: check if any ReplicaSet, ReplicationController, or Job in the namespace matches.
    if has_deletion_timestamp(pod) || pod_is_terminated(pod) {
        return;
    }
    for (av, plural, is_rc) in [
        ("apps/v1", "replicasets", false),
        ("v1", "replicationcontrollers", true),
        ("batch/v1", "jobs", false),
    ] {
        let prefix = store_prefix(av, plural, Some(ns));
        for (_k, owner) in list_json(store, &prefix) {
            if has_deletion_timestamp(&owner) {
                continue;
            }
            if owner.get("spec").and_then(|s| s.get("selector")).is_some()
                && pod_matches_workload_selector(pod, &owner, is_rc)
                && let Some(oname) = owner
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
            {
                reconcile_workload(store, registry, av, plural, ns, oname, ts);
                return;
            }
        }
    }
}

/// Reconciles all ReplicationControllers and ReplicaSets in `ns` (e.g. after ResourceQuota changes).
pub(crate) fn reconcile_rc_and_rs_in_namespace(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    ts: &str,
) {
    if !namespace_is_active(store, ns) {
        return;
    }
    for (av, plural) in [
        ("v1", "replicationcontrollers"),
        ("apps/v1", "replicasets"),
        ("apps/v1", "statefulsets"),
    ] {
        let prefix = store_prefix(av, plural, Some(ns));
        for (_k, owner) in list_json(store, &prefix) {
            if has_deletion_timestamp(&owner) {
                continue;
            }
            if let Some(oname) = owner
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
            {
                reconcile_workload(store, registry, av, plural, ns, oname, ts);
            }
        }
    }
}

/// Reconciles the owning controller when a Pod is deleted (self-healing if owner still exists).
pub(crate) fn reconcile_on_pod_deleted(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    deleted_pod: &Value,
    ts: &str,
) {
    reconcile_on_pod_event(store, registry, ns, deleted_pod, ts);
}

/// Reconciles all DaemonSets across all namespaces when a Node is added, updated, or removed.
pub(crate) fn reconcile_on_node_event(store: &Store, registry: &EndpointRegistry, ts: &str) {
    let all_ds = list_json(store, "k8s/apps/v1/daemonsets/");
    for (_key, ds) in all_ds {
        if let (Some(ns), Some(name)) = (
            ds.get("metadata")
                .and_then(|m| m.get("namespace"))
                .and_then(Value::as_str),
            ds.get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str),
        ) {
            reconcile_daemonset(store, registry, ns, name, ts);
        }
    }
}

/// Reconciles a parent Deployment when one of its ReplicaSets is deleted.
pub(crate) fn reconcile_on_replicaset_deleted(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    deleted_rs: &Value,
    ts: &str,
) {
    if let Some((av, kind, owner_name)) = extract_controller_owner(deleted_rs)
        && av == "apps/v1"
        && kind == "Deployment"
    {
        reconcile_deployment(store, registry, ns, &owner_name, ts);
    }
}

/// Refreshes a parent CronJob active list when one of its Jobs is deleted.
pub(crate) fn reconcile_on_job_deleted(store: &Store, ns: &str, deleted_job: &Value) {
    if let Some((av, kind, owner_name)) = extract_controller_owner(deleted_job)
        && av == "batch/v1"
        && kind == "CronJob"
    {
        reconcile_cronjob_active_list(store, ns, &owner_name);
    }
}

// ---------------------------------------------------------------------------
// ReplicaSet & ReplicationController
// ---------------------------------------------------------------------------

fn has_controller_owner(pod: &Value) -> bool {
    pod.get("metadata")
        .and_then(|m| m.get("ownerReferences"))
        .and_then(Value::as_array)
        .is_some_and(|refs| {
            refs.iter()
                .any(|r| r.get("controller").and_then(Value::as_bool) == Some(true))
        })
}

fn pod_matches_workload_selector(pod: &Value, owner: &Value, is_rc: bool) -> bool {
    let Some(labels) = pod
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    let Some(selector) = owner.get("spec").and_then(|s| s.get("selector")) else {
        return false;
    };
    if is_rc {
        let Some(sel_map) = selector.as_object().filter(|m| !m.is_empty()) else {
            return false;
        };
        return sel_map
            .iter()
            .all(|(k, v)| labels.get(k).and_then(Value::as_str) == v.as_str());
    }
    let match_labels = selector.get("matchLabels").and_then(Value::as_object);
    let match_exprs = selector.get("matchExpressions").and_then(Value::as_array);
    if match_labels.is_none_or(Map::is_empty) && match_exprs.is_none_or(Vec::is_empty) {
        return false;
    }
    if let Some(ml) = match_labels {
        for (k, v) in ml {
            if labels.get(k).and_then(Value::as_str) != v.as_str() {
                return false;
            }
        }
    }
    if let Some(exprs) = match_exprs {
        for expr in exprs {
            let Some(key) = expr.get("key").and_then(Value::as_str) else {
                continue;
            };
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            let vals: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let actual = labels.get(key).and_then(Value::as_str);
            let ok = match op {
                "In" => actual.is_some_and(|v| vals.contains(&v)),
                "NotIn" => actual.is_none_or(|v| !vals.contains(&v)),
                "Exists" => actual.is_some(),
                "DoesNotExist" => actual.is_none(),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

fn ensure_deployment_spec_defaults(dep: &mut Value) {
    let Some(spec) = dep.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    spec.entry("replicas".to_string())
        .or_insert_with(|| json!(1));
    spec.entry("revisionHistoryLimit".to_string())
        .or_insert_with(|| json!(10));
    spec.entry("progressDeadlineSeconds".to_string())
        .or_insert_with(|| json!(600));
    let strat = spec
        .entry("strategy".to_string())
        .or_insert_with(|| json!({ "type": "RollingUpdate" }));
    if let Some(sm) = strat.as_object_mut() {
        let stype = sm
            .entry("type".to_string())
            .or_insert_with(|| Value::String("RollingUpdate".to_string()))
            .as_str()
            .unwrap_or("RollingUpdate")
            .to_string();
        if stype == "RollingUpdate" {
            let ru = sm
                .entry("rollingUpdate".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(rum) = ru.as_object_mut() {
                rum.entry("maxUnavailable".to_string())
                    .or_insert_with(|| json!("25%"));
                rum.entry("maxSurge".to_string())
                    .or_insert_with(|| json!("25%"));
            }
        }
    }
}

fn ensure_statefulset_spec_defaults(sts: &mut Value) {
    let Some(spec) = sts.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    spec.entry("replicas".to_string())
        .or_insert_with(|| json!(1));
    spec.entry("podManagementPolicy".to_string())
        .or_insert_with(|| Value::String("OrderedReady".to_string()));
    spec.entry("revisionHistoryLimit".to_string())
        .or_insert_with(|| json!(10));
    let strat = spec
        .entry("updateStrategy".to_string())
        .or_insert_with(|| json!({ "type": "RollingUpdate" }));
    if let Some(sm) = strat.as_object_mut() {
        let stype = sm
            .entry("type".to_string())
            .or_insert_with(|| Value::String("RollingUpdate".to_string()))
            .as_str()
            .unwrap_or("RollingUpdate")
            .to_string();
        if stype == "RollingUpdate" {
            let ru = sm
                .entry("rollingUpdate".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(rum) = ru.as_object_mut() {
                rum.entry("partition".to_string())
                    .or_insert_with(|| json!(0));
            }
        }
    }
}

fn ensure_daemonset_spec_defaults(ds: &mut Value) {
    let Some(spec) = ds.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    spec.entry("revisionHistoryLimit".to_string())
        .or_insert_with(|| json!(10));
    let strat = spec
        .entry("updateStrategy".to_string())
        .or_insert_with(|| json!({ "type": "RollingUpdate" }));
    if let Some(sm) = strat.as_object_mut() {
        let stype = sm
            .entry("type".to_string())
            .or_insert_with(|| Value::String("RollingUpdate".to_string()))
            .as_str()
            .unwrap_or("RollingUpdate")
            .to_string();
        if stype == "RollingUpdate" {
            let ru = sm
                .entry("rollingUpdate".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(rum) = ru.as_object_mut() {
                rum.entry("maxUnavailable".to_string())
                    .or_insert_with(|| json!(1));
                rum.entry("maxSurge".to_string())
                    .or_insert_with(|| json!(0));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reconcile_replicaset_or_rc(
    store: &Store,
    registry: &EndpointRegistry,
    api_version: &str,
    plural: &str,
    kind: &str,
    ns: &str,
    name: &str,
    ts: &str,
) {
    if !namespace_is_active(store, ns) {
        return;
    }
    let key = store_key(api_version, plural, Some(ns), name);
    let Some(mut owner) = get_json(store, &key) else {
        return;
    };
    if has_deletion_timestamp(&owner) {
        return;
    }
    let Some(template) = owner.get("spec").and_then(|s| s.get("template")).cloned() else {
        return;
    };
    let Some(owner_uid) = extract_uid(&owner) else {
        return;
    };
    let Some(owner_ref) = build_owner_ref(api_version, kind, &owner) else {
        return;
    };

    // Cap per-owner materialized pods to prevent single-node saturation from
    // synthetic high-replica workloads (e.g. MutatingAdmissionPolicy setting replicas=1337)
    // while allowing 100-pod conformance ReplicationController/GC tests.
    const MAX_REPLICASET_PODS: usize = 128;
    let desired = (owner
        .get("spec")
        .and_then(|s| s.get("replicas"))
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(0) as usize)
        .min(MAX_REPLICASET_PODS);

    if let Some(spec) = owner.get_mut("spec").and_then(Value::as_object_mut) {
        spec.entry("replicas".to_string())
            .or_insert_with(|| json!(1));
    }

    let is_rc = plural == "replicationcontrollers";
    let pod_prefix = store_prefix("v1", "pods", Some(ns));
    let mut owned_pods: Vec<(String, String, Value)> = Vec::new();
    for (k, mut p) in list_json(store, &pod_prefix) {
        if has_deletion_timestamp(&p) || pod_is_terminated(&p) {
            continue;
        }
        let pname = p
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if is_controlled_by(&p, &owner_uid) {
            // Release pods whose labels no longer match the selector.
            // Non-controller owner references are preserved for garbage collection.
            if owner.get("spec").and_then(|s| s.get("selector")).is_some()
                && !pod_matches_workload_selector(&p, &owner, is_rc)
            {
                if let Some(refs) = p
                    .get_mut("metadata")
                    .and_then(|m| m.get_mut("ownerReferences"))
                    .and_then(Value::as_array_mut)
                {
                    refs.retain(|r| {
                        !(r.get("uid").and_then(Value::as_str) == Some(owner_uid.as_str())
                            && r.get("controller").and_then(Value::as_bool) == Some(true))
                    });
                }
                put_json(store, &k, &mut p);
                continue;
            }
            owned_pods.push((pname, k, p));
        } else if !has_controller_owner(&p) && pod_matches_workload_selector(&p, &owner, is_rc) {
            // Adopt unowned matching pods.
            if let Some(md) = p.get_mut("metadata").and_then(Value::as_object_mut) {
                let refs = md
                    .entry("ownerReferences".to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(arr) = refs.as_array_mut() {
                    arr.push(owner_ref.clone());
                }
            }
            put_json(store, &k, &mut p);
            owned_pods.push((pname, k, p));
        }
    }
    owned_pods.sort_by(|a, b| a.0.cmp(&b.0));

    let mut existing_names: BTreeSet<String> =
        owned_pods.iter().map(|(n, _, _)| n.clone()).collect();

    let mut create_failure: Option<String> = None;
    if owned_pods.len() < desired {
        let to_create = desired - owned_pods.len();
        let mut idx = 0usize;
        let mut created = 0usize;
        let extra = BTreeMap::new();
        while created < to_create {
            let cand = format!("{name}-{}", short_suffix(&owner_uid, idx));
            idx += 1;
            if existing_names.contains(&cand) {
                continue;
            }
            let pod_key = store_key("v1", "pods", Some(ns), &cand);
            if store.get(pod_key.as_bytes()).is_some() {
                continue;
            }
            let mut pod = build_pod_from_template(
                store,
                ns,
                &cand,
                &template,
                &extra,
                owner_ref.clone(),
                None,
                None,
                None,
                ts,
            );
            if let Err(msg) =
                crate::policy_resources::check_resource_quota(store, ns, "v1", "pods", &pod)
            {
                create_failure = Some(msg);
                break;
            }
            put_json(store, &pod_key, &mut pod);
            if !namespace_is_active(store, ns) {
                let _ = store.delete(pod_key.as_bytes());
                crate::pod_bridge::delete_bridged_native_pod(store, ns, &cand);
                on_pod_deleted(store, registry, ns, &cand, ts);
                break;
            }
            on_pod_changed(store, registry, ns, &pod, ts);
            existing_names.insert(cand.clone());
            owned_pods.push((cand, pod_key, pod));
            created += 1;
        }
        if let Some(ref fail_msg) = create_failure
            && let Some(root) = owner.as_object_mut()
        {
            let st = root
                .entry("status".to_string())
                .or_insert_with(|| json!({}));
            if let Some(stm) = st.as_object_mut() {
                stm.insert(
                    "conditions".to_string(),
                    json!([{
                        "type": "ReplicaFailure",
                        "status": "True",
                        "lastTransitionTime": ts,
                        "reason": "FailedCreate",
                        "message": fail_msg
                    }]),
                );
            }
        }
    } else if owned_pods.len() > desired {
        let to_delete = owned_pods.len() - desired;
        for _ in 0..to_delete {
            if let Some((pname, pkey, _)) = owned_pods.pop() {
                let _ = store.delete(pkey.as_bytes());
                crate::pod_bridge::delete_bridged_native_pod(store, ns, &pname);
                on_pod_deleted(store, registry, ns, &pname, ts);
            }
        }
    }

    let total = owned_pods.len() as i64;
    let ready = owned_pods
        .iter()
        .filter(|(_, _, p)| pod_is_ready(p))
        .count() as i64;
    let obs_gen = observed_generation(&owner);
    let existing_conditions = owner
        .get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
        .map(|conds| {
            if create_failure.is_none() {
                conds
                    .iter()
                    .filter(|c| c.get("type").and_then(Value::as_str) != Some("ReplicaFailure"))
                    .cloned()
                    .collect::<Vec<Value>>()
            } else {
                conds.clone()
            }
        });
    if let Some(root) = owner.as_object_mut() {
        let mut st = json!({
            "replicas": total,
            "fullyLabeledReplicas": total,
            "readyReplicas": ready,
            "availableReplicas": ready,
            "observedGeneration": obs_gen
        });
        if let Some(conds) = existing_conditions
            && !conds.is_empty()
            && let Some(m) = st.as_object_mut()
        {
            m.insert("conditions".to_string(), Value::Array(conds));
        }
        root.insert("status".to_string(), st);
    }
    put_status_preserving_spec(store, &key, &owner_uid, &owner, &[]);
}

// ---------------------------------------------------------------------------
// Deployment (RollingUpdate, Revision Rollback, ReplicaSet Management)
// ---------------------------------------------------------------------------

fn parse_int_or_percent(val: Option<&Value>, total: i64, default_pct: i64, round_up: bool) -> i64 {
    let pct_to_int = |pct: i64| -> i64 {
        let p = pct.clamp(0, 100);
        if round_up {
            ((total * p) + 99) / 100
        } else {
            (total * p) / 100
        }
    };
    match val {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(1).max(0),
        Some(Value::String(s)) => {
            if let Some(pct_str) = s.strip_suffix('%')
                && let Ok(pct) = pct_str.trim().parse::<i64>()
            {
                return pct_to_int(pct);
            }
            s.trim().parse::<i64>().unwrap_or(1).max(0)
        }
        _ => pct_to_int(default_pct),
    }
}

fn rs_revision(rs: &Value) -> i64 {
    rs.get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get("deployment.kubernetes.io/revision"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0)
}

fn rs_template_hash(rs: &Value) -> Option<String> {
    rs.get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(|l| l.get("pod-template-hash"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Serializes Deployment reconciliation.
///
/// ReplicaSet status updates reconcile the owning Deployment, and those can
/// overlap the reconcile caused by a Deployment scale. If a second reconcile
/// reads ReplicaSets after proportional scaling has resized one of them but
/// before the desired-replicas annotation is updated, it treats the scale as
/// still pending and distributes replicas again from the partial state. The
/// old ReplicaSet then ends above its proportional share.
static DEPLOYMENT_RECONCILE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn reconcile_deployment(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    name: &str,
    ts: &str,
) {
    let _guard = DEPLOYMENT_RECONCILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !namespace_is_active(store, ns) {
        return;
    }
    let key = store_key("apps/v1", "deployments", Some(ns), name);
    let Some(mut dep) = get_json(store, &key) else {
        return;
    };
    if has_deletion_timestamp(&dep) {
        return;
    }
    let Some(template) = dep.get("spec").and_then(|s| s.get("template")).cloned() else {
        return;
    };
    let Some(dep_uid) = extract_uid(&dep) else {
        return;
    };
    let Some(owner_ref) = build_owner_ref("apps/v1", "Deployment", &dep) else {
        return;
    };
    ensure_deployment_spec_defaults(&mut dep);

    let desired = dep
        .get("spec")
        .and_then(|s| s.get("replicas"))
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(0);
    let rev_history_limit = dep
        .get("spec")
        .and_then(|s| s.get("revisionHistoryLimit"))
        .and_then(Value::as_i64)
        .unwrap_or(10)
        .max(0) as usize;

    let template_hash = deterministic_hash(&template);
    let rs_prefix = store_prefix("apps/v1", "replicasets", Some(ns));
    let mut owned_rs: Vec<(String, Value)> = Vec::new();
    for (rk, mut rs) in list_json(store, &rs_prefix) {
        if has_deletion_timestamp(&rs) {
            continue;
        }
        if is_owned_by(&rs, &dep_uid) {
            owned_rs.push((rk, rs));
        } else if !has_controller_owner(&rs) && pod_matches_workload_selector(&rs, &dep, false) {
            // Adopt matching unowned ReplicaSet so pre-existing revision annotations and pods are preserved.
            if let Some(md) = rs.get_mut("metadata").and_then(Value::as_object_mut) {
                let refs = md
                    .entry("ownerReferences".to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(arr) = refs.as_array_mut() {
                    arr.push(owner_ref.clone());
                }
            }
            put_json(store, &rk, &mut rs);
            owned_rs.push((rk, rs));
        }
    }

    let rs_desired_replicas = |rs: &Value| -> i64 {
        rs.get("spec")
            .and_then(|s| s.get("replicas"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0)
    };
    let rs_ready_replicas = |rs: &Value| -> i64 {
        rs.get("status")
            .and_then(|s| s.get("readyReplicas"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0)
    };
    let set_rs_replicas = |rs: &mut Value, replicas: i64| {
        if let Some(spec) = rs.get_mut("spec").and_then(Value::as_object_mut) {
            spec.insert("replicas".to_string(), json!(replicas.max(0)));
        }
    };

    let max_rev = owned_rs
        .iter()
        .map(|(_, rs)| rs_revision(rs))
        .max()
        .unwrap_or(0)
        .max(rs_revision(&dep));
    let is_paused = dep
        .get("spec")
        .and_then(|s| s.get("paused"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let target_idx = owned_rs
        .iter()
        .position(|(_, rs)| rs_template_hash(rs).as_deref() == Some(template_hash.as_str()));

    if is_paused && target_idx.is_none() && !owned_rs.is_empty() {
        // When paused, scale existing active ReplicaSets proportionally without rolling out a new revision.
        let active_indices: Vec<usize> = owned_rs
            .iter()
            .enumerate()
            .filter(|(_, (_, r))| rs_desired_replicas(r) > 0)
            .map(|(i, _)| i)
            .collect();
        if active_indices.len() > 1 {
            apply_proportional_scaling(&mut owned_rs, &active_indices, desired);
            for idx in active_indices {
                let (rs_key, rs) = &mut owned_rs[idx];
                let rname = rs
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                put_json(store, rs_key, rs);
                reconcile_replicaset_or_rc(
                    store,
                    registry,
                    "apps/v1",
                    "replicasets",
                    "ReplicaSet",
                    ns,
                    &rname,
                    ts,
                );
            }
        } else if let Some((rs_key, rs)) = owned_rs.iter_mut().max_by_key(|(_, r)| rs_revision(r)) {
            let rname = rs
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            set_rs_replicas(rs, desired);
            put_json(store, rs_key, rs);
            reconcile_replicaset_or_rc(
                store,
                registry,
                "apps/v1",
                "replicasets",
                "ReplicaSet",
                ns,
                &rname,
                ts,
            );
        }
        put_status_preserving_spec(
            store,
            &key,
            &dep_uid,
            &dep,
            &[
                "deployment.kubernetes.io/revision",
                "deployment.kubernetes.io/desired-replicas",
            ],
        );
        reconcile_deployment_status_only(store, ns, name, ts);
        return;
    }

    let strategy_type = dep
        .get("spec")
        .and_then(|s| s.get("strategy"))
        .and_then(|st| st.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("RollingUpdate");
    let ru = dep
        .get("spec")
        .and_then(|s| s.get("strategy"))
        .and_then(|st| st.get("rollingUpdate"));
    let max_surge = if strategy_type == "RollingUpdate" {
        parse_int_or_percent(ru.and_then(|r| r.get("maxSurge")), desired, 25, true)
    } else {
        0
    };
    let max_unavail = if strategy_type == "RollingUpdate" {
        parse_int_or_percent(ru.and_then(|r| r.get("maxUnavailable")), desired, 25, false)
    } else {
        desired
    };

    let active_rs_name: String;
    let active_rev: i64;
    let active_idx: usize;

    if let Some(idx) = target_idx {
        active_idx = idx;
        let (rs_key, rs) = &mut owned_rs[idx];
        active_rs_name = rs
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let current_rev = rs_revision(rs);
        active_rev = if current_rev < max_rev || current_rev == 0 {
            let new_rev = max_rev + 1;
            if let Some(md) = rs.get_mut("metadata").and_then(Value::as_object_mut) {
                let ann = md
                    .entry("annotations".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(a) = ann.as_object_mut() {
                    a.insert(
                        "deployment.kubernetes.io/revision".to_string(),
                        Value::String(new_rev.to_string()),
                    );
                }
            }
            put_json(store, rs_key, rs);
            new_rev
        } else {
            current_rev
        };
    } else {
        active_rev = max_rev + 1;
        active_rs_name = format!("{name}-{template_hash}");
        let rs_key = store_key("apps/v1", "replicasets", Some(ns), &active_rs_name);

        let mut rs_labels = Map::new();
        if let Some(tl) = template
            .get("metadata")
            .and_then(|m| m.get("labels"))
            .and_then(Value::as_object)
        {
            for (k, v) in tl {
                rs_labels.insert(k.clone(), v.clone());
            }
        }
        rs_labels.insert(
            "pod-template-hash".to_string(),
            Value::String(template_hash.clone()),
        );

        let mut rs_template = template.clone();
        if let Some(t_root) = rs_template.as_object_mut() {
            let t_md = t_root
                .entry("metadata".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(t_md_map) = t_md.as_object_mut() {
                let t_labels = t_md_map
                    .entry("labels".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(tl_map) = t_labels.as_object_mut() {
                    tl_map.insert(
                        "pod-template-hash".to_string(),
                        Value::String(template_hash.clone()),
                    );
                }
            }
        }

        let mut rs_selector = dep
            .get("spec")
            .and_then(|s| s.get("selector"))
            .cloned()
            .unwrap_or_else(|| json!({ "matchLabels": {} }));
        if let Some(sel_obj) = rs_selector.as_object_mut() {
            let ml = sel_obj
                .entry("matchLabels".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(ml_map) = ml.as_object_mut() {
                ml_map.insert(
                    "pod-template-hash".to_string(),
                    Value::String(template_hash.clone()),
                );
            }
        }

        let initial_replicas = if owned_rs.is_empty() { desired } else { 0 };
        let mut new_rs = json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": {
                "name": active_rs_name,
                "namespace": ns,
                "uid": next_ctrl_uid("rs"),
                "generation": 1,
                "creationTimestamp": ts,
                "labels": Value::Object(rs_labels),
                "annotations": {
                    "deployment.kubernetes.io/revision": active_rev.to_string()
                },
                "ownerReferences": [owner_ref]
            },
            "spec": {
                "replicas": initial_replicas,
                "selector": rs_selector,
                "template": rs_template
            }
        });
        put_json(store, &rs_key, &mut new_rs);
        active_idx = owned_rs.len();
        owned_rs.push((rs_key, new_rs));
    }

    if strategy_type == "Recreate" {
        for (idx, (rs_key, rs)) in owned_rs.iter_mut().enumerate() {
            if idx != active_idx {
                let rname = rs
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                set_rs_replicas(rs, 0);
                put_json(store, rs_key, rs);
                reconcile_replicaset_or_rc(
                    store,
                    registry,
                    "apps/v1",
                    "replicasets",
                    "ReplicaSet",
                    ns,
                    &rname,
                    ts,
                );
            }
        }
        let (rs_key, rs) = &mut owned_rs[active_idx];
        set_rs_replicas(rs, desired);
        put_json(store, rs_key, rs);
        reconcile_replicaset_or_rc(
            store,
            registry,
            "apps/v1",
            "replicasets",
            "ReplicaSet",
            ns,
            &active_rs_name,
            ts,
        );
    } else {
        // RollingUpdate with proportional scaling and maxSurge / maxUnavailable bounds.
        let prev_desired = dep
            .get("metadata")
            .and_then(|m| m.get("annotations"))
            .and_then(|a| a.get("deployment.kubernetes.io/desired-replicas"))
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<i64>().ok());
        let active_indices: Vec<usize> = owned_rs
            .iter()
            .enumerate()
            .filter(|(_, (_, r))| rs_desired_replicas(r) > 0)
            .map(|(i, _)| i)
            .collect();

        // Proportional scaling: when Deployment spec.replicas changes while multiple RSes are active
        // (e.g. mid-rollout or stalled rollout), distribute the scale delta proportionally.
        let scaled_proportionally =
            if prev_desired.is_some_and(|p| p != desired) && active_indices.len() > 1 && !is_paused
            {
                let target_total = if desired > prev_desired.unwrap_or(desired) {
                    desired + max_surge
                } else {
                    desired
                };
                apply_proportional_scaling(&mut owned_rs, &active_indices, target_total);
                for &idx in &active_indices {
                    let (rs_key, rs) = &mut owned_rs[idx];
                    let rname = rs
                        .get("metadata")
                        .and_then(|m| m.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    put_json(store, rs_key, rs);
                    reconcile_replicaset_or_rc(
                        store,
                        registry,
                        "apps/v1",
                        "replicasets",
                        "ReplicaSet",
                        ns,
                        &rname,
                        ts,
                    );
                }
                true
            } else {
                false
            };

        if !scaled_proportionally && !is_paused {
            let max_total = desired + max_surge;
            let min_available = (desired - max_unavail).max(0);
            let mut current_total: i64 = owned_rs.iter().map(|(_, r)| rs_desired_replicas(r)).sum();

            // 1. Scale up active (new) RS within maxSurge budget.
            let new_cur = rs_desired_replicas(&owned_rs[active_idx].1);
            if new_cur < desired && current_total < max_total {
                let add = (desired - new_cur).min(max_total - current_total);
                set_rs_replicas(&mut owned_rs[active_idx].1, new_cur + add);
                current_total += add;
                let (rs_key, rs) = &mut owned_rs[active_idx];
                put_json(store, rs_key, rs);
            } else if new_cur > desired && active_indices.len() <= 1 {
                set_rs_replicas(&mut owned_rs[active_idx].1, desired);
                current_total = desired;
                let (rs_key, rs) = &mut owned_rs[active_idx];
                put_json(store, rs_key, rs);
            }
            reconcile_replicaset_or_rc(
                store,
                registry,
                "apps/v1",
                "replicasets",
                "ReplicaSet",
                ns,
                &active_rs_name,
                ts,
            );
            // Reload active RS status after reconcile.
            if let Some(fresh) = get_json(store, &owned_rs[active_idx].0) {
                owned_rs[active_idx].1 = fresh;
            }

            // 2. Scale down old RSes (oldest revision first) while preserving min_available
            // and accounting for unavailable pods in the active (new) RS.
            let mut total_available: i64 = owned_rs.iter().map(|(_, r)| rs_ready_replicas(r)).sum();
            let new_rep_now = rs_desired_replicas(&owned_rs[active_idx].1);
            let new_ready_now = rs_ready_replicas(&owned_rs[active_idx].1);
            let new_unready_now = (new_rep_now - new_ready_now).max(0);
            let mut max_scaled_down = (current_total - min_available - new_unready_now).max(0);
            let mut old_indices: Vec<usize> = (0..owned_rs.len())
                .filter(|&i| i != active_idx && rs_desired_replicas(&owned_rs[i].1) > 0)
                .collect();
            old_indices.sort_by_key(|&i| rs_revision(&owned_rs[i].1));

            for idx in old_indices {
                if max_scaled_down == 0 {
                    break;
                }
                let old_rep = rs_desired_replicas(&owned_rs[idx].1);
                let old_ready = rs_ready_replicas(&owned_rs[idx].1);
                let old_unready = (old_rep - old_ready).max(0);
                // Prefer scaling down unready old pods first, bounded by max_scaled_down.
                let drop_unready = old_unready.min(max_scaled_down);
                let can_drop_ready = (total_available - min_available)
                    .max(0)
                    .min(old_ready)
                    .min(max_scaled_down - drop_unready);
                let drop_count = (drop_unready + can_drop_ready).min(old_rep);
                if drop_count > 0 {
                    let target_rep = old_rep - drop_count;
                    total_available = (total_available - can_drop_ready).max(0);
                    current_total = (current_total - drop_count).max(0);
                    max_scaled_down = (max_scaled_down - drop_count).max(0);
                    let (rs_key, rs) = &mut owned_rs[idx];
                    let rname = rs
                        .get("metadata")
                        .and_then(|m| m.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    set_rs_replicas(rs, target_rep);
                    put_json(store, rs_key, rs);
                    reconcile_replicaset_or_rc(
                        store,
                        registry,
                        "apps/v1",
                        "replicasets",
                        "ReplicaSet",
                        ns,
                        &rname,
                        ts,
                    );
                }
            }

            // 3. If maxSurge == 0 and old RS scale-down freed room, scale up active RS now.
            let new_cur_after = rs_desired_replicas(&owned_rs[active_idx].1);
            if new_cur_after < desired && current_total < max_total {
                let add = (desired - new_cur_after).min(max_total - current_total);
                let (rs_key, rs) = &mut owned_rs[active_idx];
                set_rs_replicas(rs, new_cur_after + add);
                put_json(store, rs_key, rs);
                reconcile_replicaset_or_rc(
                    store,
                    registry,
                    "apps/v1",
                    "replicasets",
                    "ReplicaSet",
                    ns,
                    &active_rs_name,
                    ts,
                );
            }
        }
    }

    let mut old_rs: Vec<(i64, String)> = owned_rs
        .iter()
        .filter_map(|(k, rs)| {
            let rname = rs.get("metadata")?.get("name")?.as_str()?;
            if rname == active_rs_name {
                return None;
            }
            if rs_desired_replicas(rs) > 0 {
                return None;
            }
            Some((rs_revision(rs), k.clone()))
        })
        .collect();
    old_rs.sort_by_key(|(rev, _)| *rev);
    if old_rs.len() > rev_history_limit {
        let excess = old_rs.len() - rev_history_limit;
        for (_, old_key) in old_rs.into_iter().take(excess) {
            let _ = store.delete(old_key.as_bytes());
        }
    }

    if let Some(md) = dep.get_mut("metadata").and_then(Value::as_object_mut) {
        let ann = md
            .entry("annotations".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(a) = ann.as_object_mut() {
            a.insert(
                "deployment.kubernetes.io/revision".to_string(),
                Value::String(active_rev.to_string()),
            );
            a.insert(
                "deployment.kubernetes.io/desired-replicas".to_string(),
                Value::String(desired.to_string()),
            );
        }
    }
    put_status_preserving_spec(
        store,
        &key,
        &dep_uid,
        &dep,
        &[
            "deployment.kubernetes.io/revision",
            "deployment.kubernetes.io/desired-replicas",
        ],
    );
    reconcile_deployment_status_only(store, ns, name, ts);
}

fn apply_proportional_scaling(
    owned_rs: &mut [(String, Value)],
    active_indices: &[usize],
    target_total: i64,
) {
    let cur_total: i64 = active_indices
        .iter()
        .map(|&i| {
            owned_rs[i]
                .1
                .get("spec")
                .and_then(|s| s.get("replicas"))
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .max(0)
        })
        .sum();
    if cur_total <= 0 || cur_total == target_total {
        return;
    }
    let delta = target_total - cur_total;
    let mut allocations: Vec<(usize, i64, i64)> = active_indices
        .iter()
        .map(|&i| {
            let cur = owned_rs[i]
                .1
                .get("spec")
                .and_then(|s| s.get("replicas"))
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .max(0);
            let share = ((delta as f64) * (cur as f64) / (cur_total as f64)).round() as i64;
            (i, cur, share)
        })
        .collect();
    let assigned: i64 = allocations.iter().map(|(_, _, s)| *s).sum();
    let mut remainder = delta - assigned;
    // Distribute any rounding remainder to largest RS first.
    allocations.sort_by_key(|a| std::cmp::Reverse(a.1));
    let step = if remainder > 0 { 1 } else { -1 };
    for entry in &mut allocations {
        if remainder == 0 {
            break;
        }
        if step < 0 && entry.1 + entry.2 <= 0 {
            continue;
        }
        entry.2 += step;
        remainder -= step;
    }
    for (idx, cur, share) in allocations {
        let next = (cur + share).max(0);
        if let Some(spec) = owned_rs[idx]
            .1
            .get_mut("spec")
            .and_then(Value::as_object_mut)
        {
            spec.insert("replicas".to_string(), json!(next));
        }
    }
}

fn reconcile_deployment_status_only(store: &Store, ns: &str, name: &str, ts: &str) {
    let key = store_key("apps/v1", "deployments", Some(ns), name);
    let Some(mut dep) = get_json(store, &key) else {
        return;
    };
    let Some(dep_uid) = extract_uid(&dep) else {
        return;
    };
    let desired = dep
        .get("spec")
        .and_then(|s| s.get("replicas"))
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(0);
    let active_hash = dep
        .get("spec")
        .and_then(|s| s.get("template"))
        .map(deterministic_hash);

    let rs_prefix = store_prefix("apps/v1", "replicasets", Some(ns));
    let owned_rs: Vec<Value> = list_json(store, &rs_prefix)
        .into_iter()
        .filter(|(_, rs)| is_owned_by(rs, &dep_uid) && !has_deletion_timestamp(rs))
        .map(|(_, rs)| rs)
        .collect();

    let mut total_replicas = 0i64;
    let mut updated_replicas = 0i64;
    let mut ready_replicas = 0i64;
    let mut available_replicas = 0i64;
    for rs in &owned_rs {
        let r = rs
            .get("status")
            .and_then(|s| s.get("replicas"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let ready = rs
            .get("status")
            .and_then(|s| s.get("readyReplicas"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let avail = rs
            .get("status")
            .and_then(|s| s.get("availableReplicas"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        total_replicas += r;
        ready_replicas += ready;
        available_replicas += avail;
        if active_hash.as_deref().is_some()
            && rs_template_hash(rs).as_deref() == active_hash.as_deref()
        {
            updated_replicas += r;
        }
    }
    let unavailable_replicas = (desired - available_replicas).max(0);
    let is_available = available_replicas >= desired;
    let obs_gen = observed_generation(&dep);
    let is_paused = dep
        .get("spec")
        .and_then(|s| s.get("paused"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(root) = dep.as_object_mut() {
        root.insert(
            "status".to_string(),
            json!({
                "observedGeneration": obs_gen,
                "replicas": total_replicas,
                "updatedReplicas": updated_replicas,
                "readyReplicas": ready_replicas,
                "availableReplicas": available_replicas,
                "unavailableReplicas": unavailable_replicas,
                "conditions": [
                    {
                        "type": "Available",
                        "status": if is_available { "True" } else { "False" },
                        "reason": if is_available { "MinimumReplicasAvailable" } else { "MinimumReplicasUnavailable" },
                        "lastUpdateTime": ts,
                        "lastTransitionTime": ts
                    },
                    {
                        "type": "Progressing",
                        "status": if is_paused { "Unknown" } else { "True" },
                        "reason": if is_paused { "DeploymentPaused" } else { "NewReplicaSetAvailable" },
                        "lastUpdateTime": ts,
                        "lastTransitionTime": ts
                    }
                ]
            }),
        );
    }
    put_status_preserving_spec(store, &key, &dep_uid, &dep, &[]);
}

// ---------------------------------------------------------------------------
// StatefulSet (Ordered Ordinals, ControllerRevision, volumeClaimTemplates)
// ---------------------------------------------------------------------------

fn parse_statefulset_ordinal(sts_name: &str, pod_name: &str) -> Option<usize> {
    let prefix = format!("{sts_name}-");
    let rest = pod_name.strip_prefix(&prefix)?;
    rest.parse::<usize>().ok()
}

/// Serializes StatefulSet reconciliation so a scale-down cannot be followed by
/// pod creation from a reconcile that observed the previous replica count.
static STATEFULSET_RECONCILE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn reconcile_statefulset(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    name: &str,
    ts: &str,
) {
    let _guard = STATEFULSET_RECONCILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let key = store_key("apps/v1", "statefulsets", Some(ns), name);
    let Some(mut sts) = get_json(store, &key) else {
        return;
    };
    if has_deletion_timestamp(&sts) {
        return;
    }
    let Some(template) = sts.get("spec").and_then(|s| s.get("template")).cloned() else {
        return;
    };
    let Some(sts_uid) = extract_uid(&sts) else {
        return;
    };
    let Some(owner_ref) = build_owner_ref("apps/v1", "StatefulSet", &sts) else {
        return;
    };
    ensure_statefulset_spec_defaults(&mut sts);

    let desired = sts
        .get("spec")
        .and_then(|s| s.get("replicas"))
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(0) as usize;
    let service_name = sts
        .get("spec")
        .and_then(|s| s.get("serviceName"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let rev_hash = deterministic_hash(&template);
    let rev_name = format!("{name}-{rev_hash}");
    let rev_prefix = store_prefix("apps/v1", "controllerrevisions", Some(ns));
    let owned_revs: Vec<Value> = list_json(store, &rev_prefix)
        .into_iter()
        .filter(|(_, r)| is_owned_by(r, &sts_uid))
        .map(|(_, r)| r)
        .collect();
    let max_rev_num = owned_revs
        .iter()
        .filter_map(|r| r.get("revision").and_then(Value::as_i64))
        .max()
        .unwrap_or(0);
    let rev_key = store_key("apps/v1", "controllerrevisions", Some(ns), &rev_name);
    if store.get(rev_key.as_bytes()).is_none() {
        let mut cr = json!({
            "apiVersion": "apps/v1",
            "kind": "ControllerRevision",
            "metadata": {
                "name": rev_name,
                "namespace": ns,
                "uid": next_ctrl_uid("cr"),
                "creationTimestamp": ts,
                "labels": {
                    "controller.kubernetes.io/hash": rev_hash
                },
                "ownerReferences": [owner_ref.clone()]
            },
            "data": {
                "spec": {
                    "template": template
                }
            },
            "revision": max_rev_num + 1
        });
        put_json(store, &rev_key, &mut cr);
    }

    let pod_management_policy = sts
        .get("spec")
        .and_then(|s| s.get("podManagementPolicy"))
        .and_then(Value::as_str)
        .unwrap_or("OrderedReady");
    let update_strategy_type = sts
        .get("spec")
        .and_then(|s| s.get("updateStrategy"))
        .and_then(|u| u.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("RollingUpdate");
    let partition = sts
        .get("spec")
        .and_then(|s| s.get("updateStrategy"))
        .and_then(|u| u.get("rollingUpdate"))
        .and_then(|ru| ru.get("partition"))
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0) as usize;
    let prev_current_rev = sts
        .get("status")
        .and_then(|s| s.get("currentRevision"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let vcts = sts
        .get("spec")
        .and_then(|s| s.get("volumeClaimTemplates"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    // 1. Ensure PVCs and create any missing pods in ordinal order 0..desired.
    for ord in 0..desired {
        for vct in &vcts {
            let Some(claim_base) = vct
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let pvc_name = format!("{claim_base}-{name}-{ord}");
            let pvc_key = store_key("v1", "persistentvolumeclaims", Some(ns), &pvc_name);
            if store.get(pvc_key.as_bytes()).is_none() {
                let mut pvc = json!({
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "metadata": {
                        "name": pvc_name,
                        "namespace": ns,
                        "uid": next_ctrl_uid("pvc"),
                        "creationTimestamp": ts,
                        "labels": vct.get("metadata").and_then(|m| m.get("labels")).cloned().unwrap_or_else(|| json!({})),
                        "ownerReferences": [owner_ref.clone()]
                    },
                    "spec": vct.get("spec").cloned().unwrap_or_else(|| json!({})),
                    "status": {
                        "phase": "Bound"
                    }
                });
                put_json(store, &pvc_key, &mut pvc);
            }
        }

        let pod_name = format!("{name}-{ord}");
        let pod_key = store_key("v1", "pods", Some(ns), &pod_name);
        let mut existing_pod = get_json(store, &pod_key);
        if let Some(ref ep) = existing_pod
            && pod_is_terminated(ep)
        {
            let _ = store.delete(pod_key.as_bytes());
            crate::pod_bridge::delete_bridged_native_pod(store, ns, &pod_name);
            on_pod_deleted(store, registry, ns, &pod_name, ts);
            existing_pod = None;
        }
        if existing_pod.is_none() {
            let (create_rev, create_template) = if update_strategy_type == "RollingUpdate"
                && ord < partition
                && let Some(ref cur_rev_name) = prev_current_rev
                && cur_rev_name != &rev_name
                && let Some(cur_tpl) = get_json(
                    store,
                    &store_key("apps/v1", "controllerrevisions", Some(ns), cur_rev_name),
                )
                .and_then(|cr| {
                    cr.get("data")
                        .and_then(|d| d.get("spec"))
                        .and_then(|s| s.get("template"))
                        .cloned()
                }) {
                (cur_rev_name.clone(), cur_tpl)
            } else {
                (rev_name.clone(), template.clone())
            };
            let mut extra_labels = BTreeMap::new();
            extra_labels.insert(
                "statefulset.kubernetes.io/pod-name".to_string(),
                pod_name.clone(),
            );
            extra_labels.insert("controller-revision-hash".to_string(), create_rev);
            let mut pod = build_pod_from_template(
                store,
                ns,
                &pod_name,
                &create_template,
                &extra_labels,
                owner_ref.clone(),
                None,
                Some(&pod_name),
                Some(&service_name),
                ts,
            );
            put_json(store, &pod_key, &mut pod);
            on_pod_changed(store, registry, ns, &pod, ts);
            if pod_management_policy != "Parallel" && !pod_is_ready(&pod) {
                break;
            }
        } else if let Some(ref ep) = existing_pod
            && pod_management_policy != "Parallel"
            && !pod_is_ready(ep)
        {
            break;
        }
    }

    // 2. RollingUpdate: update pods from highest ordinal down to partition, deleting and
    // recreating each pod so the agent restarts with the new container spec.
    if update_strategy_type == "RollingUpdate" && partition < desired {
        for ord in (partition..desired).rev() {
            let pod_name = format!("{name}-{ord}");
            let pod_key = store_key("v1", "pods", Some(ns), &pod_name);
            let Some(existing) = get_json(store, &pod_key) else {
                continue;
            };
            let existing_rev = existing
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("controller-revision-hash"))
                .and_then(Value::as_str);
            if existing_rev == Some(rev_name.as_str()) {
                if pod_management_policy != "Parallel" && !pod_is_ready(&existing) {
                    break;
                }
                continue;
            }
            let _ = store.delete(pod_key.as_bytes());
            crate::pod_bridge::delete_bridged_native_pod(store, ns, &pod_name);
            on_pod_deleted(store, registry, ns, &pod_name, ts);

            let mut extra_labels = BTreeMap::new();
            extra_labels.insert(
                "statefulset.kubernetes.io/pod-name".to_string(),
                pod_name.clone(),
            );
            extra_labels.insert("controller-revision-hash".to_string(), rev_name.clone());
            let mut pod = build_pod_from_template(
                store,
                ns,
                &pod_name,
                &template,
                &extra_labels,
                owner_ref.clone(),
                None,
                Some(&pod_name),
                Some(&service_name),
                ts,
            );
            put_json(store, &pod_key, &mut pod);
            on_pod_changed(store, registry, ns, &pod, ts);
            if pod_management_policy != "Parallel" {
                break;
            }
        }
    }

    let pod_prefix = store_prefix("v1", "pods", Some(ns));
    let mut excess: Vec<(usize, String, String)> = Vec::new();
    let mut active_pods: Vec<Value> = Vec::new();
    for (pkey, pod) in list_json(store, &pod_prefix) {
        if !is_owned_by(&pod, &sts_uid) || has_deletion_timestamp(&pod) {
            continue;
        }
        let pname = pod
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if let Some(ord) = parse_statefulset_ordinal(name, &pname)
            && ord >= desired
        {
            excess.push((ord, pname, pkey));
        } else {
            active_pods.push(pod);
        }
    }
    excess.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut excess_pods_by_ord: BTreeMap<usize, Value> = BTreeMap::new();
    for (ord, _, pkey) in &excess {
        if let Some(p) = get_json(store, pkey) {
            excess_pods_by_ord.insert(*ord, p);
        }
    }
    let mut remaining_excess_pods: Vec<Value> = Vec::new();
    let mut halted = false;
    for (ord, pname, pkey) in excess {
        if halted {
            if let Some(p) = excess_pods_by_ord.remove(&ord) {
                remaining_excess_pods.push(p);
            }
            continue;
        }
        if pod_management_policy != "Parallel" {
            let lower_unhealthy = active_pods.iter().any(|p| {
                let p_ord = p
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .and_then(|n| parse_statefulset_ordinal(name, n));
                p_ord.is_some_and(|o| o < ord) && !pod_is_ready(p)
            }) || excess_pods_by_ord
                .iter()
                .any(|(&o, p)| o < ord && !pod_is_ready(p));
            if lower_unhealthy {
                halted = true;
                if let Some(p) = excess_pods_by_ord.remove(&ord) {
                    remaining_excess_pods.push(p);
                }
                continue;
            }
        }
        excess_pods_by_ord.remove(&ord);
        let _ = store.delete(pkey.as_bytes());
        crate::pod_bridge::delete_bridged_native_pod(store, ns, &pname);
        on_pod_deleted(store, registry, ns, &pname, ts);
    }
    active_pods.extend(remaining_excess_pods);

    let total = active_pods.len() as i64;
    let ready = active_pods.iter().filter(|p| pod_is_ready(p)).count() as i64;
    let updated = active_pods
        .iter()
        .filter(|p| {
            p.get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("controller-revision-hash"))
                .and_then(Value::as_str)
                == Some(rev_name.as_str())
        })
        .count() as i64;
    let all_updated_and_ready =
        desired == 0 || (partition == 0 && updated == desired as i64 && ready == desired as i64);
    let current_rev = if all_updated_and_ready {
        rev_name.clone()
    } else if let Some(prev) = prev_current_rev {
        prev
    } else {
        active_pods
            .iter()
            .filter_map(|p| {
                p.get("metadata")
                    .and_then(|m| m.get("labels"))
                    .and_then(|l| l.get("controller-revision-hash"))
                    .and_then(Value::as_str)
            })
            .find(|r| *r != rev_name.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| rev_name.clone())
    };
    let current_replicas = active_pods
        .iter()
        .filter(|p| {
            p.get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("controller-revision-hash"))
                .and_then(Value::as_str)
                == Some(current_rev.as_str())
        })
        .count() as i64;
    let obs_gen = observed_generation(&sts);
    let existing_conditions = sts.get("status").and_then(|s| s.get("conditions")).cloned();
    if let Some(root) = sts.as_object_mut() {
        let mut st = json!({
            "observedGeneration": obs_gen,
            "replicas": total,
            "readyReplicas": ready,
            "currentReplicas": current_replicas,
            "updatedReplicas": updated,
            "availableReplicas": ready,
            "currentRevision": current_rev,
            "updateRevision": rev_name
        });
        if let Some(conds) = existing_conditions
            && !conds.is_null()
            && let Some(st_obj) = st.as_object_mut()
        {
            st_obj.insert("conditions".to_string(), conds);
        }
        root.insert("status".to_string(), st);
    }
    put_status_preserving_spec(store, &key, &sts_uid, &sts, &[]);
}

// ---------------------------------------------------------------------------
// DaemonSet (One Owned Pod per Matching Node, ControllerRevision, RollingUpdate)
// ---------------------------------------------------------------------------

fn node_matches_selector(node: &Value, selector: Option<&Map<String, Value>>) -> bool {
    let Some(sel) = selector else {
        return true;
    };
    if sel.is_empty() {
        return true;
    }
    let labels = node
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object);
    for (k, v) in sel {
        let matched = labels.and_then(|l| l.get(k)).is_some_and(|lv| lv == v);
        if !matched {
            return false;
        }
    }
    true
}

fn node_matches_required_affinity(node: &Value, template_spec: Option<&Value>) -> bool {
    let Some(terms) = template_spec
        .and_then(|s| s.get("affinity"))
        .and_then(|a| a.get("nodeAffinity"))
        .and_then(|na| na.get("requiredDuringSchedulingIgnoredDuringExecution"))
        .and_then(|r| r.get("nodeSelectorTerms"))
        .and_then(Value::as_array)
    else {
        return true;
    };
    if terms.is_empty() {
        return true;
    }
    let labels = node
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object);
    let node_name = node
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    terms.iter().any(|term| {
        let exprs = term
            .get("matchExpressions")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let fields = term
            .get("matchFields")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let exprs_ok = exprs.iter().all(|expr| {
            let Some(key) = expr.get("key").and_then(Value::as_str) else {
                return true;
            };
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            let vals: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let actual = labels.and_then(|m| m.get(key)).and_then(Value::as_str);
            match op {
                "In" => actual.is_some_and(|v| vals.contains(&v)),
                "NotIn" => actual.is_none_or(|v| !vals.contains(&v)),
                "Exists" => actual.is_some(),
                "DoesNotExist" => actual.is_none(),
                "Gt" => actual
                    .and_then(|v| v.parse::<i64>().ok())
                    .zip(vals.first().and_then(|v| v.parse::<i64>().ok()))
                    .is_some_and(|(a, b)| a > b),
                "Lt" => actual
                    .and_then(|v| v.parse::<i64>().ok())
                    .zip(vals.first().and_then(|v| v.parse::<i64>().ok()))
                    .is_some_and(|(a, b)| a < b),
                _ => true,
            }
        });
        let fields_ok = fields.iter().all(|expr| {
            let Some(key) = expr.get("key").and_then(Value::as_str) else {
                return true;
            };
            if key != "metadata.name" {
                return true;
            }
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            let vals: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            match op {
                "In" => vals.contains(&node_name),
                "NotIn" => !vals.contains(&node_name),
                _ => true,
            }
        });
        exprs_ok && fields_ok
    })
}

fn daemonset_tolerates_node_taints(node: &Value, template_spec: Option<&Value>) -> bool {
    let Some(taints) = node
        .get("spec")
        .and_then(|s| s.get("taints"))
        .and_then(Value::as_array)
    else {
        return true;
    };
    let tolerations = template_spec
        .and_then(|s| s.get("tolerations"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    const DEFAULT_DS_TOLERATIONS: &[&str] = &[
        "node.kubernetes.io/not-ready",
        "node.kubernetes.io/unreachable",
        "node.kubernetes.io/disk-pressure",
        "node.kubernetes.io/memory-pressure",
        "node.kubernetes.io/pid-pressure",
        "node.kubernetes.io/unschedulable",
        "node.kubernetes.io/network-unavailable",
    ];

    for taint in taints {
        let effect = taint.get("effect").and_then(Value::as_str).unwrap_or("");
        if effect != "NoSchedule" && effect != "NoExecute" {
            continue;
        }
        let t_key = taint.get("key").and_then(Value::as_str).unwrap_or("");
        if DEFAULT_DS_TOLERATIONS.contains(&t_key) {
            continue;
        }
        let t_val = taint.get("value").and_then(Value::as_str).unwrap_or("");
        let tolerated = tolerations.iter().any(|tol| {
            let tol_eff = tol.get("effect").and_then(Value::as_str).unwrap_or("");
            if !tol_eff.is_empty() && tol_eff != effect {
                return false;
            }
            let tol_key = tol.get("key").and_then(Value::as_str).unwrap_or("");
            let op = tol
                .get("operator")
                .and_then(Value::as_str)
                .unwrap_or("Equal");
            if op == "Exists" {
                tol_key.is_empty() || tol_key == t_key
            } else {
                let tol_val = tol.get("value").and_then(Value::as_str).unwrap_or("");
                tol_key == t_key && tol_val == t_val
            }
        });
        if !tolerated {
            return false;
        }
    }
    true
}

fn node_matches_daemonset(node: &Value, template: &Value) -> bool {
    let tspec = template.get("spec");
    if let Some(pinned) = tspec
        .and_then(|s| s.get("nodeName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let nname = node
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if nname != pinned {
            return false;
        }
    }
    let node_selector = tspec
        .and_then(|s| s.get("nodeSelector"))
        .and_then(Value::as_object);
    node_matches_selector(node, node_selector)
        && node_matches_required_affinity(node, tspec)
        && daemonset_tolerates_node_taints(node, tspec)
}

#[allow(clippy::too_many_arguments)]
fn sync_daemonset_controller_revision(
    store: &Store,
    ns: &str,
    name: &str,
    ds_uid: &str,
    owner_ref: &Value,
    template: &Value,
    revision_history_limit: usize,
    live_hashes: &BTreeSet<String>,
    ts: &str,
) -> (String, i64) {
    let rev_hash = deterministic_hash(template);
    let rev_name = format!("{name}-{rev_hash}");
    let rev_prefix = store_prefix("apps/v1", "controllerrevisions", Some(ns));
    let mut owned_revs: Vec<(String, Value)> = list_json(store, &rev_prefix)
        .into_iter()
        .filter(|(_, r)| is_owned_by(r, ds_uid))
        .collect();
    let max_rev_num = owned_revs
        .iter()
        .filter_map(|(_, r)| r.get("revision").and_then(Value::as_i64))
        .max()
        .unwrap_or(0);

    let rev_key = store_key("apps/v1", "controllerrevisions", Some(ns), &rev_name);
    let current_rev_num =
        if let Some((_, existing_cr)) = owned_revs.iter_mut().find(|(k, _)| k == &rev_key) {
            let existing_num = existing_cr
                .get("revision")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            if existing_num < max_rev_num {
                // Rollback to a previous revision: bump revision counter without changing hash so
                // existing pods running this template are not unnecessarily restarted.
                let bumped = max_rev_num + 1;
                if let Some(root) = existing_cr.as_object_mut() {
                    root.insert("revision".to_string(), json!(bumped));
                }
                put_json(store, &rev_key, existing_cr);
                bumped
            } else {
                existing_num
            }
        } else {
            let next_num = max_rev_num + 1;
            let mut cr_labels = Map::new();
            if let Some(tl) = template
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(Value::as_object)
            {
                for (k, v) in tl {
                    cr_labels.insert(k.clone(), v.clone());
                }
            }
            cr_labels.insert(
                "controller-revision-hash".to_string(),
                Value::String(rev_hash.clone()),
            );
            let mut cr = json!({
                "apiVersion": "apps/v1",
                "kind": "ControllerRevision",
                "metadata": {
                    "name": rev_name,
                    "namespace": ns,
                    "uid": next_ctrl_uid("cr"),
                    "creationTimestamp": ts,
                    "labels": Value::Object(cr_labels),
                    "ownerReferences": [owner_ref.clone()]
                },
                "data": daemonset_revision_patch(template),
                "revision": next_num
            });
            put_json(store, &rev_key, &mut cr);
            owned_revs.push((rev_key.clone(), cr));
            next_num
        };

    // Prune ControllerRevisions beyond revisionHistoryLimit (preserving current & live-pod hashes).
    if owned_revs.len() > revision_history_limit {
        owned_revs.sort_by_key(|(_, r)| r.get("revision").and_then(Value::as_i64).unwrap_or(0));
        let mut to_remove = owned_revs.len().saturating_sub(revision_history_limit);
        for (rk, r) in &owned_revs {
            if to_remove == 0 {
                break;
            }
            if rk == &rev_key {
                continue;
            }
            let h = r
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("controller-revision-hash"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !h.is_empty() && live_hashes.contains(h) {
                continue;
            }
            let _ = store.delete(rk.as_bytes());
            to_remove -= 1;
        }
    }

    (rev_hash, current_rev_num)
}

/// Builds the strategic merge patch stored in a DaemonSet ControllerRevision's `data` field,
/// matching Kubernetes 1.38 `pkg/controller/daemon/update.go:getPatch(ds)` byte-for-byte.
/// Note: in Kubernetes 1.38 (Go 1.24+), `metav1.ObjectMeta.CreationTimestamp` carries
/// `json:"creationTimestamp,omitempty,omitzero"`, so zero/null `creationTimestamp` is omitted
/// when marshaling `ds.Spec.Template`, whereas `corev1.Container.Resources` is a value struct
/// without `omitzero` and always marshals as `"resources":{}`.
fn daemonset_revision_patch(template: &Value) -> Value {
    let mut patched = template.clone();
    if let Some(tmap) = patched.as_object_mut() {
        tmap.insert("$patch".to_string(), Value::String("replace".to_string()));
        if let Some(md_map) = tmap.get_mut("metadata").and_then(Value::as_object_mut) {
            let omit_ts = md_map
                .get("creationTimestamp")
                .is_some_and(|v| v.is_null() || v.as_str() == Some(""));
            if omit_ts {
                md_map.remove("creationTimestamp");
            }
        }
        if let Some(spec_map) = tmap.get_mut("spec").and_then(Value::as_object_mut) {
            for field in ["containers", "initContainers", "ephemeralContainers"] {
                if let Some(arr) = spec_map.get_mut(field).and_then(Value::as_array_mut) {
                    for c in arr {
                        if let Some(cmap) = c.as_object_mut() {
                            cmap.entry("resources".to_string())
                                .or_insert_with(|| Value::Object(Map::new()));
                        }
                    }
                }
            }
        }
    }
    json!({
        "spec": {
            "template": patched
        }
    })
}

fn pod_revision_hash(pod: &Value) -> Option<&str> {
    pod.get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(|l| l.get("controller-revision-hash"))
        .and_then(Value::as_str)
}

/// Serializes DaemonSet reconciliation.
///
/// Pod status projection runs on a background task and reconciles the owning
/// DaemonSet when a pod changes. Without this lock, that reconcile can overlap
/// the reconcile triggered by a DaemonSet update. Both can observe the same
/// node without a pod, for example right after a rollback deletes the pod that
/// was updated, and each creates a replacement. The duplicate pending pods are
/// counted as unavailable, which breaks a rollback that must keep at most
/// maxUnavailable pods unavailable.
static DAEMONSET_RECONCILE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn reconcile_daemonset(store: &Store, registry: &EndpointRegistry, ns: &str, name: &str, ts: &str) {
    let _guard = DAEMONSET_RECONCILE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let key = store_key("apps/v1", "daemonsets", Some(ns), name);
    let Some(mut ds) = get_json(store, &key) else {
        return;
    };
    if has_deletion_timestamp(&ds) {
        return;
    }
    let Some(template) = ds.get("spec").and_then(|s| s.get("template")).cloned() else {
        return;
    };
    let Some(ds_uid) = extract_uid(&ds) else {
        return;
    };
    let Some(owner_ref) = build_owner_ref("apps/v1", "DaemonSet", &ds) else {
        return;
    };
    ensure_daemonset_spec_defaults(&mut ds);

    let target_nodes: BTreeSet<String> = list_json(store, "k8s/v1/nodes/")
        .into_iter()
        .filter(|(_, n)| !has_deletion_timestamp(n) && node_matches_daemonset(n, &template))
        .filter_map(|(_, n)| {
            n.get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();

    let pod_prefix = store_prefix("v1", "pods", Some(ns));
    let mut existing_by_node: BTreeMap<String, (String, String, Value)> = BTreeMap::new();
    let mut deleted_pod_names: BTreeSet<String> = BTreeSet::new();
    let mut misscheduled = 0i64;
    for (pkey, pod) in list_json(store, &pod_prefix) {
        if !is_owned_by(&pod, &ds_uid) || has_deletion_timestamp(&pod) {
            continue;
        }
        let pname = pod
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let node_name = pod
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        // Retry failed/succeeded daemon pods and remove pods on non-matching or duplicate nodes.
        if pod_is_terminated(&pod)
            || !target_nodes.contains(&node_name)
            || existing_by_node.contains_key(&node_name)
        {
            if !target_nodes.contains(&node_name) && !pod_is_terminated(&pod) {
                misscheduled += 1;
            }
            deleted_pod_names.insert(pname.clone());
            let _ = store.delete(pkey.as_bytes());
            crate::pod_bridge::delete_bridged_native_pod(store, ns, &pname);
            on_pod_deleted(store, registry, ns, &pname, ts);
            if !target_nodes.contains(&node_name) && !pod_is_terminated(&pod) {
                misscheduled -= 1;
            }
        } else {
            existing_by_node.insert(node_name, (pname, pkey, pod));
        }
    }

    let live_hashes: BTreeSet<String> = existing_by_node
        .values()
        .filter_map(|(_, _, p)| pod_revision_hash(p).map(str::to_string))
        .collect();
    let history_limit = ds
        .get("spec")
        .and_then(|s| s.get("revisionHistoryLimit"))
        .and_then(Value::as_i64)
        .unwrap_or(10)
        .max(0) as usize;
    let (rev_hash, current_rev_num) = sync_daemonset_controller_revision(
        store,
        ns,
        name,
        &ds_uid,
        &owner_ref,
        &template,
        history_limit,
        &live_hashes,
        ts,
    );

    let update_strategy_type = ds
        .get("spec")
        .and_then(|s| s.get("updateStrategy"))
        .and_then(|u| u.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("RollingUpdate");

    // RollingUpdate: replace pods running a stale ControllerRevision within maxUnavailable.
    if update_strategy_type == "RollingUpdate" && !target_nodes.is_empty() {
        let desired_i64 = target_nodes.len() as i64;
        let max_unavailable = parse_int_or_percent(
            ds.pointer("/spec/updateStrategy/rollingUpdate/maxUnavailable"),
            desired_i64,
            1,
            false,
        )
        .max(1) as usize;
        let mut unavailable = target_nodes
            .iter()
            .filter(|n| {
                existing_by_node
                    .get(*n)
                    .is_none_or(|(_, _, p)| !pod_is_ready(p))
            })
            .count();
        let stale_nodes: Vec<String> = existing_by_node
            .iter()
            .filter(|(_, (_, _, p))| pod_revision_hash(p) != Some(rev_hash.as_str()))
            .map(|(n, _)| n.clone())
            .collect();
        for stale_node in stale_nodes {
            let was_ready = existing_by_node
                .get(&stale_node)
                .is_some_and(|(_, _, p)| pod_is_ready(p));
            if was_ready && unavailable >= max_unavailable {
                break;
            }
            if let Some((old_pname, old_pkey, _)) = existing_by_node.remove(&stale_node) {
                deleted_pod_names.insert(old_pname.clone());
                let _ = store.delete(old_pkey.as_bytes());
                crate::pod_bridge::delete_bridged_native_pod(store, ns, &old_pname);
                on_pod_deleted(store, registry, ns, &old_pname, ts);
                if was_ready {
                    unavailable += 1;
                }
            }
        }
    }

    let mut extra = BTreeMap::new();
    extra.insert("controller-revision-hash".to_string(), rev_hash.clone());
    extra.insert(
        "pod-template-generation".to_string(),
        current_rev_num.to_string(),
    );

    for node_name in &target_nodes {
        if !existing_by_node.contains_key(node_name) {
            let nonce = next_ctrl_uid("dspod");
            let mut attempt = 0usize;
            let (pod_name, pod_key) = loop {
                let suffix = short_suffix(
                    &format!("{ds_uid}:{node_name}:{rev_hash}:{current_rev_num}:{nonce}"),
                    attempt,
                );
                let candidate = format!("{name}-{suffix}");
                let ckey = store_key("v1", "pods", Some(ns), &candidate);
                if !deleted_pod_names.contains(&candidate) && store.get(ckey.as_bytes()).is_none() {
                    break (candidate, ckey);
                }
                attempt += 1;
            };
            let mut pod = build_pod_from_template(
                store,
                ns,
                &pod_name,
                &template,
                &extra,
                owner_ref.clone(),
                Some(node_name),
                None,
                None,
                ts,
            );
            put_json(store, &pod_key, &mut pod);
            on_pod_changed(store, registry, ns, &pod, ts);
            existing_by_node.insert(node_name.clone(), (pod_name, pod_key, pod));
        }
    }

    let desired = target_nodes.len() as i64;
    let current = existing_by_node.len() as i64;
    let ready = existing_by_node
        .values()
        .filter(|(_, _, p)| pod_is_ready(p))
        .count() as i64;
    let updated = existing_by_node
        .values()
        .filter(|(_, _, p)| pod_revision_hash(p) == Some(rev_hash.as_str()))
        .count() as i64;
    let unavailable = (desired - ready).max(0);
    let obs_gen = observed_generation(&ds);
    if let Some(root) = ds.as_object_mut() {
        let status_obj = root
            .entry("status".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !status_obj.is_object() {
            *status_obj = Value::Object(Map::new());
        }
        if let Some(sm) = status_obj.as_object_mut() {
            sm.insert("desiredNumberScheduled".to_string(), json!(desired));
            sm.insert("currentNumberScheduled".to_string(), json!(current));
            sm.insert("numberMisscheduled".to_string(), json!(misscheduled));
            sm.insert("numberReady".to_string(), json!(ready));
            sm.insert("updatedNumberScheduled".to_string(), json!(updated));
            sm.insert("numberAvailable".to_string(), json!(ready));
            sm.insert("numberUnavailable".to_string(), json!(unavailable));
            sm.insert("observedGeneration".to_string(), json!(obs_gen));
        }
    }
    put_json(store, &key, &mut ds);
}

// ---------------------------------------------------------------------------
// Job & CronJob
// ---------------------------------------------------------------------------

pub(crate) fn parse_rfc3339_epoch_secs(ts: &str) -> Option<i64> {
    let s = ts.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: i64 = dp.next()?.parse().ok()?;
    let day: i64 = dp.next()?.parse().ok()?;
    let mut tp = time.split(':');
    let hour: i64 = tp.next()?.parse().ok()?;
    let min: i64 = tp.next()?.parse().ok()?;
    let sec_str = tp.next()?.split('.').next()?;
    let sec: i64 = sec_str.parse().ok()?;

    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

fn job_is_finished(job: &Value) -> bool {
    job.get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
        .is_some_and(|conds| {
            conds.iter().any(|c| {
                matches!(
                    c.get("type").and_then(Value::as_str),
                    Some("Complete" | "Failed")
                ) && c.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

fn parse_index_ranges(spec: &str, limit: usize) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    for part in spec.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((a_str, b_str)) = trimmed.split_once('-') {
            if let (Ok(a), Ok(b)) = (a_str.trim().parse::<usize>(), b_str.trim().parse::<usize>()) {
                let end = b.min(limit.saturating_sub(1));
                if a <= end && limit > 0 {
                    for i in a..=end {
                        out.insert(i);
                    }
                }
            }
        } else if let Ok(i) = trimmed.parse::<usize>()
            && i < limit
        {
            out.insert(i);
        }
    }
    out
}

fn format_index_ranges(indexes: &BTreeSet<usize>) -> String {
    let mut parts = Vec::new();
    let mut iter = indexes.iter().copied();
    let Some(mut start) = iter.next() else {
        return String::new();
    };
    let mut prev = start;
    for idx in iter {
        if idx == prev + 1 {
            prev = idx;
        } else {
            if start == prev {
                parts.push(start.to_string());
            } else {
                parts.push(format!("{start}-{prev}"));
            }
            start = idx;
            prev = idx;
        }
    }
    if start == prev {
        parts.push(start.to_string());
    } else {
        parts.push(format!("{start}-{prev}"));
    }
    parts.join(",")
}

fn pod_completion_index(pod: &Value) -> Option<usize> {
    pod.get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get("batch.kubernetes.io/job-completion-index"))
        .and_then(Value::as_str)
        .or_else(|| {
            pod.get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("batch.kubernetes.io/job-completion-index"))
                .and_then(Value::as_str)
        })
        .and_then(|s| s.parse::<usize>().ok())
}

fn pod_is_ready_active(pod: &Value) -> bool {
    if pod
        .get("status")
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        != Some("Running")
    {
        return false;
    }
    pod.get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
        .is_some_and(|conds| {
            conds.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some("Ready")
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

fn evaluate_success_policy(
    job: &Value,
    succeeded_indexes: &BTreeSet<usize>,
    succeeded_count: i64,
    completions: i64,
) -> bool {
    let Some(rules) = job
        .get("spec")
        .and_then(|s| s.get("successPolicy"))
        .and_then(|sp| sp.get("rules"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    let limit = completions.max(0) as usize;
    for rule in rules {
        let idx_spec = rule.get("succeededIndexes").and_then(Value::as_str);
        let req_count = rule.get("succeededCount").and_then(Value::as_i64);
        let matched = match (idx_spec, req_count) {
            (Some(spec), Some(cnt)) => {
                let allowed = parse_index_ranges(spec, limit);
                let hits = succeeded_indexes.intersection(&allowed).count();
                hits >= cnt.max(0) as usize
            }
            (Some(spec), None) => {
                let required = parse_index_ranges(spec, limit);
                !required.is_empty() && required.is_subset(succeeded_indexes)
            }
            (None, Some(cnt)) => {
                let effective = if !succeeded_indexes.is_empty() {
                    succeeded_indexes.len() as i64
                } else {
                    succeeded_count
                };
                effective >= cnt.max(0)
            }
            (None, None) => false,
        };
        if matched {
            return true;
        }
    }
    false
}

fn existing_condition_transition_time(job: &Value, cond_type: &str) -> Option<String> {
    job.get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
        .and_then(|conds| {
            conds.iter().find(|c| {
                c.get("type").and_then(Value::as_str) == Some(cond_type)
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        })
        .and_then(|c| c.get("lastTransitionTime"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn inject_job_completion_index(pod: &mut Value, index: usize) {
    let idx_str = index.to_string();
    if let Some(md) = pod.get_mut("metadata").and_then(Value::as_object_mut) {
        let anns = md
            .entry("annotations".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(ann_obj) = anns.as_object_mut() {
            ann_obj.insert(
                "batch.kubernetes.io/job-completion-index".to_string(),
                Value::String(idx_str.clone()),
            );
        }
    }
    if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
        for list_key in ["containers", "initContainers"] {
            if let Some(containers) = spec.get_mut(list_key).and_then(Value::as_array_mut) {
                for c in containers {
                    if let Some(c_obj) = c.as_object_mut() {
                        let env = c_obj
                            .entry("env".to_string())
                            .or_insert_with(|| Value::Array(Vec::new()));
                        if let Some(env_arr) = env.as_array_mut() {
                            let already = env_arr.iter().any(|e| {
                                e.get("name").and_then(Value::as_str)
                                    == Some("JOB_COMPLETION_INDEX")
                            });
                            if !already {
                                env_arr.push(json!({
                                    "name": "JOB_COMPLETION_INDEX",
                                    "value": idx_str,
                                }));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn populate_job_defaults(job: &mut Value, name: &str, job_uid: &str) {
    let manual_selector = job
        .get("spec")
        .and_then(|s| s.get("manualSelector"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if manual_selector {
        return;
    }
    if let Some(spec) = job.get_mut("spec").and_then(Value::as_object_mut) {
        let sel_missing = spec
            .get("selector")
            .and_then(Value::as_object)
            .is_none_or(|o| o.is_empty());
        if sel_missing {
            spec.insert(
                "selector".to_string(),
                json!({
                    "matchLabels": {
                        "batch.kubernetes.io/controller-uid": job_uid
                    }
                }),
            );
        }
        if let Some(tpl) = spec.get_mut("template").and_then(Value::as_object_mut) {
            let md = tpl
                .entry("metadata".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(md_obj) = md.as_object_mut() {
                let labels = md_obj
                    .entry("labels".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(lbl_obj) = labels.as_object_mut() {
                    lbl_obj
                        .entry("batch.kubernetes.io/controller-uid".to_string())
                        .or_insert_with(|| Value::String(job_uid.to_string()));
                    lbl_obj
                        .entry("batch.kubernetes.io/job-name".to_string())
                        .or_insert_with(|| Value::String(name.to_string()));
                    lbl_obj
                        .entry("controller-uid".to_string())
                        .or_insert_with(|| Value::String(job_uid.to_string()));
                    lbl_obj
                        .entry("job-name".to_string())
                        .or_insert_with(|| Value::String(name.to_string()));
                }
            }
        }
    }
}

fn evaluate_pod_failure_policy<'a>(job: &'a Value, pod: &Value) -> Option<&'a str> {
    let rules = job
        .get("spec")
        .and_then(|s| s.get("podFailurePolicy"))
        .and_then(|p| p.get("rules"))
        .and_then(Value::as_array)?;
    let mut terminated: Vec<(Option<&str>, i64)> = Vec::new();
    for list_key in ["containerStatuses", "initContainerStatuses"] {
        if let Some(arr) = pod
            .get("status")
            .and_then(|s| s.get(list_key))
            .and_then(Value::as_array)
        {
            for cs in arr {
                if let Some(code) = cs
                    .get("state")
                    .and_then(|st| st.get("terminated"))
                    .and_then(|t| t.get("exitCode"))
                    .and_then(Value::as_i64)
                {
                    let cname = cs.get("name").and_then(Value::as_str);
                    terminated.push((cname, code));
                }
            }
        }
    }
    let pod_conds = pod
        .get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array);
    for rule in rules {
        let Some(action) = rule.get("action").and_then(Value::as_str) else {
            continue;
        };
        if let Some(oec) = rule.get("onExitCodes").and_then(Value::as_object) {
            let filter_name = oec
                .get("containerName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let op = oec.get("operator").and_then(Value::as_str).unwrap_or("In");
            let vals: Vec<i64> = oec
                .get("values")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_i64).collect())
                .unwrap_or_default();
            let matched = terminated.iter().any(|&(cname, code)| {
                if let Some(req) = filter_name
                    && cname != Some(req)
                {
                    return false;
                }
                match op {
                    "In" => vals.contains(&code),
                    "NotIn" => !vals.contains(&code),
                    _ => false,
                }
            });
            if matched {
                return Some(action);
            }
        }
        if let Some(patterns) = rule.get("onPodConditions").and_then(Value::as_array)
            && !patterns.is_empty()
            && let Some(conds) = pod_conds
        {
            let all_match = patterns.iter().all(|pat| {
                let req_type = pat.get("type").and_then(Value::as_str).unwrap_or("");
                let req_status = pat
                    .get("status")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("True");
                conds.iter().any(|c| {
                    c.get("type").and_then(Value::as_str) == Some(req_type)
                        && c.get("status").and_then(Value::as_str) == Some(req_status)
                })
            });
            if all_match {
                return Some(action);
            }
        }
    }
    None
}

fn reconcile_job(store: &Store, registry: &EndpointRegistry, ns: &str, name: &str, ts: &str) {
    if !namespace_is_active(store, ns) {
        return;
    }
    let key = store_key("batch/v1", "jobs", Some(ns), name);
    let Some(mut job) = get_json(store, &key) else {
        return;
    };
    if has_deletion_timestamp(&job) {
        return;
    }
    let Some(job_uid) = extract_uid(&job) else {
        return;
    };
    populate_job_defaults(&mut job, name, &job_uid);
    let Some(template) = job.get("spec").and_then(|s| s.get("template")).cloned() else {
        return;
    };
    let Some(owner_ref) = build_owner_ref("batch/v1", "Job", &job) else {
        return;
    };

    let is_indexed = job
        .get("spec")
        .and_then(|s| s.get("completionMode"))
        .and_then(Value::as_str)
        == Some("Indexed");
    let completions = job
        .get("spec")
        .and_then(|s| s.get("completions"))
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(0);
    let parallelism = job
        .get("spec")
        .and_then(|s| s.get("parallelism"))
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(0);
    let backoff_limit = job
        .get("spec")
        .and_then(|s| s.get("backoffLimit"))
        .and_then(Value::as_i64)
        .unwrap_or(6)
        .max(0);
    let backoff_limit_per_index = job
        .get("spec")
        .and_then(|s| s.get("backoffLimitPerIndex"))
        .and_then(Value::as_i64);
    let max_failed_indexes = job
        .get("spec")
        .and_then(|s| s.get("maxFailedIndexes"))
        .and_then(Value::as_i64);
    let active_deadline = job
        .get("spec")
        .and_then(|s| s.get("activeDeadlineSeconds"))
        .and_then(Value::as_i64);
    let suspend = job
        .get("spec")
        .and_then(|s| s.get("suspend"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let start_time = job
        .get("status")
        .and_then(|s| s.get("startTime"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| ts.to_string());

    let pod_prefix = store_prefix("v1", "pods", Some(ns));
    let mut owned_pods: Vec<(String, Value)> = Vec::new();
    for (pk, mut p) in list_json(store, &pod_prefix) {
        if has_deletion_timestamp(&p) {
            continue;
        }
        if is_controlled_by(&p, &job_uid) {
            if job.get("spec").and_then(|s| s.get("selector")).is_some()
                && !pod_matches_workload_selector(&p, &job, false)
            {
                if let Some(refs) = p
                    .get_mut("metadata")
                    .and_then(|m| m.get_mut("ownerReferences"))
                    .and_then(Value::as_array_mut)
                {
                    refs.retain(|r| {
                        !(r.get("uid").and_then(Value::as_str) == Some(job_uid.as_str())
                            && r.get("controller").and_then(Value::as_bool) == Some(true))
                    });
                }
                put_json(store, &pk, &mut p);
                continue;
            }
            owned_pods.push((pk, p));
        } else if !has_controller_owner(&p)
            && !pod_is_terminated(&p)
            && job.get("spec").and_then(|s| s.get("selector")).is_some()
            && pod_matches_workload_selector(&p, &job, false)
        {
            if let Some(md) = p.get_mut("metadata").and_then(Value::as_object_mut) {
                let refs = md
                    .entry("ownerReferences".to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(arr) = refs.as_array_mut() {
                    arr.push(owner_ref.clone());
                }
            }
            put_json(store, &pk, &mut p);
            owned_pods.push((pk, p));
        }
    }

    let mut active_pods: Vec<(String, String)> = Vec::new();
    let mut succeeded = 0i64;
    let mut failed = 0i64;
    let mut ready_count = 0i64;
    let mut existing_names: BTreeSet<String> = BTreeSet::new();
    let mut succeeded_indexes: BTreeSet<usize> = BTreeSet::new();
    let mut active_indexes: BTreeSet<usize> = BTreeSet::new();
    let mut failed_count_by_index: BTreeMap<usize, i64> = BTreeMap::new();
    let mut policy_failed_indexes: BTreeSet<usize> = BTreeSet::new();
    let mut fail_job_policy_triggered = false;

    for (pkey, pod) in &owned_pods {
        let pname = pod
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        existing_names.insert(pname.clone());
        let pod_idx = pod_completion_index(pod);
        match pod
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
        {
            Some("Succeeded") => {
                succeeded += 1;
                if let Some(i) = pod_idx
                    && (i as i64) < completions
                {
                    succeeded_indexes.insert(i);
                }
            }
            Some("Failed") => {
                let policy_action = evaluate_pod_failure_policy(&job, pod);
                if policy_action == Some("Ignore") {
                    continue;
                }
                failed += 1;
                if policy_action == Some("FailJob") {
                    fail_job_policy_triggered = true;
                }
                if let Some(i) = pod_idx
                    && (i as i64) < completions
                {
                    *failed_count_by_index.entry(i).or_insert(0) += 1;
                    if policy_action == Some("FailIndex") {
                        policy_failed_indexes.insert(i);
                    }
                }
            }
            _ => {
                if pod_is_ready_active(pod) {
                    ready_count += 1;
                }
                if let Some(i) = pod_idx
                    && (i as i64) < completions
                {
                    active_indexes.insert(i);
                }
                active_pods.push((pname, pkey.clone()));
            }
        }
    }

    let mut failed_indexes: BTreeSet<usize> = policy_failed_indexes;
    if let Some(limit_per_idx) = backoff_limit_per_index {
        for (&idx, &cnt) in &failed_count_by_index {
            if !succeeded_indexes.contains(&idx) && cnt > limit_per_idx {
                failed_indexes.insert(idx);
            }
        }
    }
    let effective_succeeded = if is_indexed {
        succeeded_indexes.len() as i64
    } else {
        succeeded
    };
    let max_failed_exceeded = max_failed_indexes.is_some_and(|m| (failed_indexes.len() as i64) > m);
    let all_indexes_finished = is_indexed
        && backoff_limit_per_index.is_some()
        && ((succeeded_indexes.len() + failed_indexes.len()) as i64) >= completions;
    let success_policy_met =
        evaluate_success_policy(&job, &succeeded_indexes, effective_succeeded, completions);
    let completions_met = effective_succeeded >= completions;

    let deadline_exceeded = active_deadline.is_some_and(|dl| {
        if dl <= 0 {
            return true;
        }
        match (
            parse_rfc3339_epoch_secs(&start_time),
            parse_rfc3339_epoch_secs(ts),
        ) {
            (Some(s), Some(now)) => (now - s) >= dl,
            _ => false,
        }
    });

    let mut conditions: Vec<Value> = Vec::new();
    let mut completion_time = job
        .get("status")
        .and_then(|s| s.get("completionTime"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let terminate_active_pods = |active: &mut Vec<(String, String)>| {
        for (pname, pkey) in active.drain(..) {
            let _ = store.delete(pkey.as_bytes());
            crate::pod_bridge::delete_bridged_native_pod(store, ns, &pname);
            on_pod_deleted(store, registry, ns, &pname, ts);
        }
    };

    if fail_job_policy_triggered {
        terminate_active_pods(&mut active_pods);
        ready_count = 0;
        conditions.push(json!({
            "type": "Failed",
            "status": "True",
            "lastProbeTime": ts,
            "lastTransitionTime": ts,
            "reason": "PodFailurePolicy",
            "message": "Job failed due to podFailurePolicy FailJob rule"
        }));
    } else if success_policy_met || completions_met {
        terminate_active_pods(&mut active_pods);
        ready_count = 0;
        if completion_time.is_none() {
            completion_time = Some(ts.to_string());
        }
        let (reason, message) = if success_policy_met {
            ("SuccessPolicy", "SuccessPolicy satisfied")
        } else {
            (
                "CompletionsReached",
                "Reached expected number of succeeded pods",
            )
        };
        let scm_ts = existing_condition_transition_time(&job, "SuccessCriteriaMet")
            .unwrap_or_else(|| ts.to_string());
        let comp_ts =
            existing_condition_transition_time(&job, "Complete").unwrap_or_else(|| ts.to_string());
        conditions.push(json!({
            "type": "Complete",
            "status": "True",
            "reason": reason,
            "message": message,
            "lastProbeTime": ts,
            "lastTransitionTime": comp_ts
        }));
        conditions.push(json!({
            "type": "SuccessCriteriaMet",
            "status": "True",
            "reason": reason,
            "message": message,
            "lastProbeTime": ts,
            "lastTransitionTime": scm_ts
        }));
    } else if deadline_exceeded {
        terminate_active_pods(&mut active_pods);
        ready_count = 0;
        conditions.push(json!({
            "type": "Failed",
            "status": "True",
            "reason": "DeadlineExceeded",
            "message": "Job was active longer than specified deadline",
            "lastProbeTime": ts,
            "lastTransitionTime": ts
        }));
    } else if max_failed_exceeded {
        terminate_active_pods(&mut active_pods);
        ready_count = 0;
        conditions.push(json!({
            "type": "Failed",
            "status": "True",
            "reason": "MaxFailedIndexesExceeded",
            "message": "Job has exceeded the specified maxFailedIndexes",
            "lastProbeTime": ts,
            "lastTransitionTime": ts
        }));
    } else if all_indexes_finished && !failed_indexes.is_empty() {
        terminate_active_pods(&mut active_pods);
        ready_count = 0;
        conditions.push(json!({
            "type": "Failed",
            "status": "True",
            "reason": "FailedIndexes",
            "message": "Job has failed indexes",
            "lastProbeTime": ts,
            "lastTransitionTime": ts
        }));
    } else if backoff_limit_per_index.is_none() && failed > backoff_limit {
        terminate_active_pods(&mut active_pods);
        ready_count = 0;
        conditions.push(json!({
            "type": "Failed",
            "status": "True",
            "reason": "BackoffLimitExceeded",
            "message": "Job has reached the specified backoff limit",
            "lastProbeTime": ts,
            "lastTransitionTime": ts
        }));
    } else if suspend {
        terminate_active_pods(&mut active_pods);
        ready_count = 0;
        let susp_ts =
            existing_condition_transition_time(&job, "Suspended").unwrap_or_else(|| ts.to_string());
        conditions.push(json!({
            "type": "Suspended",
            "status": "True",
            "reason": "JobSuspended",
            "message": "Job suspended",
            "lastProbeTime": ts,
            "lastTransitionTime": susp_ts
        }));
    } else if is_indexed {
        let mut base_labels = BTreeMap::new();
        base_labels.insert("job-name".to_string(), name.to_string());
        base_labels.insert("batch.kubernetes.io/job-name".to_string(), name.to_string());
        base_labels.insert("controller-uid".to_string(), job_uid.clone());
        base_labels.insert(
            "batch.kubernetes.io/controller-uid".to_string(),
            job_uid.clone(),
        );
        for index in 0..(completions as usize) {
            if (active_pods.len() as i64) >= parallelism {
                break;
            }
            if succeeded_indexes.contains(&index)
                || active_indexes.contains(&index)
                || failed_indexes.contains(&index)
            {
                continue;
            }
            let mut attempt = next_job_pod_seq();
            let cand = loop {
                let c = format!("{name}-{index}-{}", short_suffix(&job_uid, attempt));
                attempt = next_job_pod_seq();
                let pk = store_key("v1", "pods", Some(ns), &c);
                if !existing_names.contains(&c) && store.get(pk.as_bytes()).is_none() {
                    break c;
                }
            };
            let pod_key = store_key("v1", "pods", Some(ns), &cand);
            let mut extra = base_labels.clone();
            extra.insert(
                "batch.kubernetes.io/job-completion-index".to_string(),
                index.to_string(),
            );
            let hostname = format!("{name}-{index}");
            let mut pod = build_pod_from_template(
                store,
                ns,
                &cand,
                &template,
                &extra,
                owner_ref.clone(),
                None,
                Some(&hostname),
                None,
                ts,
            );
            inject_job_completion_index(&mut pod, index);
            put_json(store, &pod_key, &mut pod);
            on_pod_changed(store, registry, ns, &pod, ts);
            existing_names.insert(cand.clone());
            active_indexes.insert(index);
            active_pods.push((cand, pod_key));
        }
    } else {
        let remaining = (completions - effective_succeeded).max(0);
        let target_active = parallelism.min(remaining) as usize;
        if active_pods.len() < target_active {
            let to_spawn = target_active - active_pods.len();
            let mut spawned = 0usize;
            let mut extra = BTreeMap::new();
            extra.insert("job-name".to_string(), name.to_string());
            extra.insert("batch.kubernetes.io/job-name".to_string(), name.to_string());
            extra.insert("controller-uid".to_string(), job_uid.clone());
            extra.insert(
                "batch.kubernetes.io/controller-uid".to_string(),
                job_uid.clone(),
            );
            while spawned < to_spawn {
                let idx = next_job_pod_seq();
                let cand = format!("{name}-{}", short_suffix(&job_uid, idx));
                if existing_names.contains(&cand) {
                    continue;
                }
                let pod_key = store_key("v1", "pods", Some(ns), &cand);
                if store.get(pod_key.as_bytes()).is_some() {
                    continue;
                }
                let mut pod = build_pod_from_template(
                    store,
                    ns,
                    &cand,
                    &template,
                    &extra,
                    owner_ref.clone(),
                    None,
                    None,
                    None,
                    ts,
                );
                put_json(store, &pod_key, &mut pod);
                on_pod_changed(store, registry, ns, &pod, ts);
                existing_names.insert(cand.clone());
                active_pods.push((cand, pod_key));
                spawned += 1;
            }
        }
    }

    let mut status_obj = Map::new();
    status_obj.insert("startTime".to_string(), Value::String(start_time));
    if let Some(ct) = completion_time {
        status_obj.insert("completionTime".to_string(), Value::String(ct));
    }
    status_obj.insert("active".to_string(), json!(active_pods.len() as i64));
    status_obj.insert("succeeded".to_string(), json!(effective_succeeded));
    status_obj.insert("failed".to_string(), json!(failed));
    status_obj.insert("ready".to_string(), json!(ready_count));
    status_obj.insert("terminating".to_string(), json!(0i64));
    if is_indexed {
        status_obj.insert(
            "completedIndexes".to_string(),
            Value::String(format_index_ranges(&succeeded_indexes)),
        );
        if backoff_limit_per_index.is_some() || !failed_indexes.is_empty() {
            status_obj.insert(
                "failedIndexes".to_string(),
                Value::String(format_index_ranges(&failed_indexes)),
            );
        }
    }
    status_obj.insert("conditions".to_string(), Value::Array(conditions));
    status_obj.insert(
        "observedGeneration".to_string(),
        json!(observed_generation(&job)),
    );

    if let Some(root) = job.as_object_mut() {
        root.insert("status".to_string(), Value::Object(status_obj));
    }
    put_json(store, &key, &mut job);
}

/// Validates standard 5-field cron schedules and Kubernetes cron macros.
pub(crate) fn is_valid_cron_schedule(schedule: &str) -> bool {
    let trimmed = schedule.trim();
    if trimmed.is_empty() {
        return false;
    }
    if matches!(
        trimmed,
        "@yearly" | "@annually" | "@monthly" | "@weekly" | "@daily" | "@midnight" | "@hourly"
    ) {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("@every ") {
        return !rest.trim().is_empty();
    }
    let mut expr = trimmed;
    if expr.starts_with("TZ=") || expr.starts_with("CRON_TZ=") {
        let Some((_tz, rest)) = expr.split_once(char::is_whitespace) else {
            return false;
        };
        expr = rest.trim_start();
    }
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    let is_valid_named_field = |field: &str, allowed_names: &[&str], extra: &[u8]| -> bool {
        if field.is_empty() {
            return false;
        }
        field.split(',').all(|part| {
            let base = part.split('/').next().unwrap_or("");
            if base.is_empty() {
                return false;
            }
            if let Some((_, step)) = part.split_once('/')
                && (step.is_empty() || !step.bytes().all(|b| b.is_ascii_digit()))
            {
                return false;
            }
            base.split('-').all(|tok| {
                if tok.is_empty() {
                    return false;
                }
                if tok
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'*' || extra.contains(&b))
                {
                    return true;
                }
                let up = tok.to_ascii_uppercase();
                allowed_names.contains(&up.as_str())
            })
        })
    };
    const MONTHS: &[&str] = &[
        "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
    ];
    const DAYS: &[&str] = &["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
    is_valid_named_field(fields[0], &[], &[])
        && is_valid_named_field(fields[1], &[], &[])
        && is_valid_named_field(fields[2], &[], b"?LW")
        && is_valid_named_field(fields[3], MONTHS, &[])
        && is_valid_named_field(fields[4], DAYS, b"?#L")
}

fn reconcile_cronjob(
    store: &Store,
    registry: &EndpointRegistry,
    ns: &str,
    name: &str,
    ts: &str,
    force_schedule: bool,
) {
    let key = store_key("batch/v1", "cronjobs", Some(ns), name);
    let Some(mut cj) = get_json(store, &key) else {
        return;
    };
    if has_deletion_timestamp(&cj) {
        return;
    }
    let Some(job_template) = cj.get("spec").and_then(|s| s.get("jobTemplate")).cloned() else {
        return;
    };
    let Some(cj_uid) = extract_uid(&cj) else {
        return;
    };
    let Some(owner_ref) = build_owner_ref("batch/v1", "CronJob", &cj) else {
        return;
    };

    let schedule = cj
        .get("spec")
        .and_then(|s| s.get("schedule"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let suspend = cj
        .get("spec")
        .and_then(|s| s.get("suspend"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let concurrency_policy = cj
        .get("spec")
        .and_then(|s| s.get("concurrencyPolicy"))
        .and_then(Value::as_str)
        .unwrap_or("Allow");

    let job_prefix = store_prefix("batch/v1", "jobs", Some(ns));
    let owned_jobs: Vec<(String, Value)> = list_json(store, &job_prefix)
        .into_iter()
        .filter(|(_, j)| is_owned_by(j, &cj_uid) && !has_deletion_timestamp(j))
        .collect();

    let mut active_jobs: Vec<(String, Value)> = owned_jobs
        .iter()
        .filter(|(_, j)| !job_is_finished(j))
        .cloned()
        .collect();

    let mut last_schedule = cj
        .get("status")
        .and_then(|s| s.get("lastScheduleTime"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let now_min = parse_rfc3339_epoch_secs(ts).unwrap_or(0) / 60;
    let last_min = last_schedule
        .as_deref()
        .and_then(parse_rfc3339_epoch_secs)
        .map(|s| s / 60);
    let due_for_schedule = force_schedule || last_min.is_none_or(|lm| now_min > lm);

    if !suspend && is_valid_cron_schedule(schedule) && due_for_schedule {
        let should_spawn = match concurrency_policy {
            "Forbid" => active_jobs.is_empty(),
            "Replace" => {
                let pod_prefix = store_prefix("v1", "pods", Some(ns));
                let ns_pods = list_json(store, &pod_prefix);
                for (jkey, job_obj) in active_jobs.drain(..) {
                    if let Some(juid) = extract_uid(&job_obj) {
                        for (pkey, pod) in &ns_pods {
                            if is_owned_by(pod, &juid) {
                                let pname = pod
                                    .get("metadata")
                                    .and_then(|m| m.get("name"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                let _ = store.delete(pkey.as_bytes());
                                crate::pod_bridge::delete_bridged_native_pod(store, ns, pname);
                                on_pod_deleted(store, registry, ns, pname, ts);
                            }
                        }
                    }
                    let _ = store.delete(jkey.as_bytes());
                }
                true
            }
            _ => true,
        };

        if should_spawn {
            let seq = owned_jobs.len() + 1;
            let epoch_min = parse_rfc3339_epoch_secs(ts).unwrap_or(0) / 60;
            let job_name = format!("{name}-{epoch_min}-{seq}");
            let job_key = store_key("batch/v1", "jobs", Some(ns), &job_name);
            let mut job = json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {
                    "name": job_name,
                    "namespace": ns,
                    "uid": next_ctrl_uid("job"),
                    "generation": 1,
                    "creationTimestamp": ts,
                    "labels": job_template
                        .get("metadata")
                        .and_then(|m| m.get("labels"))
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                    "ownerReferences": [owner_ref]
                },
                "spec": job_template.get("spec").cloned().unwrap_or_else(|| json!({}))
            });
            put_json(store, &job_key, &mut job);
            reconcile_job(store, registry, ns, &job_name, ts);
            if let Some(updated_job) = get_json(store, &job_key)
                && !job_is_finished(&updated_job)
            {
                active_jobs.push((job_key, updated_job));
            }
            last_schedule = Some(ts.to_string());
        }
    }

    let active_refs: Vec<Value> = active_jobs
        .iter()
        .filter_map(|(_, j)| {
            let jname = j.get("metadata")?.get("name")?.as_str()?;
            let juid = extract_uid(j)?;
            Some(json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "name": jname,
                "namespace": ns,
                "uid": juid
            }))
        })
        .collect();

    let mut status_obj = Map::new();
    status_obj.insert("active".to_string(), Value::Array(active_refs));
    if let Some(ls) = last_schedule {
        status_obj.insert("lastScheduleTime".to_string(), Value::String(ls));
    }
    if let Some(root) = cj.as_object_mut() {
        root.insert("status".to_string(), Value::Object(status_obj));
    }
    put_json(store, &key, &mut cj);
}

/// Periodically ticks all non-suspended CronJobs across all namespaces.
pub(crate) fn tick_cronjobs(store: &Store, registry: &EndpointRegistry, ts: &str) {
    for (_key, cj) in list_json(store, "k8s/batch/v1/cronjobs/") {
        if has_deletion_timestamp(&cj) {
            continue;
        }
        let suspend = cj
            .get("spec")
            .and_then(|s| s.get("suspend"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if suspend {
            continue;
        }
        if let (Some(ns), Some(name)) = (
            cj.get("metadata")
                .and_then(|m| m.get("namespace"))
                .and_then(Value::as_str),
            cj.get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str),
        ) {
            reconcile_cronjob(store, registry, ns, name, ts, false);
        }
    }
}

fn reconcile_cronjob_active_list(store: &Store, ns: &str, name: &str) {
    let key = store_key("batch/v1", "cronjobs", Some(ns), name);
    let Some(mut cj) = get_json(store, &key) else {
        return;
    };
    let Some(cj_uid) = extract_uid(&cj) else {
        return;
    };
    let job_prefix = store_prefix("batch/v1", "jobs", Some(ns));
    let active_refs: Vec<Value> = list_json(store, &job_prefix)
        .into_iter()
        .filter(|(_, j)| {
            is_owned_by(j, &cj_uid) && !has_deletion_timestamp(j) && !job_is_finished(j)
        })
        .filter_map(|(_, j)| {
            let jname = j.get("metadata")?.get("name")?.as_str()?;
            let juid = extract_uid(&j)?;
            Some(json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "name": jname,
                "namespace": ns,
                "uid": juid
            }))
        })
        .collect();
    if let Some(root) = cj.as_object_mut() {
        let st = root
            .entry("status".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(st_obj) = st.as_object_mut() {
            st_obj.insert("active".to_string(), Value::Array(active_refs));
        }
    }
    put_json(store, &key, &mut cj);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_hash_is_order_independent_for_objects() {
        let a = json!({ "b": 2, "a": 1, "nested": { "y": "hello", "x": true } });
        let b = json!({ "nested": { "x": true, "y": "hello" }, "a": 1, "b": 2 });
        assert_eq!(deterministic_hash(&a), deterministic_hash(&b));
        let c = json!({ "a": 1, "b": 3 });
        assert_ne!(deterministic_hash(&a), deterministic_hash(&c));
    }

    #[test]
    fn proportional_scaling_rounds_shares_like_kubernetes() {
        let mut owned_rs = vec![
            (
                "rs-old".to_string(),
                json!({ "metadata": { "name": "rs-old" }, "spec": { "replicas": 8 } }),
            ),
            (
                "rs-new".to_string(),
                json!({ "metadata": { "name": "rs-new" }, "spec": { "replicas": 5 } }),
            ),
        ];
        apply_proportional_scaling(&mut owned_rs, &[0, 1], 33);
        assert_eq!(owned_rs[0].1["spec"]["replicas"], json!(20));
        assert_eq!(owned_rs[1].1["spec"]["replicas"], json!(13));
    }

    #[test]
    fn statefulset_recreates_failed_pod_preserves_conditions_and_honors_canary_partition() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let reg = EndpointRegistry::new();
        let ns = "sts-test";
        let ts = "2026-12-24T12:00:00Z";
        let sts_key = store_key("apps/v1", "statefulsets", Some(ns), "ss");
        let mut sts = json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": { "name": "ss", "namespace": ns, "uid": "sts-u1", "generation": 1 },
            "spec": {
                "replicas": 2,
                "serviceName": "svc",
                "podManagementPolicy": "Parallel",
                "selector": { "matchLabels": { "app": "ss" } },
                "template": {
                    "metadata": { "labels": { "app": "ss" } },
                    "spec": { "containers": [{ "name": "web", "image": "img:v1" }] }
                }
            }
        });
        put_json(&store, &sts_key, &mut sts);
        reconcile_statefulset(&store, &reg, ns, "ss", ts);

        // Mark both pods ready, then add a custom status condition and update template with partition=1.
        for ord in 0..2 {
            let pkey = store_key("v1", "pods", Some(ns), &format!("ss-{ord}"));
            let mut pod = get_json(&store, &pkey).unwrap();
            pod["status"] = json!({
                "phase": "Running",
                "conditions": [{ "type": "Ready", "status": "True" }]
            });
            put_json(&store, &pkey, &mut pod);
        }
        reconcile_statefulset(&store, &reg, ns, "ss", ts);

        let mut sts = get_json(&store, &sts_key).unwrap();
        sts["status"]["conditions"] = json!([{ "type": "CustomCond", "status": "True" }]);
        sts["spec"]["updateStrategy"] = json!({
            "type": "RollingUpdate",
            "rollingUpdate": { "partition": 1 }
        });
        sts["spec"]["template"]["spec"]["containers"][0]["image"] = json!("img:v2");
        put_json(&store, &sts_key, &mut sts);
        reconcile_statefulset(&store, &reg, ns, "ss", ts);

        // Status conditions are preserved and ss-1 is updated while ss-0 stays on v1.
        let sts_after = get_json(&store, &sts_key).unwrap();
        assert_eq!(
            sts_after["status"]["conditions"][0]["type"],
            json!("CustomCond")
        );
        let p0_key = store_key("v1", "pods", Some(ns), "ss-0");
        let p1_key = store_key("v1", "pods", Some(ns), "ss-1");
        assert_eq!(
            get_json(&store, &p0_key).unwrap()["spec"]["containers"][0]["image"],
            json!("img:v1")
        );
        assert_eq!(
            get_json(&store, &p1_key).unwrap()["spec"]["containers"][0]["image"],
            json!("img:v2")
        );

        // Evicting/failing ss-0 recreates it with a new UID and the currentRevision (v1) template.
        let mut p0 = get_json(&store, &p0_key).unwrap();
        let old_uid = p0["metadata"]["uid"].as_str().unwrap().to_string();
        p0["status"] = json!({ "phase": "Failed", "reason": "Evicted" });
        put_json(&store, &p0_key, &mut p0);
        reconcile_statefulset(&store, &reg, ns, "ss", ts);

        let p0_new = get_json(&store, &p0_key).unwrap();
        assert_ne!(p0_new["metadata"]["uid"].as_str().unwrap(), old_uid);
        assert_eq!(p0_new["spec"]["containers"][0]["image"], json!("img:v1"));
    }

    #[test]
    fn job_pod_failure_policy_handles_ignore_on_disruption_and_fail_index() {
        let job = json!({
            "spec": {
                "podFailurePolicy": {
                    "rules": [
                        {
                            "action": "Ignore",
                            "onPodConditions": [{ "type": "DisruptionTarget" }]
                        },
                        {
                            "action": "FailIndex",
                            "onExitCodes": {
                                "containerName": "main",
                                "operator": "In",
                                "values": [42]
                            }
                        }
                    ]
                }
            }
        });
        let disrupted_pod = json!({
            "status": {
                "phase": "Failed",
                "conditions": [{ "type": "DisruptionTarget", "status": "True" }],
                "containerStatuses": [{ "name": "main", "state": { "terminated": { "exitCode": 42 } } }]
            }
        });
        // First matching rule (Ignore) wins over later FailIndex rule.
        assert_eq!(
            evaluate_pod_failure_policy(&job, &disrupted_pod),
            Some("Ignore")
        );

        let exit42_pod = json!({
            "status": {
                "phase": "Failed",
                "containerStatuses": [{ "name": "main", "state": { "terminated": { "exitCode": 42 } } }]
            }
        });
        assert_eq!(
            evaluate_pod_failure_policy(&job, &exit42_pod),
            Some("FailIndex")
        );

        let other_container_pod = json!({
            "status": {
                "phase": "Failed",
                "containerStatuses": [{ "name": "sidecar", "state": { "terminated": { "exitCode": 42 } } }]
            }
        });
        assert_eq!(
            evaluate_pod_failure_policy(&job, &other_container_pod),
            None
        );
    }

    #[test]
    fn cron_schedule_validation() {
        assert!(is_valid_cron_schedule("*/5 * * * *"));
        assert!(is_valid_cron_schedule("0 12 * * 1-5"));
        assert!(is_valid_cron_schedule("@hourly"));
        assert!(is_valid_cron_schedule("@every 5m"));
        assert!(is_valid_cron_schedule("*/1 * * * ?"));
        assert!(is_valid_cron_schedule("TZ=UTC 0 9 * JAN MON-FRI"));
        assert!(!is_valid_cron_schedule(""));
        assert!(!is_valid_cron_schedule("* * *"));
        assert!(!is_valid_cron_schedule("bad cron expr here now"));
    }

    #[test]
    fn scale_object_formats_selector_and_validates_replicas() {
        let dep = json!({
            "metadata": { "name": "web", "namespace": "default", "uid": "u1", "resourceVersion": "7" },
            "spec": { "replicas": 3, "selector": { "matchLabels": { "tier": "fe", "app": "web" } } },
            "status": { "replicas": 3 }
        });
        let sc = build_scale_object(&dep, "deployments");
        assert_eq!(sc["apiVersion"], "autoscaling/v1");
        assert_eq!(sc["kind"], "Scale");
        assert_eq!(sc["spec"]["replicas"], 3);
        assert_eq!(sc["status"]["replicas"], 3);
        assert_eq!(sc["status"]["selector"], "app=web,tier=fe");

        assert_eq!(
            extract_scale_replicas(&json!({ "spec": { "replicas": 5 } })).unwrap(),
            5
        );
        assert!(extract_scale_replicas(&json!({ "spec": { "replicas": -1 } })).is_err());
    }

    #[test]
    fn index_range_parsing_and_formatting() {
        let parsed = parse_index_ranges("0,2-4,6", 6);
        assert_eq!(parsed, BTreeSet::from([0, 2, 3, 4]));
        assert_eq!(format_index_ranges(&parsed), "0,2-4");
        assert_eq!(format_index_ranges(&BTreeSet::from([0, 1, 2])), "0-2");
        assert_eq!(format_index_ranges(&BTreeSet::new()), "");
    }

    #[test]
    fn indexed_job_controller_spawns_indexed_pods_and_satisfies_success_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store =
            Store::open(dir.path(), tachyk_store::StoreConfig::default()).expect("open store");
        let registry = EndpointRegistry::new();
        let ts = "2026-12-23T22:00:00Z";
        let job_key = store_key("batch/v1", "jobs", Some("default"), "sp-job");
        let mut job = json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": "sp-job",
                "namespace": "default",
                "uid": "job-uid-123",
                "generation": 1
            },
            "spec": {
                "completionMode": "Indexed",
                "completions": 3,
                "parallelism": 3,
                "successPolicy": {
                    "rules": [
                        {
                            "succeededIndexes": "0-1",
                            "succeededCount": 2
                        }
                    ]
                },
                "template": {
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [
                            { "name": "worker", "image": "busybox:1.36" }
                        ]
                    }
                }
            }
        });
        put_json(&store, &job_key, &mut job);

        reconcile_job(&store, &registry, "default", "sp-job", ts);

        // Verify selector/labels populated and 3 indexed pods created.
        let updated_job = get_json(&store, &job_key).expect("job exists");
        assert_eq!(
            updated_job["spec"]["selector"]["matchLabels"]["batch.kubernetes.io/controller-uid"],
            "job-uid-123"
        );
        assert_eq!(updated_job["status"]["active"], 3);
        assert_eq!(updated_job["status"]["completedIndexes"], "");

        let pods = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(pods.len(), 3);
        for (_pk, pod) in &pods {
            let idx = pod["metadata"]["annotations"]["batch.kubernetes.io/job-completion-index"]
                .as_str()
                .expect("index annotation");
            assert_eq!(
                pod["metadata"]["labels"]["batch.kubernetes.io/job-completion-index"],
                idx
            );
            assert_eq!(pod["spec"]["hostname"], format!("sp-job-{idx}"));
            let env = pod["spec"]["containers"][0]["env"].as_array().expect("env");
            assert!(
                env.iter()
                    .any(|e| e["name"] == "JOB_COMPLETION_INDEX" && e["value"] == idx)
            );
        }

        // Mark index 0 and index 1 pods as Succeeded; leave index 2 Running.
        for (pk, mut pod) in pods {
            let idx = pod_completion_index(&pod).unwrap();
            let phase = if idx <= 1 { "Succeeded" } else { "Running" };
            pod.as_object_mut()
                .unwrap()
                .insert("status".to_string(), json!({ "phase": phase }));
            put_json(&store, &pk, &mut pod);
        }

        reconcile_job(
            &store,
            &registry,
            "default",
            "sp-job",
            "2026-12-23T22:00:05Z",
        );

        let finished = get_json(&store, &job_key).expect("job exists");
        assert_eq!(finished["status"]["succeeded"], 2);
        assert_eq!(finished["status"]["active"], 0);
        assert_eq!(finished["status"]["completedIndexes"], "0-1");
        assert!(finished["status"]["completionTime"].is_string());
        let conds = finished["status"]["conditions"]
            .as_array()
            .expect("conditions");
        assert!(conds.iter().any(|c| {
            c["type"] == "SuccessCriteriaMet"
                && c["status"] == "True"
                && c["reason"] == "SuccessPolicy"
        }));
        assert!(conds.iter().any(|c| {
            c["type"] == "Complete" && c["status"] == "True" && c["reason"] == "SuccessPolicy"
        }));
    }

    #[test]
    fn cleanup_removes_pods_left_in_deleted_namespaces() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ts = "2026-12-29T21:00:00Z";
        let mut ns = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "live" },
            "status": { "phase": "Active" }
        });
        put_json(&store, "k8s/v1/namespaces/_cluster/live", &mut ns);
        for (namespace, name, finalizers) in [
            ("live", "keep", vec![]),
            ("deleted", "orphan", vec![]),
            ("deleted", "finalized", vec!["example.com/hold"]),
        ] {
            let mut pod = json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": name,
                    "namespace": namespace,
                    "finalizers": finalizers
                },
                "spec": { "containers": [{ "name": "app", "image": "nginx:latest" }] },
                "status": { "phase": "Pending" }
            });
            put_json(
                &store,
                &store_key("v1", "pods", Some(namespace), name),
                &mut pod,
            );
        }
        store
            .put(b"pods/deleted/orphan".to_vec(), b"native".to_vec())
            .unwrap();

        cleanup_pods_in_deleted_namespaces(&store, &registry, ts);

        assert!(get_json(&store, "k8s/v1/pods/live/keep").is_some());
        assert!(get_json(&store, "k8s/v1/pods/deleted/orphan").is_none());
        assert!(store.get(b"pods/deleted/orphan").is_none());
        assert!(get_json(&store, "k8s/v1/pods/deleted/finalized").is_some());
    }

    #[test]
    fn indexed_job_with_success_policy_succeeds_when_all_indexes_succeed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store =
            Store::open(dir.path(), tachyk_store::StoreConfig::default()).expect("open store");
        let registry = EndpointRegistry::new();
        let ts = "2026-12-23T22:10:00Z";
        let job_key = store_key("batch/v1", "jobs", Some("default"), "all-idx-job");
        let mut job = json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": "all-idx-job",
                "namespace": "default",
                "uid": "job-uid-456",
                "generation": 1
            },
            "spec": {
                "completionMode": "Indexed",
                "completions": 2,
                "parallelism": 2,
                "successPolicy": {
                    "rules": [
                        {
                            "succeededIndexes": "0-1"
                        }
                    ]
                },
                "template": {
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [
                            { "name": "worker", "image": "busybox:1.36" }
                        ]
                    }
                }
            }
        });
        put_json(&store, &job_key, &mut job);
        reconcile_job(&store, &registry, "default", "all-idx-job", ts);

        let pods = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(pods.len(), 2);
        for (pk, mut pod) in pods {
            pod.as_object_mut()
                .unwrap()
                .insert("status".to_string(), json!({ "phase": "Succeeded" }));
            put_json(&store, &pk, &mut pod);
        }

        reconcile_job(
            &store,
            &registry,
            "default",
            "all-idx-job",
            "2026-12-23T22:10:04Z",
        );

        let finished = get_json(&store, &job_key).expect("job exists");
        assert_eq!(finished["status"]["succeeded"], 2);
        assert_eq!(finished["status"]["active"], 0);
        assert_eq!(finished["status"]["completedIndexes"], "0-1");
        assert!(finished["status"]["completionTime"].is_string());
        let conds = finished["status"]["conditions"]
            .as_array()
            .expect("conditions");
        assert!(conds.iter().any(|c| {
            c["type"] == "SuccessCriteriaMet"
                && c["status"] == "True"
                && c["reason"] == "SuccessPolicy"
        }));
        assert!(conds.iter().any(|c| {
            c["type"] == "Complete" && c["status"] == "True" && c["reason"] == "SuccessPolicy"
        }));
    }
    #[test]
    fn controllers_skip_reconciliation_for_terminating_or_deleted_namespace() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ts = "2026-12-23T23:00:00Z";

        // Seed default (Active) and test-ns (Terminating).
        let mut default_ns = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "default" },
            "status": { "phase": "Active" }
        });
        put_json(
            &store,
            "k8s/v1/namespaces/_cluster/default",
            &mut default_ns,
        );
        let mut term_ns = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "term-ns",
                "deletionTimestamp": ts
            },
            "status": { "phase": "Terminating" }
        });
        put_json(&store, "k8s/v1/namespaces/_cluster/term-ns", &mut term_ns);

        let mut dep = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "marker", "namespace": "term-ns", "uid": "dep-uid-term" },
            "spec": {
                "replicas": 2,
                "selector": { "matchLabels": { "app": "marker" } },
                "template": {
                    "metadata": { "labels": { "app": "marker" } },
                    "spec": { "containers": [{ "name": "nginx", "image": "nginx:latest" }] }
                }
            }
        });
        put_json(
            &store,
            &store_key("apps/v1", "deployments", Some("term-ns"), "marker"),
            &mut dep,
        );

        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "deployments",
            "term-ns",
            "marker",
            ts,
        );
        assert!(
            list_json(
                &store,
                &store_prefix("apps/v1", "replicasets", Some("term-ns"))
            )
            .is_empty(),
            "terminating namespace must not reconcile Deployment into ReplicaSets"
        );
        assert!(
            list_json(&store, &store_prefix("v1", "pods", Some("term-ns"))).is_empty(),
            "terminating namespace must not spawn pods"
        );

        // Now delete term-ns completely; reconciliation for a missing namespace must also be a no-op.
        let _ = store.delete(b"k8s/v1/namespaces/_cluster/term-ns");
        let mut rs = json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": { "name": "marker-rs", "namespace": "term-ns", "uid": "rs-uid-term" },
            "spec": {
                "replicas": 1,
                "selector": { "matchLabels": { "app": "marker" } },
                "template": {
                    "metadata": { "labels": { "app": "marker" } },
                    "spec": { "containers": [{ "name": "nginx", "image": "nginx:latest" }] }
                }
            }
        });
        put_json(
            &store,
            &store_key("apps/v1", "replicasets", Some("term-ns"), "marker-rs"),
            &mut rs,
        );
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "replicasets",
            "term-ns",
            "marker-rs",
            ts,
        );
        assert!(
            list_json(&store, &store_prefix("v1", "pods", Some("term-ns"))).is_empty(),
            "deleted namespace must not spawn pods"
        );
    }

    #[test]
    fn replicaset_scale_down_deletes_bridged_native_pods() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ts = "2026-12-23T23:00:00Z";

        let rs_key = store_key("apps/v1", "replicasets", Some("default"), "web-rs");
        let mut rs = json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": { "name": "web-rs", "namespace": "default", "uid": "rs-scale-uid" },
            "spec": {
                "replicas": 2,
                "selector": { "matchLabels": { "app": "web" } },
                "template": {
                    "metadata": { "labels": { "app": "web" } },
                    "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
                }
            }
        });
        put_json(&store, &rs_key, &mut rs);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "replicasets",
            "default",
            "web-rs",
            ts,
        );

        let pods = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(pods.len(), 2);
        // Simulate bridged native pods in store.
        for (_, pod) in &pods {
            let pname = pod["metadata"]["name"].as_str().unwrap();
            store
                .put(
                    format!("pods/default/{pname}").into_bytes(),
                    b"native".to_vec(),
                )
                .unwrap();
        }
        assert_eq!(store.list_prefix(b"pods/default/").len(), 2);

        // Scale down to 0.
        let mut rs0 = get_json(&store, &rs_key).unwrap();
        rs0["spec"]["replicas"] = json!(0);
        put_json(&store, &rs_key, &mut rs0);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "replicasets",
            "default",
            "web-rs",
            ts,
        );

        assert!(list_json(&store, &store_prefix("v1", "pods", Some("default"))).is_empty());
        assert!(
            store.list_prefix(b"pods/default/").is_empty(),
            "scale-down must delete bridged native pod entries"
        );
    }

    #[test]
    fn mutated_deployment_with_huge_replicas_caps_pod_creation_and_counts_pending() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ts = "2026-12-24T00:00:00Z";

        let dep_key = store_key(
            "apps/v1",
            "deployments",
            Some("default"),
            "marker-deployment",
        );
        let mut dep = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "marker-deployment",
                "namespace": "default",
                "uid": "dep-uid-marker",
                "generation": 1
            },
            "spec": {
                "replicas": 1337,
                "selector": { "matchLabels": { "app": "marker" } },
                "template": {
                    "metadata": { "labels": { "app": "marker" } },
                    "spec": { "containers": [{ "name": "nginx", "image": "nginx:latest" }] }
                }
            }
        });
        put_json(&store, &dep_key, &mut dep);

        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "deployments",
            "default",
            "marker-deployment",
            ts,
        );

        let pods_after_first = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(pods_after_first.len(), 128);
        // Re-reconciling while all pods are still Pending must not spawn any additional pods.
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "deployments",
            "default",
            "marker-deployment",
            ts,
        );
        let pods_after_second = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(pods_after_second.len(), 128);

        // Spec replicas on the Deployment remains 1337 as mutated.
        let stored_dep = get_json(&store, &dep_key).unwrap();
        assert_eq!(stored_dep["spec"]["replicas"], json!(1337));
    }

    #[test]
    fn replication_controller_preserves_noncontroller_owner_on_selector_mismatch() {
        let dir = std::env::temp_dir().join(format!("tachyk-rc-owner-{}", next_ctrl_uid("t")));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ts = "2026-12-29T17:00:00Z";
        let stay_ref = json!({
            "apiVersion": "v1", "kind": "ReplicationController",
            "name": "stay", "uid": "stay-uid", "blockOwnerDeletion": true
        });
        let delete_ref = json!({
            "apiVersion": "v1", "kind": "ReplicationController",
            "name": "delete", "uid": "delete-uid", "controller": true, "blockOwnerDeletion": true
        });
        let pod_key = "k8s/v1/pods/default/shared-pod";
        let mut pod = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {
                "name": "shared-pod", "namespace": "default", "uid": "pod-shared",
                "labels": { "name": "delete" },
                "ownerReferences": [delete_ref.clone(), stay_ref.clone()]
            },
            "spec": { "containers": [{ "name": "c", "image": "busybox" }] },
            "status": { "phase": "Running" }
        });
        put_json(&store, pod_key, &mut pod);
        for name in ["stay", "delete"] {
            let mut rc = json!({
                "apiVersion": "v1", "kind": "ReplicationController",
                "metadata": { "name": name, "namespace": "default", "uid": format!("{name}-uid") },
                "spec": {
                    "replicas": if name == "stay" { 0 } else { 1 },
                    "selector": { "name": name },
                    "template": {
                        "metadata": { "labels": { "name": name } },
                        "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
                    }
                }
            });
            put_json(
                &store,
                &store_key("v1", "replicationcontrollers", Some("default"), name),
                &mut rc,
            );
        }
        let reconcile = |name: &str| {
            reconcile_workload(
                &store,
                &registry,
                "v1",
                "replicationcontrollers",
                "default",
                name,
                ts,
            );
        };
        reconcile("stay");
        let shared = get_json(&store, pod_key).unwrap();
        assert_eq!(
            shared["metadata"]["ownerReferences"],
            json!([delete_ref, stay_ref.clone()])
        );

        let mut surviving = shared;
        surviving["metadata"]["ownerReferences"] = json!([stay_ref.clone()]);
        put_json(&store, pod_key, &mut surviving);
        reconcile("stay");
        let preserved = get_json(&store, pod_key).expect("non-controller owner preserves pod");
        assert_eq!(preserved["metadata"]["ownerReferences"], json!([stay_ref]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicaset_adopts_matching_unowned_pod_and_releases_relabeled_pod() {
        let dir = std::env::temp_dir().join(format!("tachyk-rs-adopt-{}", next_ctrl_uid("t")));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ts = "2026-12-24T00:00:00Z";

        // Pre-existing unowned pod matching app=web
        let mut orphan = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "orphan-pod", "namespace": "default", "uid": "pod-orphan-1", "labels": { "app": "web" } },
            "spec": { "containers": [{ "name": "c", "image": "busybox" }] },
            "status": { "phase": "Running" }
        });
        put_json(&store, "k8s/v1/pods/default/orphan-pod", &mut orphan);

        let mut rs = json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": { "name": "web-rs", "namespace": "default", "uid": "rs-uid-1", "generation": 1 },
            "spec": {
                "replicas": 1,
                "selector": { "matchLabels": { "app": "web" } },
                "template": {
                    "metadata": { "labels": { "app": "web" } },
                    "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
                }
            }
        });
        put_json(&store, "k8s/apps/v1/replicasets/default/web-rs", &mut rs);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "replicasets",
            "default",
            "web-rs",
            ts,
        );

        // Orphan pod should be adopted, and total pods should stay 1
        let adopted = get_json(&store, "k8s/v1/pods/default/orphan-pod").unwrap();
        assert!(is_owned_by(&adopted, "rs-uid-1"));
        assert_eq!(list_json(&store, "k8s/v1/pods/default/").len(), 1);

        // Relabel pod so it no longer matches selector -> RS releases it and creates replacement
        let mut relabeled = adopted;
        relabeled["metadata"]["labels"]["app"] = json!("other");
        put_json(&store, "k8s/v1/pods/default/orphan-pod", &mut relabeled);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "replicasets",
            "default",
            "web-rs",
            ts,
        );

        let released = get_json(&store, "k8s/v1/pods/default/orphan-pod").unwrap();
        assert!(!is_owned_by(&released, "rs-uid-1"));
        assert_eq!(list_json(&store, "k8s/v1/pods/default/").len(), 2);
    }

    #[test]
    fn deployment_adopts_orphan_rs_and_preserves_high_revision_and_rollover_availability() {
        let dir = std::env::temp_dir().join(format!("tachyk-dep-roll-{}", next_ctrl_uid("t")));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, tachyk_store::StoreConfig::default()).unwrap();
        let reg = EndpointRegistry::new();
        let ns = "default";
        let ts = "2026-12-24T00:00:00Z";

        // Pre-existing unowned ReplicaSet with high revision annotation (like k8s e2e RollingUpdateDeployment).
        let rs_key = store_key("apps/v1", "replicasets", Some(ns), "orphan-rs");
        let mut orphan_rs = json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": {
                "name": "orphan-rs",
                "namespace": ns,
                "uid": "rs-orphan-1",
                "labels": { "app": "web", "pod-template-hash": "oldhash" },
                "annotations": { "deployment.kubernetes.io/revision": "3546343826724305832" }
            },
            "spec": {
                "replicas": 2,
                "selector": { "matchLabels": { "app": "web", "pod-template-hash": "oldhash" } },
                "template": {
                    "metadata": { "labels": { "app": "web", "pod-template-hash": "oldhash" } },
                    "spec": { "containers": [{ "name": "c", "image": "img:v1" }] }
                }
            },
            "status": { "replicas": 2, "readyReplicas": 2, "availableReplicas": 2 }
        });
        put_json(&store, &rs_key, &mut orphan_rs);

        // Create Deployment with new image and maxUnavailable=0, maxSurge=1.
        let dep_key = store_key("apps/v1", "deployments", Some(ns), "web");
        let mut dep = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "web", "namespace": ns, "uid": "dep-uid-1", "generation": 1 },
            "spec": {
                "replicas": 2,
                "strategy": {
                    "type": "RollingUpdate",
                    "rollingUpdate": { "maxUnavailable": 0, "maxSurge": 1 }
                },
                "selector": { "matchLabels": { "app": "web" } },
                "template": {
                    "metadata": { "labels": { "app": "web" } },
                    "spec": { "containers": [{ "name": "c", "image": "img:v2" }] }
                }
            }
        });
        put_json(&store, &dep_key, &mut dep);
        reconcile_deployment(&store, &reg, ns, "web", ts);

        let dep_after = get_json(&store, &dep_key).unwrap();
        assert_eq!(
            dep_after["metadata"]["annotations"]["deployment.kubernetes.io/revision"],
            "3546343826724305833"
        );
        // Orphan RS must be adopted AND respect maxUnavailable=0 (never dropped to 0 while rollout is in progress).
        let adopted_old = get_json(&store, &rs_key).unwrap();
        assert!(is_owned_by(&adopted_old, "dep-uid-1"));
        assert_eq!(adopted_old["spec"]["replicas"], 1);

        // Proportional scaling: scale Deployment from 2 -> 6 while both RSes are active (old=1, new=1).
        let mut dep_scale = dep_after;
        dep_scale["spec"]["replicas"] = json!(6);
        put_json(&store, &dep_key, &mut dep_scale);
        reconcile_deployment(&store, &reg, ns, "web", ts);

        let old_scaled = get_json(&store, &rs_key).unwrap();
        assert!(
            old_scaled["spec"]["replicas"].as_i64().unwrap() > 1,
            "expected old RS to scale up proportionally, got {}",
            old_scaled["spec"]["replicas"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn statefulset_rolling_update_tracks_revisions_in_reverse_ordinal_and_honors_partition() {
        let dir = std::env::temp_dir().join(format!("tachyk-sts-roll-{}", next_ctrl_uid("t")));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, tachyk_store::StoreConfig::default()).unwrap();
        let reg = EndpointRegistry::new();
        let ns = "default";
        let ts = "2026-12-24T00:00:00Z";
        let key = store_key("apps/v1", "statefulsets", Some(ns), "ss");
        let mut sts = json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": { "name": "ss", "namespace": ns, "uid": "sts-uid-1", "generation": 1 },
            "spec": {
                "serviceName": "svc",
                "replicas": 3,
                "selector": { "matchLabels": { "app": "ss" } },
                "template": {
                    "metadata": { "labels": { "app": "ss" } },
                    "spec": { "containers": [{ "name": "c", "image": "img:v1" }] }
                }
            }
        });
        put_json(&store, &key, &mut sts);
        reconcile_statefulset(&store, &reg, ns, "ss", ts);

        // Mark all 3 pods Ready so initial revision settles.
        for ord in 0..3 {
            let pk = store_key("v1", "pods", Some(ns), &format!("ss-{ord}"));
            let mut p = get_json(&store, &pk).unwrap();
            p["status"] = json!({
                "phase": "Running",
                "conditions": [{ "type": "Ready", "status": "True" }]
            });
            put_json(&store, &pk, &mut p);
        }
        reconcile_statefulset(&store, &reg, ns, "ss", ts);
        let s1 = get_json(&store, &key).unwrap();
        let rev1 = s1["status"]["currentRevision"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(s1["status"]["updateRevision"], rev1);
        assert_eq!(s1["status"]["currentReplicas"], 3);

        // Update template to v2 with partition=1 -> should update ss-2 first, keeping currentRevision == rev1 != updateRevision.
        let mut s_upd = s1;
        s_upd["metadata"]["generation"] = json!(2);
        s_upd["spec"]["updateStrategy"] = json!({
            "type": "RollingUpdate",
            "rollingUpdate": { "partition": 1 }
        });
        s_upd["spec"]["template"]["spec"]["containers"][0]["image"] = json!("img:v2");
        put_json(&store, &key, &mut s_upd);
        reconcile_statefulset(&store, &reg, ns, "ss", ts);

        let s2 = get_json(&store, &key).unwrap();
        let rev2 = s2["status"]["updateRevision"].as_str().unwrap().to_string();
        assert_ne!(rev1, rev2);
        assert_eq!(s2["status"]["currentRevision"], rev1);
        assert_eq!(s2["status"]["updatedReplicas"], 1);
        assert_eq!(s2["status"]["currentReplicas"], 2);
        assert_eq!(
            get_json(&store, &store_key("v1", "pods", Some(ns), "ss-2")).unwrap()["spec"]["containers"]
                [0]["image"],
            "img:v2"
        );
        assert_eq!(
            get_json(&store, &store_key("v1", "pods", Some(ns), "ss-1")).unwrap()["spec"]["containers"]
                [0]["image"],
            "img:v1"
        );

        // Mark ss-2 Ready -> next reconcile updates ss-1, leaves ss-0 untouched due to partition=1.
        let pk2 = store_key("v1", "pods", Some(ns), "ss-2");
        let mut p2 = get_json(&store, &pk2).unwrap();
        p2["status"] =
            json!({ "phase": "Running", "conditions": [{ "type": "Ready", "status": "True" }] });
        put_json(&store, &pk2, &mut p2);
        reconcile_statefulset(&store, &reg, ns, "ss", ts);

        assert_eq!(
            get_json(&store, &store_key("v1", "pods", Some(ns), "ss-1")).unwrap()["spec"]["containers"]
                [0]["image"],
            "img:v2"
        );
        assert_eq!(
            get_json(&store, &store_key("v1", "pods", Some(ns), "ss-0")).unwrap()["spec"]["containers"]
                [0]["image"],
            "img:v1"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deployment_defaults_pause_and_statefulset_daemonset_defaults() {
        let dir = std::env::temp_dir().join(format!("tachyk-dep-pause-{}", next_ctrl_uid("t")));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ts = "2026-12-24T00:00:00Z";

        let mut dep = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "api", "namespace": "default", "uid": "dep-1", "generation": 1 },
            "spec": {
                "selector": { "matchLabels": { "app": "api" } },
                "template": {
                    "metadata": { "labels": { "app": "api" } },
                    "spec": { "containers": [{ "name": "c", "image": "v1" }] }
                }
            }
        });
        put_json(&store, "k8s/apps/v1/deployments/default/api", &mut dep);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "deployments",
            "default",
            "api",
            ts,
        );

        let after = get_json(&store, "k8s/apps/v1/deployments/default/api").unwrap();
        assert_eq!(after["spec"]["replicas"], 1);
        assert_eq!(after["spec"]["strategy"]["type"], "RollingUpdate");
        assert_eq!(
            after["spec"]["strategy"]["rollingUpdate"]["maxSurge"],
            "25%"
        );
        assert_eq!(
            after["metadata"]["annotations"]["deployment.kubernetes.io/revision"],
            "1"
        );

        // Pause deployment and change image -> should NOT create revision 2
        let mut paused = after;
        paused["spec"]["paused"] = json!(true);
        paused["spec"]["template"]["spec"]["containers"][0]["image"] = json!("v2");
        put_json(&store, "k8s/apps/v1/deployments/default/api", &mut paused);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "deployments",
            "default",
            "api",
            ts,
        );
        let paused_after = get_json(&store, "k8s/apps/v1/deployments/default/api").unwrap();
        assert_eq!(
            paused_after["metadata"]["annotations"]["deployment.kubernetes.io/revision"],
            "1"
        );
        assert_eq!(
            paused_after["status"]["conditions"][1]["reason"],
            "DeploymentPaused"
        );

        // StatefulSet defaults prevent nil pointer fields
        let mut sts = json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": { "name": "db", "namespace": "default", "uid": "sts-1", "generation": 1 },
            "spec": {
                "serviceName": "db",
                "selector": { "matchLabels": { "app": "db" } },
                "template": {
                    "metadata": { "labels": { "app": "db" } },
                    "spec": { "containers": [{ "name": "c", "image": "postgres" }] }
                }
            }
        });
        put_json(&store, "k8s/apps/v1/statefulsets/default/db", &mut sts);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "statefulsets",
            "default",
            "db",
            ts,
        );
        let sts_after = get_json(&store, "k8s/apps/v1/statefulsets/default/db").unwrap();
        assert_eq!(sts_after["spec"]["replicas"], 1);
        assert_eq!(
            sts_after["spec"]["updateStrategy"]["rollingUpdate"]["partition"],
            0
        );
    }

    #[test]
    fn job_backoff_limit_per_index_populates_failed_indexes_and_max_failed_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let reg = EndpointRegistry::new();
        let ns = "job-idx";
        let mut ns_obj = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": ns },
            "status": { "phase": "Active" }
        });
        put_json(
            &store,
            &store_key("v1", "namespaces", None, ns),
            &mut ns_obj,
        );

        let mut job = json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": { "name": "idx-job", "namespace": ns, "uid": "job-uid-1" },
            "spec": {
                "completionMode": "Indexed",
                "completions": 2,
                "parallelism": 2,
                "backoffLimitPerIndex": 0,
                "maxFailedIndexes": 0,
                "template": {
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [{ "name": "c", "image": "busybox" }]
                    }
                }
            }
        });
        put_json(
            &store,
            &store_key("batch/v1", "jobs", Some(ns), "idx-job"),
            &mut job,
        );
        reconcile_job(&store, &reg, ns, "idx-job", "2026-12-24T00:00:00Z");

        // Mark index 0 pod as Failed
        let pods = list_json(&store, &store_prefix("v1", "pods", Some(ns)));
        assert_eq!(pods.len(), 2);
        for (pkey, mut p) in pods {
            if pod_completion_index(&p) == Some(0) {
                p["status"] = json!({ "phase": "Failed" });
                put_json(&store, &pkey, &mut p);
            }
        }
        reconcile_job(&store, &reg, ns, "idx-job", "2026-12-24T00:00:01Z");
        let updated =
            get_json(&store, &store_key("batch/v1", "jobs", Some(ns), "idx-job")).unwrap();
        assert_eq!(updated["status"]["failedIndexes"], "0");
        assert_eq!(
            updated["status"]["conditions"][0]["reason"],
            "MaxFailedIndexesExceeded"
        );
    }
    #[test]
    fn deployment_rollover_keeps_old_rs_until_new_rs_ready_and_floors_max_unavailable() {
        assert_eq!(parse_int_or_percent(Some(&json!("25%")), 10, 25, true), 3);
        assert_eq!(parse_int_or_percent(Some(&json!("25%")), 10, 25, false), 2);

        let tmp = tempfile::TempDir::new().unwrap();
        let store = Store::open(tmp.path(), tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ns_obj = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "default" },
            "status": { "phase": "Active" }
        });
        store
            .put(
                b"k8s/v1/namespaces/default".to_vec(),
                serde_json::to_vec(&ns_obj).unwrap(),
            )
            .unwrap();
        store.put(b"nodes/node-1".to_vec(), b"{}".to_vec()).unwrap();

        let dep_v1 = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "rollover", "namespace": "default", "uid": "dep-1", "generation": 1 },
            "spec": {
                "replicas": 1,
                "selector": { "matchLabels": { "app": "rollover" } },
                "strategy": { "type": "RollingUpdate", "rollingUpdate": { "maxSurge": 1, "maxUnavailable": 0 } },
                "template": {
                    "metadata": { "labels": { "app": "rollover", "v": "1" } },
                    "spec": { "containers": [{ "name": "c", "image": "bad-image:v1" }] }
                }
            }
        });
        let dep_key = store_key("apps/v1", "deployments", Some("default"), "rollover");
        store
            .put(
                dep_key.as_bytes().to_vec(),
                serde_json::to_vec(&dep_v1).unwrap(),
            )
            .unwrap();
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "deployments",
            "default",
            "rollover",
            "2026-01-01T00:00:00Z",
        );

        // Update template to v2 while v1 pod is still unready (Pending/not Ready).
        let mut dep_v2 = get_json(&store, &dep_key).unwrap();
        dep_v2["metadata"]["generation"] = json!(2);
        dep_v2["spec"]["template"]["metadata"]["labels"]["v"] = json!("2");
        dep_v2["spec"]["template"]["spec"]["containers"][0]["image"] = json!("good-image:v2");
        store
            .put(
                dep_key.as_bytes().to_vec(),
                serde_json::to_vec(&dep_v2).unwrap(),
            )
            .unwrap();
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "deployments",
            "default",
            "rollover",
            "2026-01-01T00:00:01Z",
        );

        let rs_prefix = store_prefix("apps/v1", "replicasets", Some("default"));
        let rses = list_json(&store, &rs_prefix);
        assert_eq!(rses.len(), 2);
        for (_, rs) in &rses {
            assert_eq!(
                rs["spec"]["replicas"].as_i64(),
                Some(1),
                "both old and new RS must keep 1 replica during rollover with maxUnavailable=0"
            );
        }
    }

    #[test]
    fn replication_controller_materializes_100_pods_and_status_update_does_not_resurrect() {
        let dir = std::env::temp_dir().join(format!("tachyk-rc-100-{}", next_ctrl_uid("t")));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ts = "2026-12-24T00:00:00Z";

        let rc_key = store_key("v1", "replicationcontrollers", Some("default"), "rc-100");
        let mut rc = json!({
            "apiVersion": "v1",
            "kind": "ReplicationController",
            "metadata": { "name": "rc-100", "namespace": "default", "uid": "uid-rc-100", "generation": 1 },
            "spec": {
                "replicas": 100,
                "selector": { "app": "rc100" },
                "template": {
                    "metadata": { "labels": { "app": "rc100" } },
                    "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
                }
            }
        });
        put_json(&store, &rc_key, &mut rc);
        reconcile_workload(
            &store,
            &registry,
            "v1",
            "replicationcontrollers",
            "default",
            "rc-100",
            ts,
        );
        let updated = get_json(&store, &rc_key).unwrap();
        assert_eq!(updated["status"]["replicas"], json!(100));
        let pods = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(pods.len(), 100);

        // Deleting the object prevents put_existing_json from resurrecting it.
        let _ = store.delete(rc_key.as_bytes());
        let mut stale = updated;
        assert!(!put_existing_json(
            &store,
            &rc_key,
            "uid-rc-100",
            &mut stale
        ));
        assert!(get_json(&store, &rc_key).is_none());
    }

    #[test]
    fn controller_status_write_never_resurrects_concurrently_deleted_replicaset() {
        let dir = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(
            Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap(),
        );
        let mut resurrected = 0usize;
        for i in 0..500 {
            let name = format!("race-rs-{i}");
            let key = format!("k8s/apps/v1/replicasets/default/{name}");
            let uid = format!("uid-{name}");
            let mut rs = json!({
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "metadata": { "name": name, "namespace": "default", "uid": uid },
                "spec": { "replicas": 1 },
                "status": { "replicas": 1 }
            });
            put_json(&store, &key, &mut rs);
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let deleter = {
                let store = std::sync::Arc::clone(&store);
                let key = key.clone();
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let _ = store.delete(key.as_bytes());
                })
            };
            barrier.wait();
            let mut stale = rs.clone();
            stale["status"]["replicas"] = json!(0);
            let _ = put_existing_json(&store, &key, &uid, &mut stale);
            deleter.join().unwrap();
            // Whatever the interleaving, the delete is the last completed removal
            // unless the stale status write landed after it and recreated the key.
            if store.get(key.as_bytes()).is_some() {
                resurrected += 1;
            }
        }
        assert_eq!(
            resurrected, 0,
            "stale controller status writes resurrected deleted ReplicaSets"
        );
    }

    #[test]
    fn daemonset_creates_controller_revisions_rolls_out_and_rolls_back_without_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ts = "2026-12-28T12:00:00Z";

        // Two nodes: n1 untainted, n2 tainted with custom NoSchedule taint.
        for (nname, taints) in [
            ("n1", json!([])),
            (
                "n2",
                json!([{ "key": "dedicated", "value": "gpu", "effect": "NoSchedule" }]),
            ),
        ] {
            let mut node = json!({
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": { "name": nname, "labels": { "role": "worker" } },
                "spec": { "taints": taints },
                "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
            });
            put_json(&store, &format!("k8s/v1/nodes/_cluster/{nname}"), &mut node);
        }

        let ds_key = store_key("apps/v1", "daemonsets", Some("default"), "ds-test");
        let tpl_v1 = json!({
            "metadata": { "labels": { "app": "ds-test" } },
            "spec": { "containers": [{ "name": "c", "image": "app:v1" }] }
        });
        let mut ds = json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": { "name": "ds-test", "namespace": "default", "uid": "ds-uid-1", "generation": 1 },
            "spec": {
                "selector": { "matchLabels": { "app": "ds-test" } },
                "template": tpl_v1
            }
        });
        put_json(&store, &ds_key, &mut ds);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "daemonsets",
            "default",
            "ds-test",
            ts,
        );

        // Only n1 matches (n2 has untolerated taint); ControllerRevision rev=1 created.
        let ds_after = get_json(&store, &ds_key).unwrap();
        assert_eq!(ds_after["status"]["desiredNumberScheduled"], 1);
        assert_eq!(ds_after["status"]["updatedNumberScheduled"], 1);
        let revs1 = list_json(
            &store,
            &store_prefix("apps/v1", "controllerrevisions", Some("default")),
        );
        assert_eq!(revs1.len(), 1);
        assert_eq!(revs1[0].1["revision"], 1);
        assert_eq!(revs1[0].1["data"]["spec"]["template"]["$patch"], "replace");
        assert!(
            revs1[0].1["data"]["spec"]["template"]["metadata"]
                .as_object()
                .is_some_and(|m| !m.contains_key("creationTimestamp")),
            "Kubernetes 1.38 omits zero creationTimestamp via omitzero"
        );
        // Verify daemonset_revision_patch strips explicit null creationTimestamp too.
        let with_null_ts = json!({
            "metadata": { "creationTimestamp": null, "labels": { "daemonset-name": "daemon-set" } },
            "spec": {
                "containers": [{ "name": "app", "image": "httpd:2.4", "ports": [{ "containerPort": 9376 }] }]
            }
        });
        let patch_bytes = serde_json::to_string(&daemonset_revision_patch(&with_null_ts)).unwrap();
        assert_eq!(
            patch_bytes,
            r#"{"spec":{"template":{"$patch":"replace","metadata":{"labels":{"daemonset-name":"daemon-set"}},"spec":{"containers":[{"image":"httpd:2.4","name":"app","ports":[{"containerPort":9376}],"resources":{}}]}}}}"#
        );
        assert_eq!(
            revs1[0].1["data"]["spec"]["template"]["spec"]["containers"][0]["resources"],
            json!({})
        );
        let pods1 = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(pods1.len(), 1);
        let pod1_key = pods1[0].0.clone();
        let pod1_name = pods1[0].1["metadata"]["name"].as_str().unwrap().to_string();
        let rev1_hash = pods1[0].1["metadata"]["labels"]["controller-revision-hash"]
            .as_str()
            .unwrap()
            .to_string();

        // Status conditions written via /status must be preserved across reconciles.
        let mut ds_with_cond = get_json(&store, &ds_key).unwrap();
        ds_with_cond["status"]["conditions"] = json!([{
            "type": "StatusUpdate",
            "status": "True",
            "reason": "E2E",
            "message": "Set from e2e test"
        }]);
        put_json(&store, &ds_key, &mut ds_with_cond);

        // Simulate pod failure -> reconcile must delete Failed pod and recreate a fresh one with a new name.
        let mut failed_pod = pods1[0].1.clone();
        failed_pod["status"]["phase"] = json!("Failed");
        put_json(&store, &pod1_key, &mut failed_pod);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "daemonsets",
            "default",
            "ds-test",
            ts,
        );
        assert!(
            get_json(&store, &pod1_key).is_none(),
            "old Failed daemon pod must be deleted rather than reused"
        );
        let pods_retried = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(pods_retried.len(), 1);
        assert_ne!(pods_retried[0].1["metadata"]["name"], pod1_name);
        assert_ne!(pods_retried[0].1["status"]["phase"], "Failed");
        let ds_after_retry = get_json(&store, &ds_key).unwrap();
        assert_eq!(
            ds_after_retry["status"]["conditions"][0]["type"],
            "StatusUpdate"
        );
        assert_eq!(ds_after_retry["status"]["conditions"][0]["reason"], "E2E");

        // RollingUpdate to v2 -> creates rev=2 and replaces pod on n1.
        let mut ds_v2 = get_json(&store, &ds_key).unwrap();
        ds_v2["metadata"]["generation"] = json!(2);
        ds_v2["spec"]["template"]["spec"]["containers"][0]["image"] = json!("app:v2");
        put_json(&store, &ds_key, &mut ds_v2);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "daemonsets",
            "default",
            "ds-test",
            ts,
        );
        let revs2 = list_json(
            &store,
            &store_prefix("apps/v1", "controllerrevisions", Some("default")),
        );
        assert_eq!(revs2.len(), 2);
        let pods2 = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(pods2.len(), 1);
        let rev2_hash = pods2[0].1["metadata"]["labels"]["controller-revision-hash"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(rev2_hash, rev1_hash);
        let pod2_name = pods2[0].1["metadata"]["name"].as_str().unwrap().to_string();
        assert_ne!(pod2_name, pod1_name);

        // Rollback to v1 while a pod already has rev1_hash -> bumps rev1 to 3 and does NOT restart that pod.
        let mut ds_rb = get_json(&store, &ds_key).unwrap();
        ds_rb["metadata"]["generation"] = json!(3);
        ds_rb["spec"]["template"]["spec"]["containers"][0]["image"] = json!("app:v1");
        put_json(&store, &ds_key, &mut ds_rb);
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "daemonsets",
            "default",
            "ds-test",
            ts,
        );
        let pods_rb = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(
            pods_rb[0].1["metadata"]["labels"]["controller-revision-hash"],
            rev1_hash
        );
        let rb_pod_name = pods_rb[0].1["metadata"]["name"]
            .as_str()
            .unwrap()
            .to_string();
        // Reconciling again with same v1 template keeps exact same pod (no unnecessary restart).
        reconcile_workload(
            &store,
            &registry,
            "apps/v1",
            "daemonsets",
            "default",
            "ds-test",
            ts,
        );
        let pods_rb2 = list_json(&store, &store_prefix("v1", "pods", Some("default")));
        assert_eq!(pods_rb2[0].1["metadata"]["name"], rb_pod_name);
    }

    #[test]
    fn concurrent_daemonset_reconciles_do_not_duplicate_pods_on_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let registry = EndpointRegistry::new();
        let ts = "2026-12-29T12:00:00Z";

        for nname in ["n1", "n2", "n3"] {
            let mut node = json!({
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": { "name": nname },
                "spec": {},
                "status": { "conditions": [{ "type": "Ready", "status": "True" }] }
            });
            put_json(&store, &format!("k8s/v1/nodes/_cluster/{nname}"), &mut node);
        }

        let ds_key = store_key("apps/v1", "daemonsets", Some("default"), "ds-race");
        let mut ds = json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": { "name": "ds-race", "namespace": "default", "uid": "ds-uid-race", "generation": 1 },
            "spec": {
                "selector": { "matchLabels": { "app": "ds-race" } },
                "updateStrategy": { "type": "RollingUpdate", "rollingUpdate": { "maxUnavailable": 1 } },
                "template": {
                    "metadata": { "labels": { "app": "ds-race" } },
                    "spec": { "containers": [{ "name": "c", "image": "app:v1" }] }
                }
            }
        });
        put_json(&store, &ds_key, &mut ds);
        let reconcile = || {
            reconcile_workload(
                &store,
                &registry,
                "apps/v1",
                "daemonsets",
                "default",
                "ds-race",
                ts,
            );
        };
        let mark_ready = || {
            for (key, mut pod) in list_json(&store, &store_prefix("v1", "pods", Some("default"))) {
                pod["status"] = json!({
                    "phase": "Running",
                    "conditions": [{ "type": "Ready", "status": "True" }]
                });
                put_json(&store, &key, &mut pod);
            }
        };
        let pods_per_node = || {
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            for (_, pod) in list_json(&store, &store_prefix("v1", "pods", Some("default"))) {
                let node = pod["spec"]["nodeName"].as_str().unwrap_or("").to_string();
                *counts.entry(node).or_default() += 1;
            }
            counts
        };

        reconcile();
        mark_ready();
        assert_eq!(pods_per_node().len(), 3);

        for round in 0..40 {
            let mut updated = get_json(&store, &ds_key).unwrap();
            updated["spec"]["template"]["spec"]["containers"][0]["image"] =
                json!("foo:non-existent");
            put_json(&store, &ds_key, &mut updated);
            reconcile();

            let mut rolled_back = get_json(&store, &ds_key).unwrap();
            rolled_back["spec"]["template"]["spec"]["containers"][0]["image"] = json!("app:v1");
            put_json(&store, &ds_key, &mut rolled_back);

            // The rollback request and pod-status projection reconcile concurrently.
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(reconcile);
                }
            });

            let counts = pods_per_node();
            assert!(
                counts.values().all(|count| *count <= 1),
                "round {round}: duplicate DaemonSet pods on one node: {counts:?}"
            );
            let unavailable = list_json(&store, &store_prefix("v1", "pods", Some("default")))
                .iter()
                .filter(|(_, pod)| !pod_is_ready(pod))
                .count();
            assert!(
                unavailable <= 1,
                "round {round}: {unavailable} unavailable pods after rollback, maxUnavailable is 1"
            );

            reconcile();
            mark_ready();
        }
    }
}
