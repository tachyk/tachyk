//! Bridges Kubernetes HTTP-shim Pods (`k8s/v1/pods/<ns>/<name>`) with cluster
//! node scheduling and the native `tachyk-agent` binary store (`pods/<ns>/<name>`).

use crate::bootstrap::now_rfc3339;
use crate::policy_resources::{parse_cpu_millicores, parse_memory_bytes};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use tachyk_scheduler::{
    PODS_PREFIX, Pod, PodPhase, PodRuntimeSpec, RestartPolicy, now_ns, pod_key,
};
use tachyk_store::{Store, WatchEventKind};
use tokio::sync::oneshot;

fn is_node_ready_and_schedulable(node: &Value) -> bool {
    if node
        .get("spec")
        .and_then(|s| s.get("unschedulable"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return false;
    }
    node.get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some("Ready")
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

fn node_matches_selector(node: &Value, pod: &Value) -> bool {
    let Some(sel) = pod
        .get("spec")
        .and_then(|s| s.get("nodeSelector"))
        .and_then(Value::as_object)
    else {
        return true;
    };
    if sel.is_empty() {
        return true;
    }
    let Some(labels) = node
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    sel.iter().all(|(k, v)| labels.get(k) == Some(v))
}

fn select_ready_node_for_pod(store: &Store, pod: &Value) -> Option<String> {
    for entry in store.list_prefix(b"k8s/v1/nodes/_cluster/") {
        let Ok(node) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        if !is_node_ready_and_schedulable(&node) {
            continue;
        }
        if !node_matches_selector(&node, pod) {
            continue;
        }
        if let Some(name) = node
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            && !name.is_empty()
        {
            return Some(name.to_string());
        }
    }
    None
}

fn upsert_condition(conditions: &mut Vec<Value>, cond_type: &str, status: &str, ts: &str) {
    for c in conditions.iter_mut() {
        if c.get("type").and_then(Value::as_str) == Some(cond_type) {
            if let Some(m) = c.as_object_mut()
                && m.get("status").and_then(Value::as_str) != Some(status)
            {
                m.insert("status".to_string(), Value::String(status.to_string()));
                m.insert(
                    "lastTransitionTime".to_string(),
                    Value::String(ts.to_string()),
                );
            }
            return;
        }
    }
    conditions.push(json!({
        "type": cond_type,
        "status": status,
        "lastProbeTime": Value::Null,
        "lastTransitionTime": ts,
    }));
}

fn project_k8s_pod_to_native(store: &Store, ns: &str, name: &str, pod: &Value, node_name: &str) {
    let nkey = pod_key(ns, name);
    if let Some(existing) = store.get(nkey.as_bytes())
        && let Ok(ex_pod) = Pod::decode(&existing.value)
        && ex_pod.node_name.as_deref() == Some(node_name)
        && ex_pod.phase != PodPhase::Pending
    {
        return;
    }

    let mut labels = BTreeMap::new();
    if let Some(lbls) = pod
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
    {
        for (k, v) in lbls {
            if let Some(s) = v.as_str() {
                labels.insert(k.clone(), s.to_string());
            }
        }
    }

    let mut node_selector = BTreeMap::new();
    if let Some(sel) = pod
        .get("spec")
        .and_then(|s| s.get("nodeSelector"))
        .and_then(Value::as_object)
    {
        for (k, v) in sel {
            if let Some(s) = v.as_str() {
                node_selector.insert(k.clone(), s.to_string());
            }
        }
    }

    let restart_policy = match pod
        .get("spec")
        .and_then(|s| s.get("restartPolicy"))
        .and_then(Value::as_str)
    {
        Some("Always") => RestartPolicy::Always,
        Some("OnFailure") => RestartPolicy::OnFailure,
        _ => RestartPolicy::Never,
    };

    let mut command = Vec::new();
    let mut args = Vec::new();
    let mut env = BTreeMap::new();
    let mut cpu_millis = 0u64;
    let mut mem_bytes = 0u64;

    if let Some(containers) = pod
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
    {
        for c in containers {
            if let Some(req) = c.get("resources").and_then(|r| r.get("requests")) {
                if let Some(cpu) = req
                    .get("cpu")
                    .and_then(Value::as_str)
                    .and_then(parse_cpu_millicores)
                {
                    cpu_millis = cpu_millis.saturating_add(cpu);
                }
                if let Some(mem) = req
                    .get("memory")
                    .and_then(Value::as_str)
                    .and_then(parse_memory_bytes)
                {
                    mem_bytes = mem_bytes.saturating_add(mem);
                }
            }
        }
        if let Some(first) = containers.first() {
            if let Some(cmd) = first.get("command").and_then(Value::as_array) {
                for item in cmd {
                    if let Some(s) = item.as_str() {
                        command.push(s.to_string());
                    }
                }
            }
            if let Some(a) = first.get("args").and_then(Value::as_array) {
                for item in a {
                    if let Some(s) = item.as_str() {
                        args.push(s.to_string());
                    }
                }
            }
            if let Some(ev_arr) = first.get("env").and_then(Value::as_array) {
                for e in ev_arr {
                    if let Some(ek) = e.get("name").and_then(Value::as_str)
                        && let Some(ev) = e.get("value").and_then(Value::as_str)
                    {
                        env.insert(ek.to_string(), ev.to_string());
                    }
                }
            }
            if let Some(img) = first.get("image").and_then(Value::as_str)
                && !img.is_empty()
            {
                env.entry("TACHYK_IMAGE".to_string())
                    .or_insert_with(|| img.to_string());
            }
        }
    }

    let now = now_ns();
    let native_pod = Pod {
        namespace: ns.to_string(),
        name: name.to_string(),
        cpu_millis,
        mem_mib: mem_bytes / (1024 * 1024),
        node_selector,
        phase: PodPhase::Scheduled,
        node_name: Some(node_name.to_string()),
        created_at_ns: now,
        scheduled_at_ns: now,
        runtime_spec: PodRuntimeSpec {
            command,
            args,
            env,
            restart_policy,
        },
        labels,
        ..Pod::default()
    };

    let _ = store.put(nkey.into_bytes(), native_pod.encode().to_vec());
}

/// Schedules an unbound K8s Pod onto an available Ready Node (if one exists) and
/// projects the bound Pod into the native `pods/<ns>/<name>` store for `tachyk-agent`.
pub(crate) fn schedule_and_bridge_k8s_pod(store: &Store, ns: &str, name: &str, pod: &Value) {
    if pod
        .get("metadata")
        .and_then(|m| m.get("deletionTimestamp"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return;
    }
    let phase = pod
        .get("status")
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if matches!(phase, "Succeeded" | "Failed") {
        return;
    }

    let existing_node = pod
        .get("spec")
        .and_then(|s| s.get("nodeName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    if let Some(node_name) = existing_node {
        project_k8s_pod_to_native(store, ns, name, pod, node_name);
        return;
    }

    let Some(chosen_node) = select_ready_node_for_pod(store, pod) else {
        return;
    };

    let mut updated = pod.clone();
    let ts = now_rfc3339();
    if let Some(root) = updated.as_object_mut() {
        let spec = root
            .entry("spec".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(sm) = spec.as_object_mut() {
            sm.insert("nodeName".to_string(), Value::String(chosen_node.clone()));
        }
        let status = root
            .entry("status".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(stm) = status.as_object_mut() {
            if stm
                .get("phase")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            {
                stm.insert("phase".to_string(), Value::String("Pending".to_string()));
            }
            stm.entry("hostIP".to_string())
                .or_insert_with(|| Value::String("127.0.0.1".to_string()));
            stm.entry("startTime".to_string())
                .or_insert_with(|| Value::String(ts.clone()));
            let mut conds = stm
                .get("conditions")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            upsert_condition(&mut conds, "PodScheduled", "True", &ts);
            stm.insert("conditions".to_string(), Value::Array(conds));
        }
        if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
            md.insert(
                "resourceVersion".to_string(),
                Value::String((store.current_revision() + 1).to_string()),
            );
        }
    }

    let k8s_key = format!("k8s/v1/pods/{ns}/{name}");
    if let Ok(encoded) = serde_json::to_vec(&updated) {
        let _ = store.put(k8s_key.into_bytes(), encoded);
    }
    project_k8s_pod_to_native(store, ns, name, &updated, &chosen_node);
}

/// Removes the bridged native `pods/<ns>/<name>` entry when a K8s Pod is deleted.
pub(crate) fn delete_bridged_native_pod(store: &Store, ns: &str, name: &str) {
    let _ = store.delete(pod_key(ns, name).as_bytes());
}

/// Schedules any pending unscheduled K8s Pods after a new Ready Node joins.
pub(crate) fn schedule_pending_pods(store: &Store) {
    for entry in store.list_prefix(b"k8s/v1/pods/") {
        let Ok(pod) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let has_node = pod
            .get("spec")
            .and_then(|s| s.get("nodeName"))
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if has_node {
            continue;
        }
        let ns = pod
            .get("metadata")
            .and_then(|m| m.get("namespace"))
            .and_then(Value::as_str)
            .unwrap_or("default");
        let Some(name) = pod
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        schedule_and_bridge_k8s_pod(store, ns, name, &pod);
    }
}

/// Projects native `tachyk-agent` Pod status transitions back into `k8s/v1/pods/<ns>/<name>`.
pub(crate) fn project_native_pod_status_to_k8s(store: &Store, native: &Pod) {
    let k8s_key = format!("k8s/v1/pods/{}/{}", native.namespace, native.name);
    let Some(entry) = store.get(k8s_key.as_bytes()) else {
        return;
    };
    let Ok(mut k8s_pod) = serde_json::from_slice::<Value>(&entry.value) else {
        return;
    };

    let target_phase = match native.phase {
        PodPhase::Pending | PodPhase::Scheduled | PodPhase::Starting => "Pending",
        PodPhase::Running => "Running",
        PodPhase::Succeeded => "Succeeded",
        PodPhase::Failed => "Failed",
    };
    let is_ready = native.phase == PodPhase::Running;
    let ready_str = if is_ready { "True" } else { "False" };
    let ts = now_rfc3339();

    let mut new_status = k8s_pod
        .get("status")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let old_phase = new_status
        .get("phase")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let old_ready = new_status
        .get("conditions")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|c| c.get("type").and_then(Value::as_str) == Some("Ready"))
        })
        .and_then(|c| c.get("status"))
        .and_then(Value::as_str)
        == Some(ready_str);

    let existing_term_msg = new_status
        .get("containerStatuses")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|cs| cs.get("state"))
        .and_then(|st| st.get("terminated"))
        .and_then(|t| t.get("message"))
        .and_then(Value::as_str);
    let target_msg = native.runtime_status.message.as_deref();
    if old_phase == target_phase
        && old_ready
        && new_status.contains_key("containerStatuses")
        && existing_term_msg == target_msg
    {
        return;
    }

    new_status.insert("phase".to_string(), Value::String(target_phase.to_string()));
    new_status
        .entry("hostIP".to_string())
        .or_insert_with(|| Value::String("127.0.0.1".to_string()));
    if matches!(
        native.phase,
        PodPhase::Running | PodPhase::Succeeded | PodPhase::Failed
    ) {
        let ip = native
            .pod_ip
            .clone()
            .unwrap_or_else(|| "127.0.0.1".to_string());
        new_status
            .entry("podIP".to_string())
            .or_insert_with(|| Value::String(ip));
    }

    let mut conds = new_status
        .get("conditions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    upsert_condition(&mut conds, "PodScheduled", "True", &ts);
    upsert_condition(&mut conds, "Initialized", "True", &ts);
    upsert_condition(&mut conds, "ContainersReady", ready_str, &ts);
    upsert_condition(&mut conds, "Ready", ready_str, &ts);
    new_status.insert("conditions".to_string(), Value::Array(conds));

    let mut c_statuses = Vec::new();
    if let Some(containers) = k8s_pod
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
    {
        for c in containers {
            let cname = c
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("main")
                .to_string();
            let cimage = c
                .get("image")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let state = match native.phase {
                PodPhase::Running => json!({ "running": { "startedAt": ts } }),
                PodPhase::Succeeded => json!({
                    "terminated": {
                        "exitCode": native.runtime_status.exit_code.unwrap_or(0),
                        "reason": "Completed",
                        "finishedAt": ts,
                    }
                }),
                PodPhase::Failed => {
                    let mut term = Map::new();
                    term.insert(
                        "exitCode".to_string(),
                        json!(native.runtime_status.exit_code.unwrap_or(1)),
                    );
                    term.insert(
                        "reason".to_string(),
                        Value::String(
                            native
                                .runtime_status
                                .reason
                                .clone()
                                .unwrap_or_else(|| "Error".to_string()),
                        ),
                    );
                    if let Some(ref msg) = native.runtime_status.message {
                        term.insert("message".to_string(), Value::String(msg.clone()));
                    }
                    term.insert("finishedAt".to_string(), Value::String(ts.clone()));
                    json!({ "terminated": Value::Object(term) })
                }
                _ => json!({ "waiting": { "reason": "ContainerCreating" } }),
            };
            c_statuses.push(json!({
                "name": cname,
                "image": cimage,
                "ready": is_ready,
                "started": is_ready,
                "restartCount": native.runtime_status.restarts,
                "state": state,
            }));
        }
    }
    if !c_statuses.is_empty() {
        new_status.insert("containerStatuses".to_string(), Value::Array(c_statuses));
    }

    if let Some(root) = k8s_pod.as_object_mut() {
        root.insert("status".to_string(), Value::Object(new_status));
        if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
            md.insert(
                "resourceVersion".to_string(),
                Value::String((store.current_revision() + 1).to_string()),
            );
        }
    }
    if let Ok(encoded) = serde_json::to_vec(&k8s_pod) {
        let _ = store.put(k8s_key.into_bytes(), encoded);
    }
}

/// Spawns a background watcher that projects native `tachyk-agent` Pod status updates
/// from `pods/<ns>/<name>` back into `k8s/v1/pods/<ns>/<name>`.
pub(crate) fn spawn_native_pod_status_projector(store: Arc<Store>) -> oneshot::Sender<()> {
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut watch = store.watch(PODS_PREFIX.to_vec());
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                res = watch.recv() => {
                    let Ok(ev) = res else {
                        continue;
                    };
                    if ev.kind == WatchEventKind::Put
                        && let Some(raw) = ev.value
                        && let Ok(pod) = Pod::decode(&raw)
                    {
                        project_native_pod_status_to_k8s(&store, &pod);
                    }
                }
            }
        }
    });
    stop_tx
}

/// Builds a `v1/PodList` of all K8s Pods scheduled on `node_name` (used by
/// `GET /api/v1/nodes/<name>[:10250]/proxy/pods`).
pub(crate) fn list_pods_for_node_proxy(store: &Store, raw_node_name: &str) -> Value {
    let node_name = raw_node_name
        .split_once(':')
        .map_or(raw_node_name, |(n, _)| n);
    let mut items = Vec::new();
    for entry in store.list_prefix(b"k8s/v1/pods/") {
        if let Ok(pod) = serde_json::from_slice::<Value>(&entry.value)
            && pod
                .get("spec")
                .and_then(|s| s.get("nodeName"))
                .and_then(Value::as_str)
                == Some(node_name)
        {
            items.push(pod);
        }
    }
    json!({
        "apiVersion": "v1",
        "kind": "PodList",
        "metadata": {
            "resourceVersion": store.current_revision().to_string(),
        },
        "items": items,
    })
}
