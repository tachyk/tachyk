use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PatchKind {
    JsonPatch,
    MergePatch,
    StrategicMergePatch,
    ApplyYaml,
    ApplyJson,
}

impl PatchKind {
    pub(crate) fn from_content_type(ct: Option<&str>) -> Result<Self, String> {
        let Some(raw) = ct else {
            return Ok(Self::MergePatch);
        };
        let mime = raw
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match mime.as_str() {
            "" | "application/json" | "application/merge-patch+json" => Ok(Self::MergePatch),
            "application/json-patch+json" => Ok(Self::JsonPatch),
            "application/strategic-merge-patch+json" => Ok(Self::StrategicMergePatch),
            "application/apply-patch+yaml" => Ok(Self::ApplyYaml),
            "application/apply-patch+json" => Ok(Self::ApplyJson),
            other => Err(format!("unsupported patch Content-Type: {other}")),
        }
    }

    pub(crate) fn is_apply(self) -> bool {
        matches!(self, Self::ApplyYaml | Self::ApplyJson)
    }
}

/// RFC 7386 JSON Merge Patch.
pub(crate) fn apply_merge_patch(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) => {
            for (k, v) in p {
                if v.is_null() {
                    t.remove(k);
                } else {
                    apply_merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
        (t, p) => *t = p.clone(),
    }
}

/// Returns the Kubernetes Strategic Merge Patch list merge key for well-known fields.
fn strategic_merge_key(field: &str, existing: &[Value], patch: &[Value]) -> Option<&'static str> {
    match field {
        "containers"
        | "initContainers"
        | "ephemeralContainers"
        | "volumes"
        | "env"
        | "imagePullSecrets"
        | "subjects"
        | "webhooks"
        | "versions" => Some("name"),
        "volumeMounts" => Some("mountPath"),
        "conditions" => Some("type"),
        "tolerations" | "taints" => Some("key"),
        "ownerReferences" => Some("uid"),
        "topologySpreadConstraints" => Some("topologyKey"),
        "ports" => {
            let has_container_port = existing
                .iter()
                .chain(patch.iter())
                .any(|v| v.get("containerPort").is_some());
            if has_container_port {
                Some("containerPort")
            } else if existing
                .iter()
                .chain(patch.iter())
                .any(|v| v.get("port").is_some())
            {
                Some("port")
            } else {
                Some("name")
            }
        }
        _ => None,
    }
}

fn strip_patch_directives(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if k == "$patch" {
                    continue;
                }
                out.insert(k.clone(), strip_patch_directives(v));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(strip_patch_directives).collect()),
        other => other.clone(),
    }
}

fn is_delete_directive(val: &Value) -> bool {
    val.as_object()
        .and_then(|m| m.get("$patch"))
        .and_then(Value::as_str)
        == Some("delete")
}

fn is_replace_directive(val: &Value) -> bool {
    val.as_object()
        .and_then(|m| m.get("$patch"))
        .and_then(Value::as_str)
        == Some("replace")
}

/// Kubernetes Strategic Merge Patch.
pub(crate) fn apply_strategic_merge_patch(target: &mut Value, patch: &Value) {
    apply_strategic_merge_patch_mode(target, patch, false);
}

/// Server-side apply merge. Lists whose items do not carry the strategic merge
/// key (for example a toleration with `operator: Exists` and no `key`) are
/// atomic under Kubernetes server-side apply, so the applied list replaces the
/// live list instead of being appended to it on every sync.
fn apply_server_side_merge(target: &mut Value, patch: &Value) {
    apply_strategic_merge_patch_mode(target, patch, true);
}

fn apply_strategic_merge_patch_mode(target: &mut Value, patch: &Value, server_side: bool) {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) => {
            if is_replace_directive(patch) {
                if let Value::Object(cleaned) = strip_patch_directives(patch) {
                    *t = cleaned;
                }
                return;
            }
            if is_delete_directive(patch) {
                t.clear();
                return;
            }
            for (k, v) in p {
                if k == "$patch" {
                    continue;
                }
                if v.is_null() || is_delete_directive(v) {
                    t.remove(k);
                    continue;
                }
                if let (Some(Value::Array(t_arr)), Value::Array(p_arr)) = (t.get_mut(k), v)
                    && let Some(merge_key) = strategic_merge_key(k, t_arr, p_arr)
                {
                    let keyless = server_side
                        && t_arr
                            .iter()
                            .chain(p_arr.iter())
                            .any(|item| item.is_object() && item.get(merge_key).is_none());
                    if keyless {
                        *t_arr = p_arr.iter().map(strip_patch_directives).collect();
                    } else {
                        merge_keyed_array(t_arr, p_arr, merge_key);
                    }
                    continue;
                }
                apply_strategic_merge_patch_mode(
                    t.entry(k.clone()).or_insert(Value::Null),
                    v,
                    server_side,
                );
            }
        }
        (t, p) => *t = strip_patch_directives(p),
    }
}

fn merge_keyed_array(target: &mut Vec<Value>, patch: &[Value], merge_key: &str) {
    if patch.iter().any(is_replace_directive) {
        *target = patch
            .iter()
            .filter(|item| !is_replace_directive(item))
            .map(strip_patch_directives)
            .collect();
        return;
    }
    // Match Kubernetes strategicpatch: items present in the patch come first (merged with
    // any existing item sharing the same merge key), followed by untouched target items.
    let mut merged: Vec<Value> = Vec::with_capacity(target.len() + patch.len());
    let mut consumed = vec![false; target.len()];
    for p_item in patch {
        let Some(p_key) = p_item.get(merge_key) else {
            merged.push(strip_patch_directives(p_item));
            continue;
        };
        let existing_idx = target
            .iter()
            .enumerate()
            .position(|(i, t_item)| !consumed[i] && t_item.get(merge_key) == Some(p_key));
        if is_delete_directive(p_item) {
            if let Some(idx) = existing_idx {
                consumed[idx] = true;
            }
            continue;
        }
        if let Some(idx) = existing_idx {
            consumed[idx] = true;
            let mut item = target[idx].clone();
            apply_strategic_merge_patch_mode(&mut item, p_item, false);
            merged.push(item);
        } else {
            merged.push(strip_patch_directives(p_item));
        }
    }
    for (i, t_item) in target.drain(..).enumerate() {
        if !consumed[i] {
            merged.push(t_item);
        }
    }
    *target = merged;
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PathSeg {
    Field(String),
    Keyed { key_name: String, key_json: String },
}

type FieldPath = Vec<PathSeg>;

fn format_path(path: &[PathSeg]) -> String {
    let mut out = String::new();
    for seg in path {
        match seg {
            PathSeg::Field(f) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(f);
            }
            PathSeg::Keyed { key_name, key_json } => {
                out.push('[');
                out.push_str(key_name);
                out.push('=');
                out.push_str(key_json);
                out.push(']');
            }
        }
    }
    out
}

fn is_ignored_ssa_path(path: &[PathSeg]) -> bool {
    match path {
        [PathSeg::Field(f)] if f == "apiVersion" || f == "kind" => true,
        [PathSeg::Field(m), PathSeg::Field(f)]
            if m == "metadata"
                && matches!(
                    f.as_str(),
                    "name"
                        | "namespace"
                        | "uid"
                        | "resourceVersion"
                        | "creationTimestamp"
                        | "managedFields"
                        | "generation"
                ) =>
        {
            true
        }
        _ => false,
    }
}

fn collect_leaf_paths(val: &Value, prefix: &mut FieldPath, out: &mut BTreeSet<FieldPath>) {
    if is_ignored_ssa_path(prefix) {
        return;
    }
    match val {
        Value::Object(map) => {
            if map.is_empty() {
                if !prefix.is_empty() {
                    out.insert(prefix.clone());
                }
                return;
            }
            for (k, v) in map {
                prefix.push(PathSeg::Field(k.clone()));
                collect_leaf_paths(v, prefix, out);
                prefix.pop();
            }
        }
        Value::Array(arr) => {
            let parent_field = prefix.last().and_then(|s| match s {
                PathSeg::Field(f) => Some(f.as_str()),
                PathSeg::Keyed { .. } => None,
            });
            if let Some(field) = parent_field
                && let Some(merge_key) = strategic_merge_key(field, &[], arr)
                && arr.iter().all(|item| item.get(merge_key).is_some())
            {
                for item in arr {
                    if let Some(kv) = item.get(merge_key) {
                        let key_json = serde_json::to_string(kv).unwrap_or_default();
                        prefix.push(PathSeg::Keyed {
                            key_name: merge_key.to_string(),
                            key_json,
                        });
                        collect_leaf_paths(item, prefix, out);
                        prefix.pop();
                    }
                }
                return;
            }
            if !prefix.is_empty() {
                out.insert(prefix.clone());
            }
        }
        _ => {
            if !prefix.is_empty() {
                out.insert(prefix.clone());
            }
        }
    }
}

fn get_at_path<'a>(root: &'a Value, path: &[PathSeg]) -> Option<&'a Value> {
    let mut cur = root;
    for seg in path {
        match seg {
            PathSeg::Field(f) => {
                cur = cur.as_object()?.get(f)?;
            }
            PathSeg::Keyed { key_name, key_json } => {
                let target_kv: Value = serde_json::from_str(key_json).ok()?;
                cur = cur
                    .as_array()?
                    .iter()
                    .find(|item| item.get(key_name) == Some(&target_kv))?;
            }
        }
    }
    Some(cur)
}

fn remove_at_path(root: &mut Value, path: &[PathSeg]) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    if rest.is_empty() {
        match first {
            PathSeg::Field(f) => {
                if let Some(map) = root.as_object_mut() {
                    map.remove(f);
                }
            }
            PathSeg::Keyed { key_name, key_json } => {
                if let (Some(arr), Ok(target_kv)) =
                    (root.as_array_mut(), serde_json::from_str::<Value>(key_json))
                {
                    arr.retain(|item| item.get(key_name) != Some(&target_kv));
                }
            }
        }
        return;
    }
    match first {
        PathSeg::Field(f) => {
            if let Some(map) = root.as_object_mut()
                && let Some(child) = map.get_mut(f)
            {
                remove_at_path(child, rest);
                if child.as_object().is_some_and(Map::is_empty) {
                    map.remove(f);
                }
            }
        }
        PathSeg::Keyed { key_name, key_json } => {
            if let (Some(arr), Ok(target_kv)) =
                (root.as_array_mut(), serde_json::from_str::<Value>(key_json))
                && let Some(item) = arr
                    .iter_mut()
                    .find(|item| item.get(key_name) == Some(&target_kv))
            {
                remove_at_path(item, rest);
            }
        }
    }
}

fn paths_to_fields_v1(paths: &BTreeSet<FieldPath>) -> Value {
    let mut root = Map::new();
    for path in paths {
        insert_fields_v1(&mut root, path);
    }
    Value::Object(root)
}

fn insert_fields_v1(map: &mut Map<String, Value>, path: &[PathSeg]) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    let key = match first {
        PathSeg::Field(f) => format!("f:{f}"),
        PathSeg::Keyed { key_name, key_json } => format!("k:{{\"{key_name}\":{key_json}}}"),
    };
    let child = map.entry(key).or_insert_with(|| Value::Object(Map::new()));
    if let Some(child_map) = child.as_object_mut() {
        insert_fields_v1(child_map, rest);
    }
}

fn fields_v1_to_paths(val: &Value, prefix: &mut FieldPath, out: &mut BTreeSet<FieldPath>) {
    let Some(map) = val.as_object() else {
        return;
    };
    if map.is_empty() {
        if !prefix.is_empty() {
            out.insert(prefix.clone());
        }
        return;
    }
    for (k, v) in map {
        if let Some(field) = k.strip_prefix("f:") {
            prefix.push(PathSeg::Field(field.to_string()));
            fields_v1_to_paths(v, prefix, out);
            prefix.pop();
        } else if let Some(key_obj_str) = k.strip_prefix("k:")
            && let Ok(Value::Object(km)) = serde_json::from_str::<Value>(key_obj_str)
            && let Some((kn, kv)) = km.into_iter().next()
        {
            let key_json = serde_json::to_string(&kv).unwrap_or_default();
            prefix.push(PathSeg::Keyed {
                key_name: kn,
                key_json,
            });
            fields_v1_to_paths(v, prefix, out);
            prefix.pop();
        }
    }
}

#[derive(Debug)]
pub(crate) enum ApplyError {
    BadRequest(String),
    Conflict(String),
}

pub(crate) fn parse_patch_payload(kind: PatchKind, body: &[u8]) -> Result<Value, String> {
    match kind {
        PatchKind::ApplyYaml => {
            let mut opts = serde_saphyr::Options::default();
            opts.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::LastWins;
            // Bound YAML alias expansion to defend against billion-laughs DoS (CVE-2019-11253).
            opts.alias_limits.max_total_replayed_events = 10_000;
            opts.alias_limits.max_replay_stack_depth = 8;
            opts.alias_limits.max_alias_expansions_per_anchor = 64;
            serde_saphyr::from_slice_with_options(body, opts).map_err(|e| e.to_string())
        }
        PatchKind::JsonPatch
        | PatchKind::MergePatch
        | PatchKind::StrategicMergePatch
        | PatchKind::ApplyJson => serde_json::from_slice(body).map_err(|e| e.to_string()),
    }
}

/// Applies a Server-Side Apply manifest with metadata.managedFields ownership tracking.
pub(crate) fn apply_server_side(
    target: &mut Value,
    incoming: &Value,
    api_version: &str,
    field_manager: &str,
    force: bool,
    subresource: Option<&str>,
    timestamp: &str,
) -> Result<(), ApplyError> {
    if field_manager.trim().is_empty() {
        return Err(ApplyError::BadRequest(
            "fieldManager is required for server-side apply".to_string(),
        ));
    }
    if !incoming.is_object() {
        return Err(ApplyError::BadRequest(
            "server-side apply payload must be a mapping/object".to_string(),
        ));
    }

    let mut incoming_paths = BTreeSet::new();
    let mut prefix = Vec::new();
    collect_leaf_paths(incoming, &mut prefix, &mut incoming_paths);

    let existing_mf = target
        .get("metadata")
        .and_then(|m| m.get("managedFields"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut other_entries: Vec<Value> = Vec::new();
    let mut manager_paths: BTreeMap<String, BTreeSet<FieldPath>> = BTreeMap::new();
    let mut manager_meta: BTreeMap<String, (String, String)> = BTreeMap::new();

    for entry in existing_mf {
        let op = entry.get("operation").and_then(Value::as_str).unwrap_or("");
        let entry_sub = entry.get("subresource").and_then(Value::as_str);
        if op == "Apply" && entry_sub == subresource {
            if let Some(mgr) = entry.get("manager").and_then(Value::as_str) {
                let mut paths = BTreeSet::new();
                if let Some(fv1) = entry.get("fieldsV1") {
                    let mut p = Vec::new();
                    fields_v1_to_paths(fv1, &mut p, &mut paths);
                }
                let av = entry
                    .get("apiVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(api_version)
                    .to_string();
                let tm = entry
                    .get("time")
                    .and_then(Value::as_str)
                    .unwrap_or(timestamp)
                    .to_string();
                manager_paths.insert(mgr.to_string(), paths);
                manager_meta.insert(mgr.to_string(), (av, tm));
            }
        } else {
            other_entries.push(entry);
        }
    }

    let mut conflicts: Vec<String> = Vec::new();
    for (other_mgr, other_paths) in &manager_paths {
        if other_mgr == field_manager {
            continue;
        }
        for path in &incoming_paths {
            if other_paths.contains(path) {
                let existing_val = get_at_path(target, path);
                let incoming_val = get_at_path(incoming, path);
                if existing_val != incoming_val {
                    conflicts.push(format!(
                        "conflict with \"{other_mgr}\" at .{}",
                        format_path(path)
                    ));
                }
            }
        }
    }

    if !conflicts.is_empty() && !force {
        return Err(ApplyError::Conflict(format!(
            "Apply failed with {} conflict(s): {}",
            conflicts.len(),
            conflicts.join("; ")
        )));
    }

    if force {
        for (other_mgr, other_paths) in &mut manager_paths {
            if other_mgr == field_manager {
                continue;
            }
            for path in &incoming_paths {
                other_paths.remove(path);
            }
        }
    }

    if let Some(prev_paths) = manager_paths.get(field_manager) {
        let mut to_prune = Vec::new();
        for old_path in prev_paths {
            if !incoming_paths.contains(old_path) {
                let shared_with_other = manager_paths
                    .iter()
                    .any(|(m, ps)| m != field_manager && ps.contains(old_path));
                if !shared_with_other {
                    to_prune.push(old_path.clone());
                }
            }
        }
        for p in to_prune {
            remove_at_path(target, &p);
        }
    }

    let mut sanitized_incoming = incoming.clone();
    if let Some(md) = sanitized_incoming
        .get_mut("metadata")
        .and_then(Value::as_object_mut)
    {
        md.remove("managedFields");
        md.remove("resourceVersion");
        md.remove("uid");
        md.remove("creationTimestamp");
    }
    apply_server_side_merge(target, &sanitized_incoming);

    manager_paths.insert(field_manager.to_string(), incoming_paths);
    manager_meta.insert(
        field_manager.to_string(),
        (api_version.to_string(), timestamp.to_string()),
    );

    let mut new_mf = other_entries;
    for (mgr, paths) in manager_paths {
        if paths.is_empty() {
            continue;
        }
        let (av, tm) = manager_meta
            .get(&mgr)
            .cloned()
            .unwrap_or_else(|| (api_version.to_string(), timestamp.to_string()));
        let mut entry = Map::new();
        entry.insert("manager".to_string(), Value::String(mgr));
        entry.insert("operation".to_string(), Value::String("Apply".to_string()));
        entry.insert("apiVersion".to_string(), Value::String(av));
        entry.insert("time".to_string(), Value::String(tm));
        entry.insert(
            "fieldsType".to_string(),
            Value::String("FieldsV1".to_string()),
        );
        entry.insert("fieldsV1".to_string(), paths_to_fields_v1(&paths));
        if let Some(sub) = subresource {
            entry.insert("subresource".to_string(), Value::String(sub.to_string()));
        }
        new_mf.push(Value::Object(entry));
    }

    if let Some(root) = target.as_object_mut() {
        let md = root
            .entry("metadata".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(md_obj) = md.as_object_mut() {
            md_obj.insert("managedFields".to_string(), Value::Array(new_mf));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn merge_patch_rfc7386_updates_and_deletes_nulls() {
        let mut doc = json!({
            "metadata": { "labels": { "a": "1", "b": "2" } },
            "spec": { "replicas": 1 }
        });
        let patch = json!({
            "metadata": { "labels": { "b": null, "c": "3" } },
            "spec": { "replicas": 4 }
        });
        apply_merge_patch(&mut doc, &patch);
        assert_eq!(doc["metadata"]["labels"]["a"], "1");
        assert!(doc["metadata"]["labels"].get("b").is_none());
        assert_eq!(doc["metadata"]["labels"]["c"], "3");
        assert_eq!(doc["spec"]["replicas"], 4);
    }

    #[test]
    fn strategic_merge_patch_merges_containers_env_ports_and_conditions() {
        let mut pod = json!({
            "spec": {
                "containers": [
                    {
                        "name": "app",
                        "image": "nginx:1.25",
                        "env": [
                            { "name": "A", "value": "1" },
                            { "name": "B", "value": "2" }
                        ],
                        "ports": [
                            { "containerPort": 80, "name": "http" }
                        ]
                    },
                    {
                        "name": "sidecar",
                        "image": "envoy:1.30"
                    }
                ]
            },
            "status": {
                "conditions": [
                    { "type": "Ready", "status": "False" }
                ]
            }
        });
        let patch = json!({
            "spec": {
                "containers": [
                    {
                        "name": "app",
                        "env": [
                            { "name": "B", "value": "22" },
                            { "name": "C", "value": "3" }
                        ],
                        "ports": [
                            { "containerPort": 80, "protocol": "TCP" },
                            { "containerPort": 8080, "name": "metrics" }
                        ]
                    },
                    {
                        "name": "sidecar",
                        "$patch": "delete"
                    }
                ]
            },
            "status": {
                "conditions": [
                    { "type": "Ready", "status": "True" }
                ]
            }
        });
        apply_strategic_merge_patch(&mut pod, &patch);
        let containers = pod["spec"]["containers"].as_array().unwrap();
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0]["name"], "app");
        assert_eq!(containers[0]["image"], "nginx:1.25");
        let env = containers[0]["env"].as_array().unwrap();
        assert_eq!(env.len(), 3);
        let env_b = env.iter().find(|e| e["name"] == "B").unwrap();
        assert_eq!(env_b["value"], "22");
        let ports = containers[0]["ports"].as_array().unwrap();
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0]["name"], "http");
        assert_eq!(ports[0]["protocol"], "TCP");
        assert_eq!(pod["status"]["conditions"][0]["status"], "True");

        // Adding a new container via StrategicMergePatch places the patched item first.
        let mut sts_tpl = json!({
            "spec": {
                "containers": [{ "name": "webserver", "image": "agnhost:2.55" }]
            }
        });
        let add_patch = json!({
            "spec": {
                "containers": [{ "name": "test-ss", "image": "pause:3.10.2" }]
            }
        });
        apply_strategic_merge_patch(&mut sts_tpl, &add_patch);
        let c = sts_tpl["spec"]["containers"].as_array().unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0]["name"], "test-ss");
        assert_eq!(c[0]["image"], "pause:3.10.2");
        assert_eq!(c[1]["name"], "webserver");
    }

    #[test]
    fn strategic_merge_patch_merges_owner_references_by_uid() {
        let mut pod = json!({
            "metadata": {
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "ReplicationController",
                    "name": "simpletest-rc-to-be-deleted",
                    "uid": "uid-rc1",
                    "controller": true
                }]
            }
        });
        let patch = json!({
            "metadata": {
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "ReplicationController",
                    "name": "simpletest-rc-to-stay",
                    "uid": "uid-rc2"
                }]
            }
        });
        apply_strategic_merge_patch(&mut pod, &patch);
        let owners = pod["metadata"]["ownerReferences"].as_array().unwrap();
        let names: Vec<&str> = owners.iter().filter_map(|o| o["name"].as_str()).collect();
        assert_eq!(
            owners.len(),
            2,
            "ownerReferences should merge by uid, got {owners:?}"
        );
        assert!(names.contains(&"simpletest-rc-to-be-deleted"), "{names:?}");
        assert!(names.contains(&"simpletest-rc-to-stay"), "{names:?}");
    }

    #[test]
    fn server_side_apply_tracks_ownership_conflicts_force_and_pruning() {
        let mut obj = json!({});
        let m1 = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "web", "labels": { "app": "web", "tier": "fe" } },
            "spec": { "replicas": 2 }
        });
        apply_server_side(
            &mut obj,
            &m1,
            "apps/v1",
            "kubectl",
            false,
            None,
            "2026-12-23T00:00:00Z",
        )
        .unwrap();
        assert_eq!(obj["spec"]["replicas"], 2);
        assert_eq!(obj["metadata"]["labels"]["tier"], "fe");

        let m2 = json!({ "spec": { "replicas": 5 } });
        let err = apply_server_side(
            &mut obj,
            &m2,
            "apps/v1",
            "hpa",
            false,
            None,
            "2026-12-23T00:00:01Z",
        )
        .unwrap_err();
        assert!(matches!(err, ApplyError::Conflict(_)));
        assert_eq!(obj["spec"]["replicas"], 2);

        apply_server_side(
            &mut obj,
            &m2,
            "apps/v1",
            "hpa",
            true,
            None,
            "2026-12-23T00:00:02Z",
        )
        .unwrap();
        assert_eq!(obj["spec"]["replicas"], 5);

        let m1_pruned = json!({ "metadata": { "labels": { "app": "web" } } });
        apply_server_side(
            &mut obj,
            &m1_pruned,
            "apps/v1",
            "kubectl",
            false,
            None,
            "2026-12-23T00:00:03Z",
        )
        .unwrap();
        assert_eq!(obj["metadata"]["labels"]["app"], "web");
        assert!(obj["metadata"]["labels"].get("tier").is_none());
        assert_eq!(obj["spec"]["replicas"], 5);
    }

    #[test]
    fn server_side_apply_replaces_keyless_tolerations_instead_of_appending() {
        let mut obj = json!({
            "spec": { "template": { "spec": { "tolerations": [
                { "effect": "NoSchedule", "operator": "Exists" }
            ] } } }
        });
        let desired = obj.clone();
        for i in 0..3 {
            apply_server_side(
                &mut obj,
                &desired,
                "apps/v1",
                "argocd",
                true,
                None,
                &format!("2026-12-31T00:00:0{i}Z"),
            )
            .unwrap();
        }
        assert_eq!(
            obj["spec"]["template"]["spec"]["tolerations"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}
