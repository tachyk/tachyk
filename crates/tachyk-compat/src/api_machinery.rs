use crate::crd::CrdRegistry;
use crate::resources::{
    BUILTIN_RESOURCES, ResourceMeta, api_resource_entries, resource_categories,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};

pub(crate) const AGGREGATED_DISCOVERY_V2_CT: &str =
    "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList";
pub(crate) const AGGREGATED_DISCOVERY_V2BETA1_CT: &str =
    "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList";

/// Negotiates Kubernetes Aggregated Discovery version and exact `Content-Type` header
/// from the HTTP `Accept` header. Prefers `v2` over `v2beta1` when both are offered.
pub(crate) fn negotiate_aggregated_discovery(
    accept: Option<&str>,
) -> Option<(&'static str, &'static str)> {
    let header = accept?;
    let mut wants_v2 = false;
    let mut wants_v2beta1 = false;
    for part in header.split(',') {
        let lower = part.to_ascii_lowercase();
        if !lower.contains("as=apigroupdiscoverylist") {
            continue;
        }
        let mut saw_v = false;
        for param in lower.split(';').skip(1) {
            let trimmed = param.trim();
            if let Some(v) = trimmed.strip_prefix("v=") {
                saw_v = true;
                if v == "v2" {
                    wants_v2 = true;
                } else if v == "v2beta1" {
                    wants_v2beta1 = true;
                }
            }
        }
        if !saw_v {
            wants_v2 = true;
        }
    }
    if wants_v2 {
        Some(("v2", AGGREGATED_DISCOVERY_V2_CT))
    } else if wants_v2beta1 {
        Some(("v2beta1", AGGREGATED_DISCOVERY_V2BETA1_CT))
    } else {
        None
    }
}

/// Checks if the HTTP `Accept` header requests `meta.k8s.io/v1` `Table` rendering
/// (`as=Table;g=meta.k8s.io;v=v1`).
pub(crate) fn accepts_table(accept: Option<&str>) -> bool {
    let Some(header) = accept else {
        return false;
    };
    header.split(',').any(|part| {
        let lower = part.to_ascii_lowercase();
        lower.contains("as=table")
    })
}

/// Returns true when the `Accept` header requests `as=Table` and does not
/// offer a plain `application/json`, `application/vnd.kubernetes.protobuf`,
/// or `*/*` fallback media type.
pub(crate) fn accepts_only_table(accept: Option<&str>) -> bool {
    let Some(header) = accept else {
        return false;
    };
    let mut saw_table = false;
    let mut saw_fallback = false;
    for part in header.split(',') {
        let lower = part.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        if lower.contains("as=table") {
            saw_table = true;
        } else if lower.starts_with("application/json")
            || lower.starts_with("application/vnd.kubernetes.protobuf")
            || lower.starts_with("*/*")
        {
            saw_fallback = true;
        }
    }
    saw_table && !saw_fallback
}

fn build_discovery_resources_for_gv(
    group: &str,
    version: &str,
    metas: &[ResourceMeta],
) -> Vec<Value> {
    let mut out = Vec::with_capacity(metas.len());
    for meta in metas {
        let entries = api_resource_entries(meta);
        let mut subresources = Vec::new();
        for entry in entries.iter().skip(1) {
            let full_name = entry.get("name").and_then(Value::as_str).unwrap_or("");
            let sub_name = full_name
                .split_once('/')
                .map(|(_, s)| s)
                .unwrap_or(full_name);
            let sub_group = entry.get("group").and_then(Value::as_str).unwrap_or(group);
            let sub_ver = entry
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or(version);
            let sub_kind = entry
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or(&meta.kind);
            let verbs = entry
                .get("verbs")
                .cloned()
                .unwrap_or_else(|| json!(["get", "patch", "update"]));
            subresources.push(json!({
                "subresource": sub_name,
                "responseKind": {
                    "group": sub_group,
                    "version": sub_ver,
                    "kind": sub_kind,
                },
                "verbs": verbs,
            }));
        }

        let mut res_obj = json!({
            "resource": meta.plural,
            "responseKind": {
                "group": group,
                "version": version,
                "kind": meta.kind,
            },
            "scope": if meta.namespaced { "Namespaced" } else { "Cluster" },
            "singularResource": meta.singular,
            "verbs": entries
                .first()
                .and_then(|e| e.get("verbs"))
                .cloned()
                .unwrap_or_else(|| json!(["get", "list", "watch", "create", "update", "patch", "delete"])),
        });
        if !meta.short_names.is_empty()
            && let Some(m) = res_obj.as_object_mut()
        {
            m.insert("shortNames".to_string(), json!(meta.short_names));
        }
        let categories = resource_categories(&meta.api_version, &meta.plural);
        if !categories.is_empty()
            && let Some(m) = res_obj.as_object_mut()
        {
            m.insert("categories".to_string(), json!(categories));
        }
        if !subresources.is_empty()
            && let Some(m) = res_obj.as_object_mut()
        {
            m.insert("subresources".to_string(), Value::Array(subresources));
        }
        out.push(res_obj);
    }
    out
}

/// Builds `apidiscovery.k8s.io/v2` `APIGroupDiscoveryList` for core `/api`.
pub(crate) fn build_aggregated_discovery_core(ver: &str) -> Value {
    let metas: Vec<ResourceMeta> = BUILTIN_RESOURCES
        .iter()
        .filter(|r| r.group.is_empty() && r.version == "v1")
        .map(|r| r.to_meta())
        .collect();
    let resources = build_discovery_resources_for_gv("", "v1", &metas);
    json!({
        "apiVersion": format!("apidiscovery.k8s.io/{ver}"),
        "kind": "APIGroupDiscoveryList",
        "metadata": {},
        "items": [
            {
                "metadata": { "name": "" },
                "versions": [
                    {
                        "version": "v1",
                        "freshness": "Current",
                        "resources": resources,
                    }
                ]
            }
        ]
    })
}

/// Builds `apidiscovery.k8s.io/v2` `APIGroupDiscoveryList` for `/apis` (built-in + CRDs).
pub(crate) fn build_aggregated_discovery_apis(crds: &CrdRegistry, ver: &str) -> Value {
    let mut by_group: BTreeMap<String, BTreeMap<String, Vec<ResourceMeta>>> = BTreeMap::new();
    for res in BUILTIN_RESOURCES {
        if res.group.is_empty() {
            continue;
        }
        by_group
            .entry(res.group.to_string())
            .or_default()
            .entry(res.version.to_string())
            .or_default()
            .push(res.to_meta());
    }
    for crd in crds.all_entries() {
        let meta = ResourceMeta {
            api_version: std::borrow::Cow::Owned(format!("{}/{}", crd.group, crd.version)),
            plural: std::borrow::Cow::Owned(crd.plural.clone()),
            singular: std::borrow::Cow::Owned(crd.singular.clone()),
            kind: std::borrow::Cow::Owned(crd.kind.clone()),
            list_kind: std::borrow::Cow::Owned(crd.list_kind.clone()),
            namespaced: crd.namespaced,
            has_status: crd.has_status,
            has_scale: false,
            short_names: &[],
        };
        by_group
            .entry(crd.group)
            .or_default()
            .entry(crd.version)
            .or_default()
            .push(meta);
    }

    let mut items = Vec::with_capacity(by_group.len());
    for (group, versions) in by_group {
        let mut ver_entries = Vec::with_capacity(versions.len());
        for (version, metas) in versions {
            let resources = build_discovery_resources_for_gv(&group, &version, &metas);
            ver_entries.push(json!({
                "version": version,
                "freshness": "Current",
                "resources": resources,
            }));
        }
        items.push(json!({
            "metadata": { "name": group },
            "versions": ver_entries,
        }));
    }

    json!({
        "apiVersion": format!("apidiscovery.k8s.io/{ver}"),
        "kind": "APIGroupDiscoveryList",
        "metadata": {},
        "items": items,
    })
}

fn col_def(name: &str, col_type: &str, format: &str, description: &str, priority: i32) -> Value {
    json!({
        "name": name,
        "type": col_type,
        "format": format,
        "description": description,
        "priority": priority,
    })
}

/// Parses an RFC3339 UTC timestamp (e.g. `2026-12-29T09:15:30Z` or with fractional seconds)
/// into Unix epoch seconds.
fn parse_rfc3339_secs(ts: &str) -> Option<i64> {
    let s = ts.trim();
    if s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let minute: i64 = s[14..16].parse().ok()?;
    let second: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // Optional fractional seconds followed by Z or +/-HH:MM
    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        rest = &after_dot[digits..];
    }
    let tz_offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes()[3] == b':'
    {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let th: i64 = rest[1..3].parse().ok()?;
        let tm: i64 = rest[4..6].parse().ok()?;
        sign * (th * 3600 + tm * 60)
    } else {
        return None;
    };

    // Howard Hinnant's civil-from-days algorithm (inverse) for days since 1970-01-01.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - tz_offset_secs)
}

/// Formats an elapsed duration in seconds matching Kubernetes `duration.HumanDuration`.
fn human_duration(secs: i64) -> String {
    if secs < -1 {
        return "<invalid>".to_string();
    }
    if secs < 0 {
        return "0s".to_string();
    }
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs / 60;
    let rem_s = secs % 60;
    if mins < 10 {
        if rem_s == 0 {
            return format!("{mins}m");
        }
        return format!("{mins}m{rem_s}s");
    }
    if mins < 60 {
        return format!("{mins}m");
    }
    let hours = secs / 3600;
    let rem_m = (secs / 60) % 60;
    if hours < 8 {
        if rem_m == 0 {
            return format!("{hours}h");
        }
        return format!("{hours}h{rem_m}m");
    }
    if hours < 48 {
        return format!("{hours}h");
    }
    let days = secs / 86_400;
    let rem_h = (secs / 3600) % 24;
    if days < 8 {
        if rem_h == 0 {
            return format!("{days}d");
        }
        return format!("{days}d{rem_h}h");
    }
    if days < 365 * 2 {
        return format!("{days}d");
    }
    let years = days / 365;
    let rem_d = days % 365;
    if years < 8 {
        if rem_d == 0 {
            return format!("{years}y");
        }
        return format!("{years}y{rem_d}d");
    }
    format!("{years}y")
}

fn translate_timestamp_since(ts: Option<&str>, now_secs: i64) -> String {
    let Some(raw) = ts.filter(|s| !s.is_empty()) else {
        return "<unknown>".to_string();
    };
    let Some(epoch) = parse_rfc3339_secs(raw) else {
        return "<unknown>".to_string();
    };
    human_duration(now_secs.saturating_sub(epoch))
}

fn format_selector_map(map: Option<&Map<String, Value>>) -> String {
    let Some(m) = map.filter(|m| !m.is_empty()) else {
        return "<none>".to_string();
    };
    let mut pairs: Vec<String> = m
        .iter()
        .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or("")))
        .collect();
    pairs.sort();
    pairs.join(",")
}

fn template_containers_and_images(obj: &Value) -> (String, String) {
    let containers = obj
        .pointer("/spec/template/spec/containers")
        .and_then(Value::as_array);
    let Some(list) = containers.filter(|c| !c.is_empty()) else {
        return ("<none>".to_string(), "<none>".to_string());
    };
    let names: Vec<&str> = list
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .collect();
    let images: Vec<&str> = list
        .iter()
        .filter_map(|c| c.get("image").and_then(Value::as_str))
        .collect();
    (
        if names.is_empty() {
            "<none>".to_string()
        } else {
            names.join(",")
        },
        if images.is_empty() {
            "<none>".to_string()
        } else {
            images.join(",")
        },
    )
}

fn pod_table_cells(obj: &Value, now_secs: i64) -> Vec<Value> {
    let name = obj
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let total_containers = obj
        .pointer("/spec/containers")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    let mut ready_containers: usize = 0;
    let mut restarts: i64 = 0;
    let mut last_restart_secs: Option<i64> = None;

    let status_obj = obj.get("status");
    let phase = status_obj
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut reason = status_obj
        .and_then(|s| s.get("reason"))
        .and_then(Value::as_str)
        .filter(|r| !r.is_empty())
        .unwrap_or(phase)
        .to_string();

    // Check initContainerStatuses (matches upstream printPod).
    let mut initializing = false;
    if let Some(init_statuses) = status_obj
        .and_then(|s| s.get("initContainerStatuses"))
        .and_then(Value::as_array)
    {
        let init_total = obj
            .pointer("/spec/initContainers")
            .and_then(Value::as_array)
            .map_or(init_statuses.len(), Vec::len);
        for (i, cs) in init_statuses.iter().enumerate() {
            let rc = cs.get("restartCount").and_then(Value::as_i64).unwrap_or(0);
            restarts += rc;
            if let Some(finished) = cs
                .pointer("/lastState/terminated/finishedAt")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339_secs)
            {
                last_restart_secs =
                    Some(last_restart_secs.map_or(finished, |cur| cur.max(finished)));
            }
            if let Some(term) = cs.pointer("/state/terminated") {
                let code = term.get("exitCode").and_then(Value::as_i64).unwrap_or(0);
                if code == 0 {
                    continue;
                }
                if let Some(r) = term
                    .get("reason")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    reason = format!("Init:{r}");
                } else if let Some(sig) = term
                    .get("signal")
                    .and_then(Value::as_i64)
                    .filter(|&s| s != 0)
                {
                    reason = format!("Init:Signal:{sig}");
                } else {
                    reason = format!("Init:ExitCode:{code}");
                }
                initializing = true;
                break;
            }
            if let Some(r) = cs
                .pointer("/state/waiting/reason")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && *s != "PodInitializing")
            {
                reason = format!("Init:{r}");
                initializing = true;
                break;
            }
            reason = format!("Init:{i}/{init_total}");
            initializing = true;
            break;
        }
    }

    let container_statuses = status_obj
        .and_then(|s| s.get("containerStatuses"))
        .and_then(Value::as_array);
    if !initializing {
        let mut has_running = false;
        if let Some(statuses) = container_statuses {
            for cs in statuses.iter().rev() {
                let rc = cs.get("restartCount").and_then(Value::as_i64).unwrap_or(0);
                restarts += rc;
                if let Some(finished) = cs
                    .pointer("/lastState/terminated/finishedAt")
                    .and_then(Value::as_str)
                    .and_then(parse_rfc3339_secs)
                {
                    last_restart_secs =
                        Some(last_restart_secs.map_or(finished, |cur| cur.max(finished)));
                }
                if let Some(wait_reason) = cs
                    .pointer("/state/waiting/reason")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    reason = wait_reason.to_string();
                } else if let Some(term) = cs.pointer("/state/terminated") {
                    if let Some(r) = term
                        .get("reason")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        reason = r.to_string();
                    } else if let Some(sig) = term
                        .get("signal")
                        .and_then(Value::as_i64)
                        .filter(|&s| s != 0)
                    {
                        reason = format!("Signal:{sig}");
                    } else {
                        let code = term.get("exitCode").and_then(Value::as_i64).unwrap_or(0);
                        reason = format!("ExitCode:{code}");
                    }
                } else if cs.get("ready").and_then(Value::as_bool).unwrap_or(false)
                    && cs.pointer("/state/running").is_some()
                {
                    has_running = true;
                    ready_containers += 1;
                } else if cs.pointer("/state/running").is_some() {
                    has_running = true;
                }
            }
            if reason == "Completed" && has_running {
                let pod_ready = status_obj
                    .and_then(|s| s.get("conditions"))
                    .and_then(Value::as_array)
                    .is_some_and(|conds| {
                        conds.iter().any(|c| {
                            c.get("type").and_then(Value::as_str) == Some("Ready")
                                && c.get("status").and_then(Value::as_str) == Some("True")
                        })
                    });
                reason = if pod_ready {
                    "Running".to_string()
                } else {
                    "NotReady".to_string()
                };
            }
        } else if phase == "Running" {
            // Synthetic / controller-managed pods without containerStatuses: check Ready condition.
            let pod_ready = status_obj
                .and_then(|s| s.get("conditions"))
                .and_then(Value::as_array)
                .is_some_and(|conds| {
                    conds.iter().any(|c| {
                        c.get("type").and_then(Value::as_str) == Some("Ready")
                            && c.get("status").and_then(Value::as_str) == Some("True")
                    })
                });
            if pod_ready {
                ready_containers = total_containers;
            }
        }
    }

    if obj
        .pointer("/metadata/deletionTimestamp")
        .and_then(Value::as_str)
        .is_some()
    {
        if status_obj
            .and_then(|s| s.get("reason"))
            .and_then(Value::as_str)
            == Some("NodeLost")
        {
            reason = "Unknown".to_string();
        } else {
            reason = "Terminating".to_string();
        }
    }

    let restarts_str = if restarts > 0 {
        if let Some(last) = last_restart_secs {
            format!(
                "{restarts} ({} ago)",
                human_duration(now_secs.saturating_sub(last))
            )
        } else {
            restarts.to_string()
        }
    } else {
        "0".to_string()
    };

    let age = translate_timestamp_since(
        obj.pointer("/metadata/creationTimestamp")
            .and_then(Value::as_str),
        now_secs,
    );
    let pod_ip = status_obj
        .and_then(|s| s.get("podIP"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("<none>");
    let node_name = obj
        .pointer("/spec/nodeName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("<none>");
    let nominated_node = status_obj
        .and_then(|s| s.get("nominatedNodeName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("<none>");
    let readiness_gates = match obj
        .pointer("/spec/readinessGates")
        .and_then(Value::as_array)
    {
        Some(gates) if !gates.is_empty() => {
            let conds = status_obj
                .and_then(|s| s.get("conditions"))
                .and_then(Value::as_array);
            let true_gates = gates
                .iter()
                .filter(|g| {
                    let gtype = g.get("conditionType").and_then(Value::as_str);
                    gtype.is_some()
                        && conds.is_some_and(|cs| {
                            cs.iter().any(|c| {
                                c.get("type").and_then(Value::as_str) == gtype
                                    && c.get("status").and_then(Value::as_str) == Some("True")
                            })
                        })
                })
                .count();
            format!("{true_gates}/{}", gates.len())
        }
        _ => "<none>".to_string(),
    };

    vec![
        json!(name),
        json!(format!("{ready_containers}/{total_containers}")),
        json!(reason),
        json!(restarts_str),
        json!(age),
        json!(pod_ip),
        json!(node_name),
        json!(nominated_node),
        json!(readiness_gates),
    ]
}

fn deployment_table_cells(obj: &Value, now_secs: i64) -> Vec<Value> {
    let name = obj
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let desired = obj
        .pointer("/spec/replicas")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let ready = obj
        .pointer("/status/readyReplicas")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let updated = obj
        .pointer("/status/updatedReplicas")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let available = obj
        .pointer("/status/availableReplicas")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let age = translate_timestamp_since(
        obj.pointer("/metadata/creationTimestamp")
            .and_then(Value::as_str),
        now_secs,
    );
    let (containers, images) = template_containers_and_images(obj);
    let selector = format_selector_map(
        obj.pointer("/spec/selector/matchLabels")
            .and_then(Value::as_object),
    );
    vec![
        json!(name),
        json!(format!("{ready}/{desired}")),
        json!(updated.to_string()),
        json!(available.to_string()),
        json!(age),
        json!(containers),
        json!(images),
        json!(selector),
    ]
}

fn replicaset_table_cells(obj: &Value, now_secs: i64) -> Vec<Value> {
    let name = obj
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let desired = obj
        .pointer("/spec/replicas")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let current = obj
        .pointer("/status/replicas")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let ready = obj
        .pointer("/status/readyReplicas")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let age = translate_timestamp_since(
        obj.pointer("/metadata/creationTimestamp")
            .and_then(Value::as_str),
        now_secs,
    );
    let (containers, images) = template_containers_and_images(obj);
    let selector = format_selector_map(
        obj.pointer("/spec/selector/matchLabels")
            .and_then(Value::as_object),
    );
    vec![
        json!(name),
        json!(desired),
        json!(current),
        json!(ready),
        json!(age),
        json!(containers),
        json!(images),
        json!(selector),
    ]
}

fn service_table_cells(obj: &Value, now_secs: i64) -> Vec<Value> {
    let name = obj
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let svc_type = obj
        .pointer("/spec/type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("ClusterIP");
    let cluster_ip = obj
        .pointer("/spec/clusterIP")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("<none>");

    let external_ip = match svc_type {
        "ExternalName" => obj
            .pointer("/spec/externalName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("<none>")
            .to_string(),
        "LoadBalancer" => {
            let mut ips: Vec<String> = obj
                .pointer("/status/loadBalancer/ingress")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|ing| {
                            ing.get("ip")
                                .and_then(Value::as_str)
                                .or_else(|| ing.get("hostname").and_then(Value::as_str))
                                .filter(|s| !s.is_empty())
                                .map(ToString::to_string)
                        })
                        .collect()
                })
                .unwrap_or_default();
            if let Some(ext) = obj.pointer("/spec/externalIPs").and_then(Value::as_array) {
                for ip in ext.iter().filter_map(Value::as_str) {
                    ips.push(ip.to_string());
                }
            }
            if ips.is_empty() {
                "<pending>".to_string()
            } else {
                ips.join(",")
            }
        }
        _ => {
            let ips: Vec<&str> = obj
                .pointer("/spec/externalIPs")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if ips.is_empty() {
                "<none>".to_string()
            } else {
                ips.join(",")
            }
        }
    };

    let ports = match obj.pointer("/spec/ports").and_then(Value::as_array) {
        Some(list) if !list.is_empty() => list
            .iter()
            .map(|p| {
                let port = p.get("port").and_then(Value::as_i64).unwrap_or(0);
                let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("TCP");
                if let Some(np) = p.get("nodePort").and_then(Value::as_i64).filter(|&n| n > 0) {
                    format!("{port}:{np}/{proto}")
                } else {
                    format!("{port}/{proto}")
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        _ => "<none>".to_string(),
    };

    let age = translate_timestamp_since(
        obj.pointer("/metadata/creationTimestamp")
            .and_then(Value::as_str),
        now_secs,
    );
    let selector = format_selector_map(obj.pointer("/spec/selector").and_then(Value::as_object));
    vec![
        json!(name),
        json!(svc_type),
        json!(cluster_ip),
        json!(external_ip),
        json!(ports),
        json!(age),
        json!(selector),
    ]
}

fn node_table_cells(obj: &Value, now_secs: i64) -> Vec<Value> {
    let name = obj
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let ready_cond = obj
        .pointer("/status/conditions")
        .and_then(Value::as_array)
        .and_then(|conds| {
            conds
                .iter()
                .find(|c| c.get("type").and_then(Value::as_str) == Some("Ready"))
        });
    let mut status = match ready_cond
        .and_then(|c| c.get("status"))
        .and_then(Value::as_str)
    {
        Some("True") => "Ready".to_string(),
        Some("False") => "NotReady".to_string(),
        _ => "Unknown".to_string(),
    };
    if obj
        .pointer("/spec/unschedulable")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        status.push_str(",SchedulingDisabled");
    }

    let mut roles: Vec<String> = obj
        .pointer("/metadata/labels")
        .and_then(Value::as_object)
        .map(|labels| {
            labels
                .keys()
                .filter_map(|k| k.strip_prefix("node-role.kubernetes.io/"))
                .filter(|r| !r.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    roles.sort();
    roles.dedup();
    let roles_str = if roles.is_empty() {
        "<none>".to_string()
    } else {
        roles.join(",")
    };

    let age = translate_timestamp_since(
        obj.pointer("/metadata/creationTimestamp")
            .and_then(Value::as_str),
        now_secs,
    );
    let version = obj
        .pointer("/status/nodeInfo/kubeletVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    let find_addr = |addr_type: &str| -> &str {
        obj.pointer("/status/addresses")
            .and_then(Value::as_array)
            .and_then(|addrs| {
                addrs
                    .iter()
                    .find(|a| a.get("type").and_then(Value::as_str) == Some(addr_type))
                    .and_then(|a| a.get("address").and_then(Value::as_str))
            })
            .filter(|s| !s.is_empty())
            .unwrap_or("<none>")
    };
    let internal_ip = find_addr("InternalIP");
    let external_ip = find_addr("ExternalIP");
    let os_image = obj
        .pointer("/status/nodeInfo/osImage")
        .and_then(Value::as_str)
        .unwrap_or("");
    let kernel = obj
        .pointer("/status/nodeInfo/kernelVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    let runtime = obj
        .pointer("/status/nodeInfo/containerRuntimeVersion")
        .and_then(Value::as_str)
        .unwrap_or("");

    vec![
        json!(name),
        json!(status),
        json!(roles_str),
        json!(age),
        json!(version),
        json!(internal_ip),
        json!(external_ip),
        json!(os_image),
        json!(kernel),
        json!(runtime),
    ]
}

fn namespace_table_cells(obj: &Value, now_secs: i64) -> Vec<Value> {
    let name = obj
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let status = obj
        .pointer("/status/phase")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("Active");
    let age = translate_timestamp_since(
        obj.pointer("/metadata/creationTimestamp")
            .and_then(Value::as_str),
        now_secs,
    );
    vec![json!(name), json!(status), json!(age)]
}

fn event_table_cells(obj: &Value, now_secs: i64) -> Vec<Value> {
    let last_ts = obj
        .get("lastTimestamp")
        .and_then(Value::as_str)
        .or_else(|| obj.get("eventTime").and_then(Value::as_str))
        .or_else(|| {
            obj.pointer("/metadata/creationTimestamp")
                .and_then(Value::as_str)
        });
    let first_ts = obj
        .get("firstTimestamp")
        .and_then(Value::as_str)
        .or_else(|| obj.get("eventTime").and_then(Value::as_str))
        .or_else(|| {
            obj.pointer("/metadata/creationTimestamp")
                .and_then(Value::as_str)
        });
    let last_seen = translate_timestamp_since(last_ts, now_secs);
    let first_seen = translate_timestamp_since(first_ts, now_secs);
    let ev_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    let reason = obj.get("reason").and_then(Value::as_str).unwrap_or("");
    let inv_kind = obj
        .pointer("/involvedObject/kind")
        .and_then(Value::as_str)
        .unwrap_or("");
    let inv_name = obj
        .pointer("/involvedObject/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let object = if inv_kind.is_empty() {
        inv_name.to_string()
    } else {
        format!("{}/{inv_name}", inv_kind.to_ascii_lowercase())
    };
    let subobject = obj
        .pointer("/involvedObject/fieldPath")
        .and_then(Value::as_str)
        .unwrap_or("");
    let source = obj
        .pointer("/source/component")
        .and_then(Value::as_str)
        .or_else(|| obj.get("reportingComponent").and_then(Value::as_str))
        .unwrap_or("");
    let message = obj.get("message").and_then(Value::as_str).unwrap_or("");
    let count = obj
        .get("count")
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .to_string();
    let name = obj
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");

    vec![
        json!(last_seen),
        json!(ev_type),
        json!(reason),
        json!(object),
        json!(subobject),
        json!(source),
        json!(message),
        json!(first_seen),
        json!(count),
        json!(name),
    ]
}

fn table_column_definitions_for_kind(kind: Option<&str>) -> Vec<Value> {
    match kind {
        Some("Pod") => vec![
            col_def(
                "Name",
                "string",
                "name",
                "Name must be unique within a namespace.",
                0,
            ),
            col_def(
                "Ready",
                "string",
                "",
                "The aggregate readiness state of this pod for accepting traffic.",
                0,
            ),
            col_def(
                "Status",
                "string",
                "",
                "The aggregate status of the containers in this pod.",
                0,
            ),
            col_def(
                "Restarts",
                "string",
                "",
                "The number of times the containers in this pod have been restarted and when the last container in this pod has restarted.",
                0,
            ),
            col_def(
                "Age",
                "string",
                "",
                "CreationTimestamp is a timestamp representing the server time when this object was created.",
                0,
            ),
            col_def("IP", "string", "", "IP address allocated to the pod.", 1),
            col_def(
                "Node",
                "string",
                "",
                "NodeName is a request to schedule this pod onto a specific node.",
                1,
            ),
            col_def(
                "Nominated Node",
                "string",
                "",
                "nominatedNodeName is set only when this pod preempts other pods on the node.",
                1,
            ),
            col_def(
                "Readiness Gates",
                "string",
                "",
                "If specified, all readiness gates will be evaluated for pod readiness.",
                1,
            ),
        ],
        Some("Deployment") => vec![
            col_def(
                "Name",
                "string",
                "name",
                "Name must be unique within a namespace.",
                0,
            ),
            col_def(
                "Ready",
                "string",
                "",
                "Number of the pod with ready state",
                0,
            ),
            col_def(
                "Up-to-date",
                "string",
                "",
                "Total number of non-terminated pods targeted by this deployment that have the desired template spec.",
                0,
            ),
            col_def(
                "Available",
                "string",
                "",
                "Total number of available pods targeted by this deployment.",
                0,
            ),
            col_def(
                "Age",
                "string",
                "",
                "CreationTimestamp is a timestamp representing the server time when this object was created.",
                0,
            ),
            col_def(
                "Containers",
                "string",
                "",
                "Names of each container in the template.",
                1,
            ),
            col_def(
                "Images",
                "string",
                "",
                "Images referenced by each container in the template.",
                1,
            ),
            col_def("Selector", "string", "", "Label selector for pods.", 1),
        ],
        Some("ReplicaSet") => vec![
            col_def(
                "Name",
                "string",
                "name",
                "Name must be unique within a namespace.",
                0,
            ),
            col_def(
                "Desired",
                "integer",
                "",
                "Replicas is the number of desired replicas.",
                0,
            ),
            col_def(
                "Current",
                "integer",
                "",
                "Replicas is the most recently observed number of replicas.",
                0,
            ),
            col_def(
                "Ready",
                "integer",
                "",
                "The number of ready replicas for this replica set.",
                0,
            ),
            col_def(
                "Age",
                "string",
                "",
                "CreationTimestamp is a timestamp representing the server time when this object was created.",
                0,
            ),
            col_def(
                "Containers",
                "string",
                "",
                "Names of each container in the template.",
                1,
            ),
            col_def(
                "Images",
                "string",
                "",
                "Images referenced by each container in the template.",
                1,
            ),
            col_def(
                "Selector",
                "string",
                "",
                "Selector is a label query over pods that should match the replica count.",
                1,
            ),
        ],
        Some("Service") => vec![
            col_def(
                "Name",
                "string",
                "name",
                "Name must be unique within a namespace.",
                0,
            ),
            col_def(
                "Type",
                "string",
                "",
                "type determines how the Service is exposed.",
                0,
            ),
            col_def(
                "Cluster-IP",
                "string",
                "",
                "clusterIP is the IP address of the service.",
                0,
            ),
            col_def(
                "External-IP",
                "string",
                "",
                "externalIPs is a list of IP addresses for which nodes in the cluster will also accept traffic for this service.",
                0,
            ),
            col_def(
                "Port(s)",
                "string",
                "",
                "The list of ports that are exposed by this service.",
                0,
            ),
            col_def(
                "Age",
                "string",
                "",
                "CreationTimestamp is a timestamp representing the server time when this object was created.",
                0,
            ),
            col_def(
                "Selector",
                "string",
                "",
                "Route service traffic to pods with label keys and values matching this selector.",
                1,
            ),
        ],
        Some("Node") => vec![
            col_def(
                "Name",
                "string",
                "name",
                "Name must be unique within a namespace.",
                0,
            ),
            col_def("Status", "string", "", "The status of the node", 0),
            col_def("Roles", "string", "", "The roles of the node", 0),
            col_def(
                "Age",
                "string",
                "",
                "CreationTimestamp is a timestamp representing the server time when this object was created.",
                0,
            ),
            col_def(
                "Version",
                "string",
                "",
                "Kubelet Version reported by the node.",
                0,
            ),
            col_def(
                "Internal-IP",
                "string",
                "",
                "List of addresses reachable to the node.",
                1,
            ),
            col_def(
                "External-IP",
                "string",
                "",
                "List of addresses reachable to the node.",
                1,
            ),
            col_def(
                "OS-Image",
                "string",
                "",
                "OS Image reported by the node.",
                1,
            ),
            col_def(
                "Kernel-Version",
                "string",
                "",
                "Kernel Version reported by the node.",
                1,
            ),
            col_def(
                "Container-Runtime",
                "string",
                "",
                "ContainerRuntime Version reported by the node.",
                1,
            ),
        ],
        Some("Namespace") => vec![
            col_def(
                "Name",
                "string",
                "name",
                "Name must be unique within a namespace.",
                0,
            ),
            col_def("Status", "string", "", "The status of the namespace", 0),
            col_def(
                "Age",
                "string",
                "",
                "CreationTimestamp is a timestamp representing the server time when this object was created.",
                0,
            ),
        ],
        Some("Event") => vec![
            col_def(
                "Last Seen",
                "string",
                "",
                "The time at which the most recent occurrence of this event was recorded.",
                0,
            ),
            col_def(
                "Type",
                "string",
                "",
                "Type of this event (Normal, Warning).",
                0,
            ),
            col_def(
                "Reason",
                "string",
                "",
                "This should be a short, machine understandable string that gives the reason for the transition.",
                0,
            ),
            col_def(
                "Object",
                "string",
                "",
                "The object that this event is about.",
                0,
            ),
            col_def(
                "Subobject",
                "string",
                "",
                "If referring to a piece of an object instead of an entire object, this string should contain a valid JSON/Go field access statement.",
                1,
            ),
            col_def(
                "Source",
                "string",
                "",
                "The component reporting this event.",
                1,
            ),
            col_def(
                "Message",
                "string",
                "",
                "A human-readable description of the status of this operation.",
                0,
            ),
            col_def(
                "First Seen",
                "string",
                "",
                "The time at which the event was first recorded.",
                1,
            ),
            col_def(
                "Count",
                "string",
                "",
                "The number of times this event has occurred.",
                1,
            ),
            col_def(
                "Name",
                "string",
                "name",
                "Name must be unique within a namespace.",
                1,
            ),
        ],
        _ => vec![
            col_def(
                "Name",
                "string",
                "name",
                "Name must be unique within a namespace.",
                0,
            ),
            col_def(
                "Created At",
                "date",
                "",
                "CreationTimestamp is a timestamp representing the server time when this object was created.",
                0,
            ),
        ],
    }
}

/// Renders one or more Kubernetes objects into a `meta.k8s.io/v1` `Table` using
/// upstream Kubernetes `pkg/printers/internalversion/printers.go` column definitions.
pub(crate) fn build_table_response(
    kind_hint: Option<&str>,
    objects: &[Value],
    resource_version: u64,
    continue_token: Option<&str>,
    remaining_item_count: Option<usize>,
) -> Value {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    build_table_response_at(
        kind_hint,
        objects,
        resource_version,
        continue_token,
        remaining_item_count,
        now_secs,
    )
}

fn build_table_response_at(
    kind_hint: Option<&str>,
    objects: &[Value],
    resource_version: u64,
    continue_token: Option<&str>,
    remaining_item_count: Option<usize>,
    now_secs: i64,
) -> Value {
    let mut meta = Map::new();
    meta.insert(
        "resourceVersion".to_string(),
        Value::String(resource_version.to_string()),
    );
    if let Some(tok) = continue_token {
        meta.insert("continue".to_string(), Value::String(tok.to_string()));
    }
    if let Some(rem) = remaining_item_count {
        meta.insert("remainingItemCount".to_string(), json!(rem));
    }

    let resolved_kind = kind_hint.or_else(|| {
        objects
            .first()
            .and_then(|o| o.get("kind"))
            .and_then(Value::as_str)
    });

    let column_definitions = table_column_definitions_for_kind(resolved_kind);

    let rows: Vec<Value> = objects
        .iter()
        .map(|obj| {
            let cells = match resolved_kind {
                Some("Pod") => pod_table_cells(obj, now_secs),
                Some("Deployment") => deployment_table_cells(obj, now_secs),
                Some("ReplicaSet") => replicaset_table_cells(obj, now_secs),
                Some("Service") => service_table_cells(obj, now_secs),
                Some("Node") => node_table_cells(obj, now_secs),
                Some("Namespace") => namespace_table_cells(obj, now_secs),
                Some("Event") => event_table_cells(obj, now_secs),
                _ => {
                    let name = obj
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let created = obj
                        .pointer("/metadata/creationTimestamp")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    vec![json!(name), json!(created)]
                }
            };
            json!({
                "cells": cells,
                "object": obj,
            })
        })
        .collect();

    json!({
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "metadata": Value::Object(meta),
        "columnDefinitions": column_definitions,
        "rows": rows,
    })
}

/// Parses the `dryRun` query parameter (`?dryRun=All`).
pub(crate) fn parse_dry_run(query: &HashMap<String, String>) -> Result<bool, String> {
    match query.get("dryRun").map(String::as_str) {
        None | Some("") => Ok(false),
        Some("All") => Ok(true),
        Some(other) => Err(format!(
            "invalid dryRun value \"{other}\": supported values are \"All\""
        )),
    }
}

const ALLOWED_METADATA_FIELDS: &[&str] = &[
    "name",
    "generateName",
    "namespace",
    "selfLink",
    "uid",
    "resourceVersion",
    "generation",
    "creationTimestamp",
    "deletionTimestamp",
    "deletionGracePeriodSeconds",
    "labels",
    "annotations",
    "ownerReferences",
    "finalizers",
    "managedFields",
];

fn allowed_top_level_fields(kind: &str) -> &'static [&'static str] {
    match kind {
        "ConfigMap" => &[
            "apiVersion",
            "kind",
            "metadata",
            "data",
            "binaryData",
            "immutable",
        ],
        "Secret" => &[
            "apiVersion",
            "kind",
            "metadata",
            "data",
            "stringData",
            "type",
            "immutable",
        ],
        "Endpoints" => &["apiVersion", "kind", "metadata", "subsets"],
        "EndpointSlice" => &[
            "apiVersion",
            "kind",
            "metadata",
            "addressType",
            "endpoints",
            "ports",
        ],
        "ServiceAccount" => &[
            "apiVersion",
            "kind",
            "metadata",
            "secrets",
            "imagePullSecrets",
            "automountServiceAccountToken",
        ],
        "ValidatingWebhookConfiguration" | "MutatingWebhookConfiguration" => {
            &["apiVersion", "kind", "metadata", "webhooks"]
        }
        "Role" | "ClusterRole" => &["apiVersion", "kind", "metadata", "rules", "aggregationRule"],
        "RoleBinding" | "ClusterRoleBinding" => {
            &["apiVersion", "kind", "metadata", "subjects", "roleRef"]
        }
        "ClusterTrustBundle" => &[
            "apiVersion",
            "kind",
            "metadata",
            "spec",
            "signerName",
            "trustBundle",
        ],
        "PriorityClass" => &[
            "apiVersion",
            "kind",
            "metadata",
            "value",
            "globalDefault",
            "description",
            "preemptionPolicy",
        ],
        "ControllerRevision" => &["apiVersion", "kind", "metadata", "data", "revision"],
        "Event" => &[
            "apiVersion",
            "kind",
            "metadata",
            "involvedObject",
            "regarding",
            "reason",
            "message",
            "note",
            "source",
            "deprecatedSource",
            "firstTimestamp",
            "deprecatedFirstTimestamp",
            "lastTimestamp",
            "deprecatedLastTimestamp",
            "count",
            "deprecatedCount",
            "type",
            "eventTime",
            "series",
            "action",
            "related",
            "reportingComponent",
            "reportingController",
            "reportingInstance",
        ],
        _ => &["apiVersion", "kind", "metadata", "spec", "status"],
    }
}

fn allowed_spec_fields(kind: &str) -> Option<&'static [&'static str]> {
    match kind {
        "Pod" => Some(&[
            "volumes",
            "initContainers",
            "containers",
            "ephemeralContainers",
            "restartPolicy",
            "terminationGracePeriodSeconds",
            "activeDeadlineSeconds",
            "dnsPolicy",
            "nodeSelector",
            "serviceAccountName",
            "serviceAccount",
            "automountServiceAccountToken",
            "nodeName",
            "hostNetwork",
            "hostPID",
            "hostIPC",
            "shareProcessNamespace",
            "securityContext",
            "imagePullSecrets",
            "hostname",
            "subdomain",
            "affinity",
            "schedulerName",
            "tolerations",
            "hostAliases",
            "priorityClassName",
            "priority",
            "dnsConfig",
            "readinessGates",
            "runtimeClassName",
            "enableServiceLinks",
            "preemptionPolicy",
            "overhead",
            "topologySpreadConstraints",
            "setHostnameAsFQDN",
            "os",
            "hostUsers",
            "schedulingGates",
            "resourceClaims",
            "resources",
        ]),
        "Service" => Some(&[
            "ports",
            "selector",
            "clusterIP",
            "clusterIPs",
            "type",
            "externalIPs",
            "sessionAffinity",
            "loadBalancerIP",
            "loadBalancerSourceRanges",
            "externalName",
            "externalTrafficPolicy",
            "healthCheckNodePort",
            "publishNotReadyAddresses",
            "sessionAffinityConfig",
            "ipFamilies",
            "ipFamilyPolicy",
            "allocateLoadBalancerNodePorts",
            "loadBalancerClass",
            "internalTrafficPolicy",
            "trafficDistribution",
        ]),
        "Deployment" => Some(&[
            "replicas",
            "selector",
            "template",
            "strategy",
            "minReadySeconds",
            "revisionHistoryLimit",
            "paused",
            "progressDeadlineSeconds",
        ]),
        "ReplicaSet" => Some(&["replicas", "minReadySeconds", "selector", "template"]),
        "StatefulSet" => Some(&[
            "replicas",
            "selector",
            "template",
            "volumeClaimTemplates",
            "serviceName",
            "podManagementPolicy",
            "updateStrategy",
            "revisionHistoryLimit",
            "minReadySeconds",
            "persistentVolumeClaimRetentionPolicy",
            "ordinals",
        ]),
        "DaemonSet" => Some(&[
            "selector",
            "template",
            "updateStrategy",
            "minReadySeconds",
            "revisionHistoryLimit",
        ]),
        "Job" => Some(&[
            "parallelism",
            "completions",
            "activeDeadlineSeconds",
            "podFailurePolicy",
            "successPolicy",
            "backoffLimit",
            "backoffLimitPerIndex",
            "maxFailedIndexes",
            "selector",
            "manualSelector",
            "template",
            "ttlSecondsAfterFinished",
            "completionMode",
            "suspend",
            "podReplacementPolicy",
            "managedBy",
        ]),
        "CronJob" => Some(&[
            "schedule",
            "timeZone",
            "startingDeadlineSeconds",
            "concurrencyPolicy",
            "suspend",
            "jobTemplate",
            "successfulJobsHistoryLimit",
            "failedJobsHistoryLimit",
        ]),
        "LimitRange" => Some(&["limits"]),
        "ResourceQuota" => Some(&["hard", "scopes", "scopeSelector"]),
        _ => None,
    }
}

/// Scans raw JSON bytes and returns the first duplicate object key encountered at any nesting depth.
pub(crate) fn find_duplicate_json_keys(raw: &[u8]) -> Vec<String> {
    fn skip_ws(b: &[u8], i: &mut usize) {
        while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
            *i += 1;
        }
    }
    fn parse_string(b: &[u8], i: &mut usize) -> Option<String> {
        if *i >= b.len() || b[*i] != b'"' {
            return None;
        }
        *i += 1;
        let start = *i;
        let mut has_escape = false;
        while *i < b.len() {
            match b[*i] {
                b'\\' => {
                    has_escape = true;
                    *i += 2;
                }
                b'"' => {
                    let slice = &b[start..*i];
                    *i += 1;
                    if !has_escape {
                        return Some(String::from_utf8_lossy(slice).into_owned());
                    }
                    let quoted = format!("\"{}\"", String::from_utf8_lossy(slice));
                    return serde_json::from_str::<String>(&quoted).ok();
                }
                _ => *i += 1,
            }
        }
        None
    }
    fn scan_value(b: &[u8], i: &mut usize, prefix: &str, dups: &mut Vec<String>) {
        skip_ws(b, i);
        if *i >= b.len() {
            return;
        }
        match b[*i] {
            b'{' => {
                *i += 1;
                let mut seen = std::collections::HashSet::new();
                loop {
                    skip_ws(b, i);
                    if *i >= b.len() {
                        return;
                    }
                    if b[*i] == b'}' {
                        *i += 1;
                        return;
                    }
                    let Some(key) = parse_string(b, i) else {
                        return;
                    };
                    let full_key = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    if !seen.insert(key) {
                        dups.push(full_key.clone());
                    }
                    skip_ws(b, i);
                    if *i < b.len() && b[*i] == b':' {
                        *i += 1;
                    } else {
                        return;
                    }
                    scan_value(b, i, &full_key, dups);
                    skip_ws(b, i);
                    if *i < b.len() && b[*i] == b',' {
                        *i += 1;
                    } else if *i < b.len() && b[*i] == b'}' {
                        *i += 1;
                        return;
                    } else {
                        return;
                    }
                }
            }
            b'[' => {
                *i += 1;
                let mut idx = 0usize;
                loop {
                    skip_ws(b, i);
                    if *i >= b.len() {
                        return;
                    }
                    if b[*i] == b']' {
                        *i += 1;
                        return;
                    }
                    let elem_prefix = format!("{prefix}[{idx}]");
                    scan_value(b, i, &elem_prefix, dups);
                    idx += 1;
                    skip_ws(b, i);
                    if *i < b.len() && b[*i] == b',' {
                        *i += 1;
                    } else if *i < b.len() && b[*i] == b']' {
                        *i += 1;
                        return;
                    } else {
                        return;
                    }
                }
            }
            b'"' => {
                let _ = parse_string(b, i);
            }
            _ => {
                while *i < b.len()
                    && !matches!(b[*i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    *i += 1;
                }
            }
        }
    }
    let mut i = 0usize;
    let mut dups = Vec::new();
    scan_value(raw, &mut i, "", &mut dups);
    dups
}

/// Lightweight duplicate mapping-key detector for block-style YAML payloads (e.g. Server-Side Apply).
/// Returns `(line_number, key_name, full_dotted_path)` tuples; `line_number` is 1-indexed for YAML.
fn find_duplicate_yaml_keys(raw: &[u8]) -> Vec<(Option<usize>, String, String)> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return Vec::new();
    };
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return find_duplicate_json_keys(raw)
            .into_iter()
            .map(|full| {
                let short = full.rsplit('.').next().unwrap_or(&full).to_string();
                (None, short, full)
            })
            .collect();
    }
    let mut dups = Vec::new();
    // Stack of (indent_columns, prefix, last_key_full_path, seen_keys_at_level)
    let mut stack: Vec<(usize, String, String, std::collections::HashSet<String>)> = Vec::new();
    let mut block_scalar_indent: Option<usize> = None;

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = line.trim_end();
        if stripped.trim().is_empty() || stripped.trim_start().starts_with('#') {
            continue;
        }
        let indent = stripped.bytes().take_while(|&b| b == b' ').count();
        if let Some(bs_indent) = block_scalar_indent {
            if indent > bs_indent {
                continue;
            }
            block_scalar_indent = None;
        }
        let content = &stripped[indent..];
        let (eff_indent, item_content, is_seq_item) = if let Some(rest) = content.strip_prefix("- ")
        {
            (indent + 2, rest.trim_start(), true)
        } else if content == "-" {
            while stack.last().is_some_and(|(ind, _, _, _)| *ind > indent) {
                stack.pop();
            }
            continue;
        } else {
            (indent, content, false)
        };
        if is_seq_item {
            while stack
                .last()
                .is_some_and(|(ind, _, _, _)| *ind >= eff_indent)
            {
                stack.pop();
            }
            let parent_prefix = stack
                .last()
                .map(|(_, _, lk, _)| lk.clone())
                .unwrap_or_default();
            stack.push((
                eff_indent,
                parent_prefix,
                String::new(),
                std::collections::HashSet::new(),
            ));
        } else {
            while stack.last().is_some_and(|(ind, _, _, _)| *ind > eff_indent) {
                stack.pop();
            }
            if stack.last().is_none_or(|(ind, _, _, _)| *ind < eff_indent) {
                let parent_prefix = stack
                    .last()
                    .map(|(_, _, lk, _)| lk.clone())
                    .unwrap_or_default();
                stack.push((
                    eff_indent,
                    parent_prefix,
                    String::new(),
                    std::collections::HashSet::new(),
                ));
            }
        }
        let Some((raw_key, val_part)) = item_content.split_once(':') else {
            continue;
        };
        if !val_part.is_empty() && !val_part.starts_with(' ') && !val_part.starts_with('\t') {
            continue;
        }
        let key = raw_key
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_string();
        if key.is_empty() {
            continue;
        }
        if let Some((_, parent_prefix, last_key, seen)) = stack.last_mut() {
            let full_key = if parent_prefix.is_empty() {
                key.clone()
            } else {
                format!("{parent_prefix}.{key}")
            };
            *last_key = full_key.clone();
            if !seen.insert(key.clone()) {
                dups.push((Some(line_no), key, full_key));
            }
            let v_trim = val_part.trim();
            if matches!(v_trim, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
                block_scalar_indent = Some(eff_indent);
            }
        }
    }
    dups
}

/// Validates an object when `?fieldValidation=Strict` is requested.
/// Rejects unknown top-level fields, unknown `metadata` fields (including embedded objects),
/// unknown `spec` fields on well-known typed kinds, and duplicate JSON/YAML keys.
pub(crate) fn validate_strict_fields(
    query: &HashMap<String, String>,
    obj: &Value,
    meta: &ResourceMeta,
    raw_json: Option<&[u8]>,
    crd_schema: Option<Option<&Value>>,
    is_apply: bool,
) -> Result<(), String> {
    let mode = query
        .get("fieldValidation")
        .map(String::as_str)
        .unwrap_or("Ignore");
    match mode {
        "" | "Ignore" | "Warn" => return Ok(()),
        "Strict" => {}
        other => {
            return Err(format!(
                "invalid fieldValidation value \"{other}\": must be Ignore, Warn, or Strict"
            ));
        }
    }

    fn fmt_unknown(path: &str, is_apply: bool) -> String {
        if is_apply {
            format!(".{path}: field not declared in schema")
        } else {
            format!("unknown field \"{path}\"")
        }
    }

    fn validate_crd_unknown_fields(
        val: &Value,
        schema: &Value,
        path: &str,
        is_root: bool,
        is_apply: bool,
        errors: &mut Vec<String>,
    ) {
        let Some(s_obj) = schema.as_object() else {
            return;
        };
        let is_embedded = s_obj
            .get("x-kubernetes-embedded-resource")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if is_embedded && let Some(md) = val.get("metadata").and_then(Value::as_object) {
            for mk in md.keys() {
                if !ALLOWED_METADATA_FIELDS.contains(&mk.as_str()) {
                    let mp = if path.is_empty() {
                        format!("metadata.{mk}")
                    } else {
                        format!("{path}.metadata.{mk}")
                    };
                    errors.push(fmt_unknown(&mp, is_apply));
                }
            }
        }
        if s_obj
            .get("x-kubernetes-preserve-unknown-fields")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return;
        }
        match val {
            Value::Object(map) => {
                let props = s_obj.get("properties").and_then(Value::as_object);
                let add_props = s_obj.get("additionalProperties");
                let allows_additional =
                    matches!(add_props, Some(Value::Bool(true)) | Some(Value::Object(_)));
                for (k, v) in map {
                    let child_path = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    if (is_root || is_embedded)
                        && matches!(k.as_str(), "apiVersion" | "kind" | "metadata")
                    {
                        continue;
                    }
                    if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                        validate_crd_unknown_fields(
                            v,
                            prop_schema,
                            &child_path,
                            false,
                            is_apply,
                            errors,
                        );
                    } else if let Some(Value::Object(_)) = add_props
                        && let Some(ap_schema) = add_props
                    {
                        validate_crd_unknown_fields(
                            v,
                            ap_schema,
                            &child_path,
                            false,
                            is_apply,
                            errors,
                        );
                    } else if !allows_additional && props.is_some() {
                        errors.push(fmt_unknown(&child_path, is_apply));
                    }
                }
            }
            Value::Array(arr) => {
                if let Some(item_schema) = s_obj.get("items") {
                    for (idx, item) in arr.iter().enumerate() {
                        let elem_path = format!("{path}[{idx}]");
                        validate_crd_unknown_fields(
                            item,
                            item_schema,
                            &elem_path,
                            false,
                            is_apply,
                            errors,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    let mut errors: Vec<String> = Vec::new();
    let Some(root) = obj.as_object() else {
        return Err("request body must be a JSON object".to_string());
    };

    if let Some(schema_opt) = crd_schema {
        if let Some(schema) = schema_opt {
            validate_crd_unknown_fields(obj, schema, "", true, is_apply, &mut errors);
        }
    } else {
        let allowed_top = allowed_top_level_fields(&meta.kind);
        for key in root.keys() {
            if !allowed_top.contains(&key.as_str()) {
                errors.push(fmt_unknown(key, is_apply));
            }
        }
    }

    if let Some(md) = root.get("metadata").and_then(Value::as_object) {
        for key in md.keys() {
            if !ALLOWED_METADATA_FIELDS.contains(&key.as_str()) {
                errors.push(fmt_unknown(&format!("metadata.{key}"), is_apply));
            }
        }
    }

    if crd_schema.is_none()
        && let Some(allowed_spec) = allowed_spec_fields(&meta.kind)
        && let Some(spec) = root.get("spec").and_then(Value::as_object)
    {
        for key in spec.keys() {
            if !allowed_spec.contains(&key.as_str()) {
                errors.push(fmt_unknown(&format!("spec.{key}"), is_apply));
            }
        }
        if let Some(tmpl) = spec.get("template").and_then(Value::as_object) {
            if let Some(tmd) = tmpl.get("metadata").and_then(Value::as_object) {
                for key in tmd.keys() {
                    if !ALLOWED_METADATA_FIELDS.contains(&key.as_str()) {
                        errors.push(fmt_unknown(
                            &format!("spec.template.metadata.{key}"),
                            is_apply,
                        ));
                    }
                }
            }
            if let Some(tspec) = tmpl.get("spec").and_then(Value::as_object)
                && let Some(pod_spec_fields) = allowed_spec_fields("Pod")
            {
                for key in tspec.keys() {
                    if !pod_spec_fields.contains(&key.as_str()) {
                        errors.push(fmt_unknown(&format!("spec.template.spec.{key}"), is_apply));
                    }
                }
            }
        }
    }

    if let Some(raw) = raw_json {
        for (line_no, short_key, full_path) in find_duplicate_yaml_keys(raw) {
            if is_apply && let Some(line) = line_no {
                errors.push(format!(
                    "line {line}: key \"{short_key}\" already set in map"
                ));
            } else {
                errors.push(format!("duplicate field \"{full_path}\""));
            }
        }
    }

    if !errors.is_empty() {
        return Err(format!("strict decoding error: {}", errors.join(", ")));
    }

    Ok(())
}

pub(crate) const DEFAULT_CONTINUE_TOKEN_TTL_SECS: u64 = 30;

pub(crate) fn continue_token_ttl_secs() -> u64 {
    std::env::var("TACHYK_CONTINUE_TOKEN_TTL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_CONTINUE_TOKEN_TTL_SECS)
}

pub(crate) fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ContinueToken {
    pub(crate) v: u8,
    pub(crate) rv: u64,
    pub(crate) offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ts: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_key: Option<String>,
}

/// Encodes a base64url list pagination continue token with timestamp and optional last-key marker.
pub(crate) fn encode_continue_token_with_key(
    rv: u64,
    offset: usize,
    last_key: Option<String>,
    ts_secs: u64,
) -> String {
    let page_token = ContinueToken {
        v: 1,
        rv,
        offset,
        ts: Some(ts_secs),
        last_key,
    };
    let bytes = serde_json::to_vec(&page_token).unwrap_or_default();
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Encodes a deterministic base64url list pagination page_token.
#[cfg(test)]
pub(crate) fn encode_continue_token(rv: u64, offset: usize) -> String {
    encode_continue_token_with_key(rv, offset, None, current_unix_secs())
}

/// Decodes a list pagination continue token in full.
pub(crate) fn decode_continue_token_full(token: &str) -> Result<ContinueToken, String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| "the continue parameter passed was malformed or expired".to_string())?;
    let page_token: ContinueToken = serde_json::from_slice(&bytes)
        .map_err(|_| "the continue parameter passed was malformed or expired".to_string())?;
    if page_token.v != 1 {
        return Err("the continue parameter version is unsupported or expired".to_string());
    }
    Ok(page_token)
}

/// Returns true when the continue token has aged past the compaction TTL window.
pub(crate) fn is_continue_token_expired(tok: &ContinueToken, now_secs: u64, ttl_secs: u64) -> bool {
    tok.ts
        .is_some_and(|issued| now_secs.saturating_sub(issued) >= ttl_secs)
}

/// Decodes a list pagination page_token. Returns `Err` (mapped to 410 Gone) if malformed or expired.
#[cfg(test)]
pub(crate) fn decode_continue_token(token: &str) -> Result<(u64, usize), String> {
    let pt = decode_continue_token_full(token)?;
    Ok((pt.rv, pt.offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continue_token_roundtrip_and_rejection() {
        let tok = encode_continue_token(42, 10);
        assert_eq!(decode_continue_token(&tok).unwrap(), (42, 10));
        assert!(decode_continue_token("not-valid-base64!!!").is_err());
        assert!(decode_continue_token(&URL_SAFE_NO_PAD.encode(b"{}")).is_err());

        let keyed = encode_continue_token_with_key(99, 40, Some("ns/item-0039".to_string()), 1000);
        let decoded = decode_continue_token_full(&keyed).unwrap();
        assert_eq!(decoded.rv, 99);
        assert_eq!(decoded.offset, 40);
        assert_eq!(decoded.last_key.as_deref(), Some("ns/item-0039"));
        assert!(!is_continue_token_expired(&decoded, 1029, 30));
        assert!(is_continue_token_expired(&decoded, 1030, 30));
    }

    #[test]
    fn strict_field_validation_rejects_unknown_fields() {
        let mut q = HashMap::new();
        q.insert("fieldValidation".to_string(), "Strict".to_string());
        let meta = crate::resources::lookup_builtin_resource("v1", "configmaps").unwrap();

        let valid = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "cm1", "labels": { "a": "b" } },
            "data": { "k": "v" }
        });
        assert!(validate_strict_fields(&q, &valid, &meta, None, None, false).is_ok());

        let bad_top = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "cm1" },
            "unknownBogusField": 123
        });
        assert!(validate_strict_fields(&q, &bad_top, &meta, None, None, false).is_err());

        let yaml_dup = b"apiVersion: mygroup.example.com/v1beta1\nkind: Foo\nmetadata:\n  name: mytest\nspec:\n  foo: foo1\n  foo: foo2\n";
        let preserve_schema =
            json!({ "type": "object", "x-kubernetes-preserve-unknown-fields": true });
        let yaml_err = validate_strict_fields(
            &q,
            &valid,
            &meta,
            Some(yaml_dup),
            Some(Some(&preserve_schema)),
            false,
        )
        .unwrap_err();
        assert!(
            yaml_err.contains("duplicate field \"spec.foo\""),
            "got: {yaml_err}"
        );

        let crd_schema = json!({
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "embedded": {
                            "type": "object",
                            "x-kubernetes-embedded-resource": true,
                            "x-kubernetes-preserve-unknown-fields": true
                        }
                    }
                }
            }
        });
        let bad_cr = json!({
            "apiVersion": "ex.io/v1",
            "kind": "Widget",
            "metadata": { "name": "w1" },
            "spec": {
                "extraNested": 1,
                "embedded": {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": { "name": "cm", "unknownMeta": "bad" }
                }
            }
        });
        let cr_err =
            validate_strict_fields(&q, &bad_cr, &meta, None, Some(Some(&crd_schema)), false)
                .unwrap_err();
        assert!(
            cr_err.contains("unknown field \"spec.extraNested\""),
            "got: {cr_err}"
        );
        assert!(
            cr_err.contains("unknown field \"spec.embedded.metadata.unknownMeta\""),
            "got: {cr_err}"
        );

        let bad_meta = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "cm1", "bogusMeta": true }
        });
        assert!(validate_strict_fields(&q, &bad_meta, &meta, None, None, false).is_err());

        // Duplicate JSON keys and unknown nested spec fields must be rejected in Strict mode.
        let dup_raw =
            br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm1","name":"cm1"}}"#;
        assert!(validate_strict_fields(&q, &valid, &meta, Some(dup_raw), None, false).is_err());

        let pod_meta = crate::resources::lookup_builtin_resource("v1", "pods").unwrap();
        let bad_pod_spec = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p1" },
            "spec": { "containers": [], "nonExistentSpecField": true }
        });
        assert!(validate_strict_fields(&q, &bad_pod_spec, &pod_meta, None, None, false).is_err());

        // Combined duplicate + unknown field must report both errors.
        let both_raw = br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm","badMeta":1},"extraTop":1,"data":{"a":"1","a":"2"}}"#;
        let both_val: Value = serde_json::from_slice(both_raw).unwrap();
        let err =
            validate_strict_fields(&q, &both_val, &meta, Some(both_raw), None, false).unwrap_err();
        assert!(err.contains("duplicate field"), "missing duplicate: {err}");
        assert!(
            err.contains("unknown field \"extraTop\""),
            "missing unknown top: {err}"
        );
        assert!(
            err.contains("unknown field \"metadata.badMeta\""),
            "missing unknown metadata: {err}"
        );

        // CRD with x-kubernetes-preserve-unknown-fields: true allows arbitrary top-level fields.
        let crd_schema = json!({
            "type": "object",
            "x-kubernetes-preserve-unknown-fields": true
        });
        let cr = json!({
            "apiVersion": "example.com/v1",
            "kind": "Widget",
            "metadata": { "name": "w1" },
            "a": { "b": [{ "c": "d" }] }
        });
        assert!(
            validate_strict_fields(&q, &cr, &meta, None, Some(Some(&crd_schema)), false).is_ok()
        );
    }

    #[test]
    fn accepts_only_table_distinguishes_fallback_media_types() {
        assert!(accepts_only_table(Some(
            "application/json;as=Table;v=v1;g=meta.k8s.io"
        )));
        assert!(!accepts_only_table(Some(
            "application/json;as=Table;v=v1;g=meta.k8s.io, application/json"
        )));
        assert!(!accepts_only_table(Some("application/json")));
        assert!(!accepts_only_table(None));
    }

    #[test]
    fn strict_field_validation_order_and_apply_formatting() {
        let mut q = HashMap::new();
        q.insert("fieldValidation".to_string(), "Strict".to_string());
        let deploy_meta =
            crate::resources::lookup_builtin_resource("apps/v1", "deployments").unwrap();
        let raw = br#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d"},"spec":{"replicas":1,"replicas":2,"unknownField":"x"}}"#;
        let val: Value = serde_json::from_slice(raw).unwrap();
        let err =
            validate_strict_fields(&q, &val, &deploy_meta, Some(raw), None, false).unwrap_err();
        assert_eq!(
            err,
            r#"strict decoding error: unknown field "spec.unknownField", duplicate field "spec.replicas""#
        );

        let crd_schema = json!({
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "foo": { "type": "string" },
                        "template": {
                            "type": "object",
                            "x-kubernetes-embedded-resource": true,
                            "x-kubernetes-preserve-unknown-fields": true
                        }
                    }
                }
            }
        });
        let cr_extra = json!({
            "apiVersion": "mygroup.example.com/v1beta1",
            "kind": "Foo",
            "metadata": { "name": "mytest", "unknownMeta": "x" },
            "unknownField": "unknown",
            "spec": {
                "foo": "foo1",
                "template": {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": { "name": "sub", "unknownSubMeta": "y" }
                }
            }
        });
        let err_apply = validate_strict_fields(
            &q,
            &cr_extra,
            &deploy_meta,
            None,
            Some(Some(&crd_schema)),
            true,
        )
        .unwrap_err();
        assert!(
            err_apply.contains(".unknownField: field not declared in schema"),
            "got: {err_apply}"
        );
        assert!(
            err_apply.contains(".metadata.unknownMeta: field not declared in schema"),
            "got: {err_apply}"
        );
        assert!(
            err_apply
                .contains(".spec.template.metadata.unknownSubMeta: field not declared in schema"),
            "got: {err_apply}"
        );

        let dup_yaml = b"\napiVersion: mygroup.example.com/v1\nkind: Foo\nmetadata:\n  name: mytest\nspec:\n  unknown: uk1\n  foo: foo1\n  foo: foo2\n";
        let preserve_schema = json!({
            "type": "object",
            "x-kubernetes-preserve-unknown-fields": true
        });
        let cr_dup = json!({"apiVersion": "mygroup.example.com/v1", "kind": "Foo", "metadata": {"name": "mytest"}, "spec": {"foo": "foo2"}});
        let err_dup = validate_strict_fields(
            &q,
            &cr_dup,
            &deploy_meta,
            Some(dup_yaml),
            Some(Some(&preserve_schema)),
            true,
        )
        .unwrap_err();
        assert!(
            err_dup.contains(r#"line 9: key "foo" already set in map"#),
            "got: {err_dup}"
        );
    }
    #[test]
    fn table_response_matches_upstream_columns_for_core_resources() {
        let now = parse_rfc3339_secs("2026-12-29T10:00:00Z").unwrap();
        let col_names = |tbl: &Value| -> Vec<(String, i64)> {
            tbl["columnDefinitions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| {
                    (
                        c["name"].as_str().unwrap().to_string(),
                        c["priority"].as_i64().unwrap(),
                    )
                })
                .collect()
        };

        // 1. Pod (Running + CrashLoopBackOff + Terminating)
        let running_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "web-0", "creationTimestamp": "2026-12-29T09:59:15Z" },
            "spec": { "nodeName": "node-1", "containers": [{ "name": "web", "image": "nginx:1.27" }] },
            "status": {
                "phase": "Running",
                "podIP": "10.244.0.2",
                "containerStatuses": [{
                    "name": "web",
                    "ready": true,
                    "restartCount": 0,
                    "state": { "running": { "startedAt": "2026-12-29T09:59:16Z" } }
                }]
            }
        });
        let crash_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "bad-0", "creationTimestamp": "2026-12-29T09:50:00Z" },
            "spec": { "nodeName": "node-1", "containers": [{ "name": "app", "image": "app:1" }] },
            "status": {
                "phase": "Running",
                "podIP": "10.244.0.3",
                "containerStatuses": [{
                    "name": "app",
                    "ready": false,
                    "restartCount": 3,
                    "state": { "waiting": { "reason": "CrashLoopBackOff" } },
                    "lastState": { "terminated": { "finishedAt": "2026-12-29T09:58:00Z", "exitCode": 1 } }
                }]
            }
        });
        let term_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "old-0",
                "creationTimestamp": "2026-12-29T09:00:00Z",
                "deletionTimestamp": "2026-12-29T09:59:50Z"
            },
            "spec": { "nodeName": "node-1", "containers": [{ "name": "web", "image": "nginx:1.27" }] },
            "status": { "phase": "Running" }
        });
        let pod_tbl = build_table_response_at(
            Some("Pod"),
            &[running_pod, crash_pod, term_pod],
            10,
            None,
            None,
            now,
        );
        assert_eq!(
            col_names(&pod_tbl),
            vec![
                ("Name".into(), 0),
                ("Ready".into(), 0),
                ("Status".into(), 0),
                ("Restarts".into(), 0),
                ("Age".into(), 0),
                ("IP".into(), 1),
                ("Node".into(), 1),
                ("Nominated Node".into(), 1),
                ("Readiness Gates".into(), 1),
            ]
        );
        assert_eq!(
            pod_tbl["rows"][0]["cells"],
            json!([
                "web-0",
                "1/1",
                "Running",
                "0",
                "45s",
                "10.244.0.2",
                "node-1",
                "<none>",
                "<none>"
            ])
        );
        assert_eq!(
            pod_tbl["rows"][1]["cells"],
            json!([
                "bad-0",
                "0/1",
                "CrashLoopBackOff",
                "3 (2m ago)",
                "10m",
                "10.244.0.3",
                "node-1",
                "<none>",
                "<none>"
            ])
        );
        assert_eq!(pod_tbl["rows"][2]["cells"][2], json!("Terminating"));

        // 2. Deployment
        let deploy = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "web", "creationTimestamp": "2026-12-29T09:55:00Z" },
            "spec": {
                "replicas": 2,
                "selector": { "matchLabels": { "app": "web" } },
                "template": { "spec": { "containers": [{ "name": "nginx", "image": "nginx:1.27" }] } }
            },
            "status": { "readyReplicas": 2, "updatedReplicas": 2, "availableReplicas": 2 }
        });
        let dep_tbl = build_table_response_at(Some("Deployment"), &[deploy], 11, None, None, now);
        assert_eq!(
            col_names(&dep_tbl),
            vec![
                ("Name".into(), 0),
                ("Ready".into(), 0),
                ("Up-to-date".into(), 0),
                ("Available".into(), 0),
                ("Age".into(), 0),
                ("Containers".into(), 1),
                ("Images".into(), 1),
                ("Selector".into(), 1),
            ]
        );
        assert_eq!(
            dep_tbl["rows"][0]["cells"],
            json!([
                "web",
                "2/2",
                "2",
                "2",
                "5m",
                "nginx",
                "nginx:1.27",
                "app=web"
            ])
        );

        // 3. ReplicaSet
        let rs = json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": { "name": "web-abc", "creationTimestamp": "2026-12-29T09:55:00Z" },
            "spec": {
                "replicas": 2,
                "selector": { "matchLabels": { "app": "web" } },
                "template": { "spec": { "containers": [{ "name": "nginx", "image": "nginx:1.27" }] } }
            },
            "status": { "replicas": 2, "readyReplicas": 1 }
        });
        let rs_tbl = build_table_response_at(Some("ReplicaSet"), &[rs], 12, None, None, now);
        assert_eq!(
            rs_tbl["rows"][0]["cells"],
            json!(["web-abc", 2, 2, 1, "5m", "nginx", "nginx:1.27", "app=web"])
        );

        // 4. Service
        let svc = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "web", "creationTimestamp": "2026-12-29T09:58:00Z" },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "10.96.0.2",
                "ports": [{ "port": 80, "protocol": "TCP" }],
                "selector": { "app": "web" }
            }
        });
        let svc_tbl = build_table_response_at(Some("Service"), &[svc], 13, None, None, now);
        assert_eq!(
            col_names(&svc_tbl),
            vec![
                ("Name".into(), 0),
                ("Type".into(), 0),
                ("Cluster-IP".into(), 0),
                ("External-IP".into(), 0),
                ("Port(s)".into(), 0),
                ("Age".into(), 0),
                ("Selector".into(), 1),
            ]
        );
        assert_eq!(
            svc_tbl["rows"][0]["cells"],
            json!([
                "web",
                "ClusterIP",
                "10.96.0.2",
                "<none>",
                "80/TCP",
                "2m",
                "app=web"
            ])
        );

        // 5. Node
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {
                "name": "node-1",
                "creationTimestamp": "2026-12-29T08:00:00Z",
                "labels": { "node-role.kubernetes.io/control-plane": "" }
            },
            "status": {
                "conditions": [{ "type": "Ready", "status": "True" }],
                "addresses": [{ "type": "InternalIP", "address": "10.0.0.2" }],
                "nodeInfo": {
                    "kubeletVersion": "v1.38.0-tachyk",
                    "osImage": "Ubuntu 24.04",
                    "kernelVersion": "6.8.0",
                    "containerRuntimeVersion": "oci://crun"
                }
            }
        });
        let node_tbl = build_table_response_at(Some("Node"), &[node], 14, None, None, now);
        assert_eq!(
            node_tbl["rows"][0]["cells"],
            json!([
                "node-1",
                "Ready",
                "control-plane",
                "2h",
                "v1.38.0-tachyk",
                "10.0.0.2",
                "<none>",
                "Ubuntu 24.04",
                "6.8.0",
                "oci://crun"
            ])
        );

        // 6. Namespace
        let ns = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "default", "creationTimestamp": "2026-12-29T09:00:00Z" },
            "status": { "phase": "Active" }
        });
        let ns_tbl = build_table_response_at(Some("Namespace"), &[ns], 15, None, None, now);
        assert_eq!(
            ns_tbl["rows"][0]["cells"],
            json!(["default", "Active", "1h"])
        );

        // 7. Event
        let ev = json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": { "name": "web-0.1", "creationTimestamp": "2026-12-29T09:59:30Z" },
            "type": "Normal",
            "reason": "Started",
            "involvedObject": { "kind": "Pod", "name": "web-0", "fieldPath": "spec.containers{web}" },
            "source": { "component": "tachyk-agent" },
            "message": "Started container web",
            "firstTimestamp": "2026-12-29T09:59:30Z",
            "lastTimestamp": "2026-12-29T09:59:30Z",
            "count": 1
        });
        let ev_tbl = build_table_response_at(Some("Event"), &[ev], 16, None, None, now);
        assert_eq!(
            ev_tbl["rows"][0]["cells"],
            json!([
                "30s",
                "Normal",
                "Started",
                "pod/web-0",
                "spec.containers{web}",
                "tachyk-agent",
                "Started container web",
                "30s",
                "1",
                "web-0.1"
            ])
        );
    }
}
