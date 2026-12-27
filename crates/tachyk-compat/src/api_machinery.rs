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

/// Renders one or more Kubernetes objects into a `meta.k8s.io/v1` `Table`.
pub(crate) fn build_table_response(
    objects: &[Value],
    resource_version: u64,
    continue_token: Option<&str>,
    remaining_item_count: Option<usize>,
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

    let rows: Vec<Value> = objects
        .iter()
        .map(|obj| {
            let name = obj
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let created = obj
                .get("metadata")
                .and_then(|m| m.get("creationTimestamp"))
                .and_then(Value::as_str)
                .unwrap_or("");
            json!({
                "cells": [name, created],
                "object": obj,
            })
        })
        .collect();

    json!({
        "apiVersion": "meta.k8s.io/v1",
        "kind": "Table",
        "metadata": Value::Object(meta),
        "columnDefinitions": [
            {
                "name": "Name",
                "type": "string",
                "format": "name",
                "description": "Name must be unique within a namespace.",
                "priority": 0,
            },
            {
                "name": "Created At",
                "type": "date",
                "format": "",
                "description": "CreationTimestamp is a timestamp representing the server time when this object was created.",
                "priority": 0,
            }
        ],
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

/// Encodes a base64url list pagination continue token with timestamp and optional last-key cursor.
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
}
