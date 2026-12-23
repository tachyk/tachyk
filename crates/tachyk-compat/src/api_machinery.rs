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
            "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"],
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
            "reason",
            "message",
            "source",
            "firstTimestamp",
            "lastTimestamp",
            "count",
            "type",
            "eventTime",
            "series",
            "action",
            "related",
            "reportingComponent",
            "reportingInstance",
        ],
        _ => &["apiVersion", "kind", "metadata", "spec", "status"],
    }
}

/// Validates an object when `?fieldValidation=Strict` is requested.
/// Rejects unknown top-level fields and unknown `metadata` fields with a descriptive error.
pub(crate) fn validate_strict_fields(
    query: &HashMap<String, String>,
    obj: &Value,
    meta: &ResourceMeta,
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

    let Some(root) = obj.as_object() else {
        return Err("request body must be a JSON object".to_string());
    };

    let allowed_top = allowed_top_level_fields(&meta.kind);
    for key in root.keys() {
        if !allowed_top.contains(&key.as_str()) {
            return Err(format!(
                "strict decoding error: unknown field \"{key}\" in {}",
                meta.kind
            ));
        }
    }

    if let Some(md) = root.get("metadata").and_then(Value::as_object) {
        for key in md.keys() {
            if !ALLOWED_METADATA_FIELDS.contains(&key.as_str()) {
                return Err(format!(
                    "strict decoding error: unknown field \"metadata.{key}\" in {}",
                    meta.kind
                ));
            }
        }
    }

    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct ContinueToken {
    v: u8,
    rv: u64,
    offset: usize,
}

/// Encodes a deterministic base64url list pagination page_token.
pub(crate) fn encode_continue_token(rv: u64, offset: usize) -> String {
    let page_token = ContinueToken { v: 1, rv, offset };
    let bytes = serde_json::to_vec(&page_token).unwrap_or_default();
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes a list pagination page_token. Returns `Err` (mapped to 410 Gone) if malformed or expired.
pub(crate) fn decode_continue_token(token: &str) -> Result<(u64, usize), String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| "the continue parameter passed was malformed or expired".to_string())?;
    let page_token: ContinueToken = serde_json::from_slice(&bytes)
        .map_err(|_| "the continue parameter passed was malformed or expired".to_string())?;
    if page_token.v != 1 {
        return Err("the continue parameter version is unsupported or expired".to_string());
    }
    Ok((page_token.rv, page_token.offset))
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
        assert!(validate_strict_fields(&q, &valid, &meta).is_ok());

        let bad_top = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "cm1" },
            "unknownBogusField": 123
        });
        assert!(validate_strict_fields(&q, &bad_top, &meta).is_err());

        let bad_meta = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "cm1", "bogusMeta": true }
        });
        assert!(validate_strict_fields(&q, &bad_meta, &meta).is_err());
    }
}
