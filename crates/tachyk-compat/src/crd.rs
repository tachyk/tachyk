use crate::resources::{ResourceMeta, api_resource_entries};
use parking_lot::RwLock;
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use tachyk_store::Store;

pub(crate) const CRD_GROUP_VERSION: &str = "apiextensions.k8s.io/v1";
pub(crate) const CRD_PLURAL: &str = "customresourcedefinitions";
const CRD_STORE_PREFIX: &str = "k8s/apiextensions.k8s.io/v1/customresourcedefinitions/";

#[derive(Clone, Debug)]
pub(crate) struct CrdEntry {
    pub crd_name: String,
    pub group: String,
    pub version: String,
    pub api_version: String,
    pub storage_api_version: String,
    pub plural: String,
    pub singular: String,
    pub kind: String,
    pub list_kind: String,
    pub short_names: Vec<String>,
    pub namespaced: bool,
    pub has_status: bool,
    pub schema: Option<Value>,
    pub conversion_webhook: Option<crate::admission::WebhookClientConfig>,
}

impl CrdEntry {
    pub(crate) fn to_meta(&self) -> ResourceMeta {
        ResourceMeta {
            api_version: Cow::Owned(self.api_version.clone()),
            plural: Cow::Owned(self.plural.clone()),
            singular: Cow::Owned(self.singular.clone()),
            kind: Cow::Owned(self.kind.clone()),
            list_kind: Cow::Owned(self.list_kind.clone()),
            namespaced: self.namespaced,
            has_status: self.has_status,
            has_scale: false,
            short_names: &[],
        }
    }
}

#[derive(Default)]
pub(crate) struct CrdRegistry {
    entries: RwLock<BTreeMap<(String, String), CrdEntry>>,
}

impl CrdRegistry {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn load_from_store(&self, store: &Store) {
        for rec in store.list_prefix(CRD_STORE_PREFIX.as_bytes()) {
            if let Ok(obj) = serde_json::from_slice::<Value>(&rec.value) {
                let _ = self.upsert_from_crd(&obj);
            }
        }
    }

    pub(crate) fn upsert_from_crd(&self, crd: &Value) -> Result<(), String> {
        let crd_name = crd
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "CustomResourceDefinition metadata.name is required".to_string())?
            .to_string();
        let spec = crd
            .get("spec")
            .and_then(Value::as_object)
            .ok_or_else(|| "CustomResourceDefinition spec is required".to_string())?;
        let group = spec
            .get("group")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "CustomResourceDefinition spec.group is required".to_string())?
            .to_string();
        let names = spec
            .get("names")
            .and_then(Value::as_object)
            .ok_or_else(|| "CustomResourceDefinition spec.names is required".to_string())?;
        let plural = names
            .get("plural")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "CustomResourceDefinition spec.names.plural is required".to_string())?
            .to_string();
        let kind = names
            .get("kind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "CustomResourceDefinition spec.names.kind is required".to_string())?
            .to_string();
        let singular = names
            .get("singular")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| kind.to_ascii_lowercase());
        let list_kind = names
            .get("listKind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{kind}List"));
        let short_names: Vec<String> = names
            .get("shortNames")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let scope = spec
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("Namespaced");
        let namespaced = match scope {
            "Namespaced" => true,
            "Cluster" => false,
            other => {
                return Err(format!(
                    "CustomResourceDefinition spec.scope must be Namespaced or Cluster, got {other}"
                ));
            }
        };
        let versions = spec
            .get("versions")
            .and_then(Value::as_array)
            .filter(|arr| !arr.is_empty())
            .ok_or_else(|| {
                "CustomResourceDefinition spec.versions must contain at least one version"
                    .to_string()
            })?;

        let storage_ver_name = versions
            .iter()
            .filter_map(Value::as_object)
            .find(|v| v.get("storage").and_then(Value::as_bool) == Some(true))
            .and_then(|v| v.get("name").and_then(Value::as_str))
            .filter(|s| !s.is_empty())
            .or_else(|| {
                versions
                    .iter()
                    .filter_map(Value::as_object)
                    .filter(|v| v.get("served").and_then(Value::as_bool).unwrap_or(true))
                    .find_map(|v| {
                        v.get("name")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                    })
            })
            .or_else(|| {
                versions.iter().filter_map(Value::as_object).find_map(|v| {
                    v.get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                })
            })
            .unwrap_or("v1");
        let storage_api_version = format!("{group}/{storage_ver_name}");

        let conversion_webhook = spec
            .get("conversion")
            .filter(|c| c.get("strategy").and_then(Value::as_str) == Some("Webhook"))
            .and_then(|c| c.get("webhook"))
            .and_then(|w| w.get("clientConfig"))
            .and_then(|cc| {
                serde_json::from_value::<crate::admission::WebhookClientConfig>(cc.clone()).ok()
            });

        let mut parsed = Vec::new();
        for ver in versions {
            let Some(v_obj) = ver.as_object() else {
                continue;
            };
            let served = v_obj.get("served").and_then(Value::as_bool).unwrap_or(true);
            if !served {
                continue;
            }
            let Some(ver_name) = v_obj
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let has_status = v_obj
                .get("subresources")
                .and_then(|sr| sr.get("status"))
                .is_some_and(|v| !v.is_null());
            let schema = v_obj
                .get("schema")
                .and_then(|s| s.get("openAPIV3Schema"))
                .cloned();
            let api_version = format!("{group}/{ver_name}");
            parsed.push(CrdEntry {
                crd_name: crd_name.clone(),
                group: group.clone(),
                version: ver_name.to_string(),
                api_version,
                storage_api_version: storage_api_version.clone(),
                plural: plural.clone(),
                singular: singular.clone(),
                kind: kind.clone(),
                list_kind: list_kind.clone(),
                short_names: short_names.clone(),
                namespaced,
                has_status,
                schema,
                conversion_webhook: conversion_webhook.clone(),
            });
        }

        let mut guard = self.entries.write();
        guard.retain(|_, v| v.crd_name != crd_name);
        for entry in parsed {
            guard.insert((entry.api_version.clone(), entry.plural.clone()), entry);
        }
        Ok(())
    }

    pub(crate) fn storage_version_for_crd_name(&self, crd_name: &str) -> Option<(String, String)> {
        let guard = self.entries.read();
        guard
            .values()
            .find(|e| e.crd_name == crd_name)
            .map(|e| (e.storage_api_version.clone(), e.plural.clone()))
    }

    pub(crate) fn remove_by_crd_name(&self, crd_name: &str) {
        let mut guard = self.entries.write();
        guard.retain(|_, v| v.crd_name != crd_name);
    }

    pub(crate) fn lookup(&self, group_version: &str, plural: &str) -> Option<ResourceMeta> {
        let guard = self.entries.read();
        guard
            .get(&(group_version.to_string(), plural.to_string()))
            .map(CrdEntry::to_meta)
    }

    pub(crate) fn lookup_entry(&self, group_version: &str, plural: &str) -> Option<CrdEntry> {
        let guard = self.entries.read();
        guard
            .get(&(group_version.to_string(), plural.to_string()))
            .cloned()
    }

    /// Returns the canonical storage `<group>/<version>` when it differs from the requested
    /// served `group_version` so multi-version CRDs share a single backing keyspace.
    pub(crate) fn storage_group_version(
        &self,
        group_version: &str,
        plural: &str,
    ) -> Option<String> {
        let guard = self.entries.read();
        let entry = guard.get(&(group_version.to_string(), plural.to_string()))?;
        if entry.storage_api_version != group_version {
            Some(entry.storage_api_version.clone())
        } else {
            None
        }
    }

    /// Looks up CRD metadata by storage `<group>/<version>` and plural, including when the
    /// storage version has `served: false`.
    pub(crate) fn lookup_by_storage(
        &self,
        storage_group_version: &str,
        plural: &str,
    ) -> Option<ResourceMeta> {
        let guard = self.entries.read();
        if let Some(entry) = guard.get(&(storage_group_version.to_string(), plural.to_string())) {
            return Some(entry.to_meta());
        }
        guard
            .values()
            .find(|e| e.storage_api_version == storage_group_version && e.plural == plural)
            .map(|e| {
                let mut m = e.to_meta();
                m.api_version = Cow::Owned(storage_group_version.to_string());
                m
            })
    }

    pub(crate) fn api_groups(&self) -> Vec<Value> {
        let guard = self.entries.read();
        let mut by_group: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for entry in guard.values() {
            let versions = by_group.entry(entry.group.clone()).or_default();
            if !versions.iter().any(|(gv, _)| gv == &entry.api_version) {
                versions.push((entry.api_version.clone(), entry.version.clone()));
            }
        }
        by_group
            .into_iter()
            .map(|(group, versions)| {
                let ver_objs: Vec<Value> = versions
                    .iter()
                    .map(|(gv, v)| json!({ "groupVersion": gv, "version": v }))
                    .collect();
                let preferred = ver_objs.first().cloned().unwrap_or(Value::Null);
                json!({
                    "name": group,
                    "versions": ver_objs,
                    "preferredVersion": preferred
                })
            })
            .collect()
    }

    pub(crate) fn resource_list(&self, group_version: &str) -> Option<Value> {
        let guard = self.entries.read();
        let mut resources = Vec::new();
        for entry in guard.values() {
            if entry.api_version != group_version {
                continue;
            }
            let mut items = api_resource_entries(&entry.to_meta());
            if !entry.short_names.is_empty()
                && let Some(first) = items.first_mut()
                && let Some(obj) = first.as_object_mut()
            {
                obj.insert("shortNames".to_string(), json!(entry.short_names));
            }
            resources.extend(items);
        }
        if resources.is_empty() {
            return None;
        }
        Some(json!({
            "kind": "APIResourceList",
            "apiVersion": "v1",
            "groupVersion": group_version,
            "resources": resources
        }))
    }

    pub(crate) fn all_entries(&self) -> Vec<CrdEntry> {
        self.entries.read().values().cloned().collect()
    }
}

pub(crate) fn populate_crd_status(crd: &mut Value, timestamp: &str) {
    let mut accepted_names = crd
        .get("spec")
        .and_then(|s| s.get("names"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(kind) = accepted_names
        .get("kind")
        .and_then(Value::as_str)
        .map(ToString::to_string)
    {
        if accepted_names
            .get("singular")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            accepted_names.insert(
                "singular".to_string(),
                Value::String(kind.to_ascii_lowercase()),
            );
        }
        if accepted_names
            .get("listKind")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            accepted_names.insert("listKind".to_string(), Value::String(format!("{kind}List")));
        }
    }

    let mut stored_versions: Vec<String> = Vec::new();
    let mut first_served: Option<String> = None;
    if let Some(versions) = crd
        .get("spec")
        .and_then(|s| s.get("versions"))
        .and_then(Value::as_array)
    {
        for v in versions {
            let Some(vname) = v
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if first_served.is_none() && v.get("served").and_then(Value::as_bool).unwrap_or(true) {
                first_served = Some(vname.to_string());
            }
            if v.get("storage").and_then(Value::as_bool).unwrap_or(false)
                && !stored_versions.iter().any(|s| s == vname)
            {
                stored_versions.push(vname.to_string());
            }
        }
    }
    if stored_versions.is_empty()
        && let Some(first) = first_served
    {
        stored_versions.push(first);
    }

    let Some(root) = crd.as_object_mut() else {
        return;
    };
    if !root.get("status").is_some_and(Value::is_object) {
        root.insert("status".to_string(), Value::Object(Map::new()));
    }
    let Some(st_obj) = root.get_mut("status").and_then(Value::as_object_mut) else {
        return;
    };
    // Always overwrite acceptedNames, storedVersions, and conditions so client-go's
    // zero-value JSON ("conditions": null, "acceptedNames": {"plural": ""}) never masks status.
    st_obj.insert("acceptedNames".to_string(), Value::Object(accepted_names));
    st_obj.insert(
        "storedVersions".to_string(),
        Value::Array(stored_versions.into_iter().map(Value::String).collect()),
    );
    st_obj.insert(
        "conditions".to_string(),
        json!([
            {
                "type": "NamesAccepted",
                "status": "True",
                "lastTransitionTime": timestamp,
                "reason": "NoConflicts",
                "message": "no conflicts found"
            },
            {
                "type": "Established",
                "status": "True",
                "lastTransitionTime": timestamp,
                "reason": "InitialNamesAccepted",
                "message": "the initial names have been accepted"
            }
        ]),
    );
}

/// Returns true when the given OpenAPI v3 CRD schema allows arbitrary unknown fields
/// at its root (either no schema, `x-kubernetes-preserve-unknown-fields: true`, or
/// `additionalProperties: true` / object schema).
#[allow(dead_code)]
pub(crate) fn schema_preserves_unknown_fields(schema: Option<&Value>) -> bool {
    let Some(s) = schema.and_then(Value::as_object) else {
        return true;
    };
    if s.get("x-kubernetes-preserve-unknown-fields")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return true;
    }
    match s.get("additionalProperties") {
        Some(Value::Bool(true)) | Some(Value::Object(_)) => true,
        _ => s.get("properties").is_none(),
    }
}

/// Migrates stored custom resource objects when a CRD changes its `storage: true` version.
pub(crate) fn migrate_crd_storage_version(
    store: &Store,
    old_storage_gv: &str,
    new_storage_gv: &str,
    plural: &str,
) {
    if old_storage_gv == new_storage_gv {
        return;
    }
    let old_prefix = format!("k8s/{old_storage_gv}/{plural}/");
    let new_prefix = format!("k8s/{new_storage_gv}/{plural}/");
    for entry in store.list_prefix(old_prefix.as_bytes()) {
        let key_str = String::from_utf8_lossy(&entry.key);
        if let Some(suffix) = key_str.strip_prefix(&old_prefix) {
            let new_key = format!("{new_prefix}{suffix}");
            let _ = store.put(new_key.into_bytes(), entry.value.to_vec());
            let _ = store.delete(&entry.key);
        }
    }
}

/// Recursively prunes unknown fields from `obj` according to a CRD OpenAPI v3 schema.
/// Preserves `apiVersion`, `kind`, and `metadata` at the root and stops wherever a schema
/// sets `x-kubernetes-preserve-unknown-fields: true` or allows `additionalProperties`.
pub(crate) fn prune_unknown_fields(obj: &mut Value, schema: &Value) {
    prune_unknown_fields_inner(obj, schema, true);
}

fn prune_unknown_fields_inner(obj: &mut Value, schema: &Value, is_root: bool) {
    let Some(schema_obj) = schema.as_object() else {
        return;
    };
    if schema_obj
        .get("x-kubernetes-preserve-unknown-fields")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return;
    }
    match obj {
        Value::Object(map) => {
            let props = schema_obj.get("properties").and_then(Value::as_object);
            let add_props = schema_obj.get("additionalProperties");
            let allows_additional =
                matches!(add_props, Some(Value::Bool(true)) | Some(Value::Object(_)));
            if !allows_additional && let Some(p) = props {
                map.retain(|k, _| {
                    (is_root && matches!(k.as_str(), "apiVersion" | "kind" | "metadata"))
                        || p.contains_key(k)
                });
            }
            for (k, v) in map.iter_mut() {
                if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                    prune_unknown_fields_inner(v, prop_schema, false);
                } else if let Some(Value::Object(_)) = add_props
                    && let Some(ap_schema) = add_props
                {
                    prune_unknown_fields_inner(v, ap_schema, false);
                }
            }
        }
        Value::Array(arr) => {
            if let Some(item_schema) = schema_obj.get("items") {
                for item in arr.iter_mut() {
                    prune_unknown_fields_inner(item, item_schema, false);
                }
            }
        }
        _ => {}
    }
}

/// Recursively applies `default` values from a CRD OpenAPI v3 schema onto `obj`.
/// Used on both write (create/update/patch) and read from storage (GET/LIST).
pub(crate) fn apply_schema_defaults(obj: &mut Value, schema: &Value) {
    let Some(schema_obj) = schema.as_object() else {
        return;
    };
    match obj {
        Value::Object(map) => {
            if let Some(props) = schema_obj.get("properties").and_then(Value::as_object) {
                for (prop_name, prop_schema) in props {
                    if let Some(existing) = map.get_mut(prop_name) {
                        if existing.is_null()
                            && let Some(def) = prop_schema.get("default")
                        {
                            *existing = def.clone();
                        } else {
                            apply_schema_defaults(existing, prop_schema);
                        }
                    } else if let Some(def) = prop_schema.get("default") {
                        map.insert(prop_name.clone(), def.clone());
                    }
                }
            }
            if let Some(addl) = schema_obj.get("additionalProperties")
                && addl.is_object()
            {
                for v in map.values_mut() {
                    apply_schema_defaults(v, addl);
                }
            }
        }
        Value::Array(items) => {
            if let Some(item_schema) = schema_obj.get("items") {
                for item in items.iter_mut() {
                    apply_schema_defaults(item, item_schema);
                }
            }
        }
        _ => {}
    }
}

/// Validates a CustomResource JSON value against a CRD OpenAPI v3 schema.
/// Enforces `enum` constraints, `required` fields, and nested property rules.
pub(crate) fn validate_cr_against_schema(
    obj: &Value,
    schema: &Value,
    path: &str,
) -> Result<(), String> {
    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };
    if let Some(allowed) = schema_obj.get("enum").and_then(Value::as_array)
        && !allowed.iter().any(|v| v == obj)
    {
        let field = if path.is_empty() { "object" } else { path };
        return Err(format!(
            "{field}: Unsupported value: {obj}: supported values: {:?}",
            allowed
        ));
    }
    match obj {
        Value::Object(map) => {
            if let Some(req) = schema_obj.get("required").and_then(Value::as_array) {
                for r in req.iter().filter_map(Value::as_str) {
                    if !map.contains_key(r) {
                        let field = if path.is_empty() {
                            r.to_string()
                        } else {
                            format!("{path}.{r}")
                        };
                        return Err(format!("{field}: Required value"));
                    }
                }
            }
            if let Some(props) = schema_obj.get("properties").and_then(Value::as_object) {
                for (k, v) in map {
                    if let Some(prop_schema) = props.get(k) {
                        let child_path = if path.is_empty() {
                            k.clone()
                        } else {
                            format!("{path}.{k}")
                        };
                        validate_cr_against_schema(v, prop_schema, &child_path)?;
                    }
                }
            }
            if let Some(addl) = schema_obj.get("additionalProperties")
                && addl.is_object()
            {
                for (k, v) in map {
                    let child_path = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    validate_cr_against_schema(v, addl, &child_path)?;
                }
            }
        }
        Value::Array(items) => {
            if let Some(item_schema) = schema_obj.get("items") {
                for (idx, item) in items.iter().enumerate() {
                    let child_path = format!("{path}[{idx}]");
                    validate_cr_against_schema(item, item_schema, &child_path)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod w9_crd_tests {
    use super::*;

    #[test]
    fn prunes_unknown_fields_and_migrates_storage_version() {
        let schema = json!({
            "type": "object",
            "properties": {
                "data": {
                    "type": "object",
                    "properties": {
                        "mutation-start": { "type": "string" },
                        "mutation-stage-1": { "type": "string" }
                    }
                }
            }
        });
        let mut obj = json!({
            "apiVersion": "webhook.example.com/v1",
            "kind": "Cr",
            "metadata": { "name": "cr-1" },
            "data": {
                "mutation-start": "yes",
                "mutation-stage-1": "yes",
                "mutation-stage-2": "yes"
            },
            "bogusTop": 123
        });
        prune_unknown_fields(&mut obj, &schema);
        assert!(obj.get("bogusTop").is_none());
        assert_eq!(obj["data"]["mutation-start"], "yes");
        assert_eq!(obj["data"]["mutation-stage-1"], "yes");
        assert!(obj["data"].get("mutation-stage-2").is_none());

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let old_key = b"k8s/webhook.example.com/v1/crs/ns1/cr-1";
        let new_key = b"k8s/webhook.example.com/v2/crs/ns1/cr-1";
        store
            .put(old_key.to_vec(), serde_json::to_vec(&obj).unwrap())
            .unwrap();
        migrate_crd_storage_version(
            &store,
            "webhook.example.com/v1",
            "webhook.example.com/v2",
            "crs",
        );
        assert!(store.get(old_key).is_none());
        assert!(store.get(new_key).is_some());
    }
}
