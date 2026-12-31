use crate::crd::{CrdEntry, CrdRegistry};
use crate::resources::{BUILTIN_RESOURCES, BuiltinResource};
use serde_json::{Map, Value, json};

pub(crate) fn compute_openapi_etag(bytes: &[u8]) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for &b in bytes {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
        h2 = h2.wrapping_mul(0x0100_0000_01b3) ^ u64::from(b);
    }
    format!("\"{h1:016x}{h2:016x}\"")
}

struct OpenApiResource {
    group: String,
    version: String,
    plural: String,
    kind: String,
    list_kind: String,
    namespaced: bool,
    has_status: bool,
    has_scale: bool,
    def_name: String,
    list_def_name: String,
    description: Option<String>,
    required: Vec<String>,
    extra_properties: Map<String, Value>,
    is_schemaless_crd: bool,
    preserve_unknown_fields: bool,
}

fn reverse_group(group: &str) -> String {
    group.split('.').rev().collect::<Vec<_>>().join(".")
}

fn builtin_def_prefix(group: &str, version: &str) -> String {
    match group {
        "" => format!("io.k8s.api.core.{version}"),
        "apps" => format!("io.k8s.api.apps.{version}"),
        "batch" => format!("io.k8s.api.batch.{version}"),
        "discovery.k8s.io" => format!("io.k8s.api.discovery.{version}"),
        "rbac.authorization.k8s.io" => format!("io.k8s.api.rbac.{version}"),
        "apiextensions.k8s.io" => {
            format!("io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.{version}")
        }
        other => format!("{}.{version}", reverse_group(other)),
    }
}

fn builtin_extra_properties(res: &BuiltinResource) -> Map<String, Value> {
    let mut props = Map::new();
    match res.kind {
        "Role" | "ClusterRole" => {
            props.insert(
                "rules".to_string(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
        }
        "RoleBinding" | "ClusterRoleBinding" => {
            props.insert(
                "subjects".to_string(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            props.insert("roleRef".to_string(), json!({ "type": "object" }));
        }
        "ConfigMap" => {
            props.insert(
                "data".to_string(),
                json!({ "type": "object", "additionalProperties": { "type": "string" } }),
            );
            props.insert(
                "binaryData".to_string(),
                json!({ "type": "object", "additionalProperties": { "type": "string", "format": "byte" } }),
            );
            props.insert("immutable".to_string(), json!({ "type": "boolean" }));
        }
        "Secret" => {
            props.insert("type".to_string(), json!({ "type": "string" }));
            props.insert(
                "data".to_string(),
                json!({ "type": "object", "additionalProperties": { "type": "string", "format": "byte" } }),
            );
            props.insert(
                "stringData".to_string(),
                json!({ "type": "object", "additionalProperties": { "type": "string" } }),
            );
            props.insert("immutable".to_string(), json!({ "type": "boolean" }));
        }
        "EndpointSlice" => {
            props.insert("addressType".to_string(), json!({ "type": "string" }));
            props.insert(
                "endpoints".to_string(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            props.insert(
                "ports".to_string(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
        }
        "Endpoints" => {
            props.insert(
                "subsets".to_string(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
        }
        "Event" => {
            props.insert("involvedObject".to_string(), json!({ "type": "object" }));
            props.insert("reason".to_string(), json!({ "type": "string" }));
            props.insert("message".to_string(), json!({ "type": "string" }));
            props.insert("type".to_string(), json!({ "type": "string" }));
            props.insert(
                "count".to_string(),
                json!({ "type": "integer", "format": "int32" }),
            );
        }
        "ControllerRevision" => {
            props.insert("data".to_string(), json!({ "type": "object" }));
            props.insert(
                "revision".to_string(),
                json!({ "type": "integer", "format": "int64" }),
            );
        }
        "ServiceAccount" => {
            props.insert(
                "secrets".to_string(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            props.insert(
                "imagePullSecrets".to_string(),
                json!({ "type": "array", "items": { "type": "object" } }),
            );
            props.insert(
                "automountServiceAccountToken".to_string(),
                json!({ "type": "boolean" }),
            );
        }
        _ => {
            props.insert("spec".to_string(), json!({ "type": "object" }));
            if res.has_status {
                props.insert("status".to_string(), json!({ "type": "object" }));
            }
        }
    }
    props
}

fn from_builtin(res: &BuiltinResource) -> OpenApiResource {
    let prefix = builtin_def_prefix(res.group, res.version);
    OpenApiResource {
        group: res.group.to_string(),
        version: res.version.to_string(),
        plural: res.plural.to_string(),
        kind: res.kind.to_string(),
        list_kind: res.list_kind.to_string(),
        namespaced: res.namespaced,
        has_status: res.has_status,
        has_scale: res.has_scale,
        def_name: format!("{prefix}.{}", res.kind),
        list_def_name: format!("{prefix}.{}", res.list_kind),
        description: None,
        required: Vec::new(),
        extra_properties: builtin_extra_properties(res),
        is_schemaless_crd: false,
        // Built-in schemas here list only a subset of each resource's fields.
        // Without this, typed clients (for example Argo CD server-side diff)
        // reject real objects because fields such as ClusterRole.aggregationRule
        // or ValidatingWebhookConfiguration.webhooks are "not declared in schema".
        preserve_unknown_fields: true,
    }
}

fn from_crd(entry: &CrdEntry) -> OpenApiResource {
    let prefix = format!("{}.{}", reverse_group(&entry.group), entry.version);
    let mut extra_properties = Map::new();
    let description = entry
        .schema
        .as_ref()
        .and_then(|s| s.get("description"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let required: Vec<String> = entry
        .schema
        .as_ref()
        .and_then(|s| s.get("required"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let preserve_unknown_fields = entry
        .schema
        .as_ref()
        .and_then(|s| s.get("x-kubernetes-preserve-unknown-fields"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(schema) = &entry.schema
        && let Some(props) = schema.get("properties").and_then(Value::as_object)
    {
        for (k, v) in props {
            if matches!(k.as_str(), "apiVersion" | "kind" | "metadata") {
                continue;
            }
            extra_properties.insert(k.clone(), v.clone());
        }
    }
    let is_schemaless_crd = entry.schema.is_none()
        || (preserve_unknown_fields && extra_properties.is_empty() && description.is_none());
    OpenApiResource {
        group: entry.group.clone(),
        version: entry.version.clone(),
        plural: entry.plural.clone(),
        kind: entry.kind.clone(),
        list_kind: entry.list_kind.clone(),
        namespaced: entry.namespaced,
        has_status: entry.has_status,
        has_scale: false,
        def_name: format!("{prefix}.{}", entry.kind),
        list_def_name: format!("{prefix}.{}", entry.list_kind),
        description,
        required,
        extra_properties,
        is_schemaless_crd,
        preserve_unknown_fields,
    }
}

fn add_resource_definitions(defs: &mut Map<String, Value>, res: &OpenApiResource) {
    let mut def_obj = Map::new();
    def_obj.insert("type".to_string(), Value::String("object".to_string()));
    if res.is_schemaless_crd {
        if let Some(ref desc) = res.description {
            def_obj.insert("description".to_string(), Value::String(desc.clone()));
        }
    } else {
        let mut props = Map::new();
        props.insert(
            "apiVersion".to_string(),
            json!({
                "description": "APIVersion defines the versioned schema of this representation of an object. Servers should convert recognized schemas to the latest internal value, and may reject unrecognized values.",
                "type": "string"
            }),
        );
        props.insert(
            "kind".to_string(),
            json!({
                "description": "Kind is a string value representing the REST resource this object represents. Servers may infer this from the endpoint the client submits requests to.",
                "type": "string"
            }),
        );
        props.insert(
            "metadata".to_string(),
            json!({
                "description": "Standard object's metadata.",
                "$ref": "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"
            }),
        );
        for (k, v) in &res.extra_properties {
            props.insert(k.clone(), v.clone());
        }
        let desc = res.description.clone().unwrap_or_else(|| {
            format!(
                "{} represents a Kubernetes {} resource.",
                res.kind, res.kind
            )
        });
        def_obj.insert("description".to_string(), Value::String(desc));
        if !res.required.is_empty() {
            def_obj.insert("required".to_string(), json!(res.required));
        }
        def_obj.insert("properties".to_string(), Value::Object(props));
    }
    if res.preserve_unknown_fields && !res.is_schemaless_crd {
        def_obj.insert(
            "x-kubernetes-preserve-unknown-fields".to_string(),
            Value::Bool(true),
        );
    }
    def_obj.insert(
        "x-kubernetes-group-version-kind".to_string(),
        json!([{
            "group": res.group,
            "version": res.version,
            "kind": res.kind
        }]),
    );
    defs.insert(res.def_name.clone(), Value::Object(def_obj));
    defs.insert(
        res.list_def_name.clone(),
        json!({
            "description": format!("{} is a list of {}.", res.list_kind, res.kind),
            "type": "object",
            "required": ["items"],
            "properties": {
                "apiVersion": { "type": "string" },
                "kind": { "type": "string" },
                "metadata": { "$ref": "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.ListMeta" },
                "items": {
                    "type": "array",
                    "items": { "$ref": format!("#/definitions/{}", res.def_name) }
                }
            },
            "x-kubernetes-group-version-kind": [{
                "group": res.group,
                "version": res.version,
                "kind": res.list_kind
            }]
        }),
    );
}

fn add_resource_paths(paths: &mut Map<String, Value>, res: &OpenApiResource) {
    let base = if res.group.is_empty() {
        format!("/api/{}", res.version)
    } else {
        format!("/apis/{}/{}", res.group, res.version)
    };
    let gvk = json!({
        "group": res.group,
        "version": res.version,
        "kind": res.kind
    });
    let obj_ref = format!("#/definitions/{}", res.def_name);
    let list_ref = format!("#/definitions/{}", res.list_def_name);
    let status_ref = "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.Status";
    let patch_ref = "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.Patch";

    let collection_path = if res.namespaced {
        format!("{base}/namespaces/{{namespace}}/{}", res.plural)
    } else {
        format!("{base}/{}", res.plural)
    };
    let item_path = format!("{collection_path}/{{name}}");

    let mut col_params = Vec::new();
    if res.namespaced {
        col_params.push(json!({
            "name": "namespace",
            "in": "path",
            "required": true,
            "type": "string"
        }));
    }

    let mut post_params = col_params.clone();
    post_params.push(json!({
        "name": "body",
        "in": "body",
        "required": true,
        "schema": { "$ref": obj_ref }
    }));

    paths.insert(
        collection_path.clone(),
        json!({
            "get": {
                "description": format!("list or watch objects of kind {}", res.kind),
                "produces": ["application/json"],
                "parameters": col_params,
                "responses": {
                    "200": { "description": "OK", "schema": { "$ref": list_ref } }
                },
                "x-kubernetes-action": "list",
                "x-kubernetes-group-version-kind": gvk
            },
            "post": {
                "description": format!("create a {}", res.kind),
                "consumes": ["application/json"],
                "produces": ["application/json"],
                "parameters": post_params,
                "responses": {
                    "201": { "description": "Created", "schema": { "$ref": obj_ref } }
                },
                "x-kubernetes-action": "post",
                "x-kubernetes-group-version-kind": gvk
            }
        }),
    );

    if res.namespaced {
        let all_ns_path = format!("{base}/{}", res.plural);
        paths.insert(
            all_ns_path,
            json!({
                "get": {
                    "description": format!("list or watch objects of kind {} across all namespaces", res.kind),
                    "produces": ["application/json"],
                    "responses": {
                        "200": { "description": "OK", "schema": { "$ref": list_ref } }
                    },
                    "x-kubernetes-action": "list",
                    "x-kubernetes-group-version-kind": gvk
                }
            }),
        );
    }

    let mut item_params = col_params.clone();
    item_params.push(json!({
        "name": "name",
        "in": "path",
        "required": true,
        "type": "string"
    }));
    let mut put_params = item_params.clone();
    put_params.push(json!({
        "name": "body",
        "in": "body",
        "required": true,
        "schema": { "$ref": obj_ref }
    }));
    let mut patch_params = item_params.clone();
    patch_params.push(json!({
        "name": "body",
        "in": "body",
        "required": true,
        "schema": { "$ref": patch_ref }
    }));

    paths.insert(
        item_path.clone(),
        json!({
            "get": {
                "description": format!("read the specified {}", res.kind),
                "produces": ["application/json"],
                "parameters": item_params,
                "responses": {
                    "200": { "description": "OK", "schema": { "$ref": obj_ref } }
                },
                "x-kubernetes-action": "get",
                "x-kubernetes-group-version-kind": gvk
            },
            "put": {
                "description": format!("replace the specified {}", res.kind),
                "consumes": ["application/json"],
                "produces": ["application/json"],
                "parameters": put_params,
                "responses": {
                    "200": { "description": "OK", "schema": { "$ref": obj_ref } }
                },
                "x-kubernetes-action": "put",
                "x-kubernetes-group-version-kind": gvk
            },
            "patch": {
                "description": format!("partially update the specified {}", res.kind),
                "consumes": [
                    "application/merge-patch+json",
                    "application/strategic-merge-patch+json",
                    "application/apply-patch+yaml",
                    "application/apply-patch+json"
                ],
                "produces": ["application/json"],
                "parameters": patch_params,
                "responses": {
                    "200": { "description": "OK", "schema": { "$ref": obj_ref } }
                },
                "x-kubernetes-action": "patch",
                "x-kubernetes-group-version-kind": gvk
            },
            "delete": {
                "description": format!("delete a {}", res.kind),
                "produces": ["application/json"],
                "parameters": item_params,
                "responses": {
                    "200": { "description": "OK", "schema": { "$ref": status_ref } }
                },
                "x-kubernetes-action": "delete",
                "x-kubernetes-group-version-kind": gvk
            }
        }),
    );

    if res.has_scale {
        let scale_ref = "#/definitions/io.k8s.api.autoscaling.v1.Scale";
        let scale_gvk = json!({
            "group": "autoscaling",
            "version": "v1",
            "kind": "Scale"
        });
        let mut scale_put_params = item_params.clone();
        scale_put_params.push(json!({
            "name": "body",
            "in": "body",
            "required": true,
            "schema": { "$ref": scale_ref }
        }));
        let scale_path = format!("{item_path}/scale");
        paths.insert(
            scale_path,
            json!({
                "get": {
                    "description": format!("read scale of the specified {}", res.kind),
                    "produces": ["application/json"],
                    "parameters": item_params,
                    "responses": {
                        "200": { "description": "OK", "schema": { "$ref": scale_ref } }
                    },
                    "x-kubernetes-action": "get",
                    "x-kubernetes-group-version-kind": scale_gvk
                },
                "put": {
                    "description": format!("replace scale of the specified {}", res.kind),
                    "consumes": ["application/json"],
                    "produces": ["application/json"],
                    "parameters": scale_put_params,
                    "responses": {
                        "200": { "description": "OK", "schema": { "$ref": scale_ref } }
                    },
                    "x-kubernetes-action": "put",
                    "x-kubernetes-group-version-kind": scale_gvk
                },
                "patch": {
                    "description": format!("partially update scale of the specified {}", res.kind),
                    "consumes": [
                        "application/merge-patch+json",
                        "application/strategic-merge-patch+json",
                        "application/json-patch+json",
                        "application/apply-patch+yaml",
                        "application/apply-patch+json"
                    ],
                    "produces": ["application/json"],
                    "parameters": patch_params,
                    "responses": {
                        "200": { "description": "OK", "schema": { "$ref": scale_ref } }
                    },
                    "x-kubernetes-action": "patch",
                    "x-kubernetes-group-version-kind": scale_gvk
                }
            }),
        );
    }

    if res.has_status {
        let status_path = format!("{item_path}/status");
        paths.insert(
            status_path,
            json!({
                "get": {
                    "description": format!("read status of the specified {}", res.kind),
                    "produces": ["application/json"],
                    "parameters": item_params,
                    "responses": {
                        "200": { "description": "OK", "schema": { "$ref": obj_ref } }
                    },
                    "x-kubernetes-action": "get",
                    "x-kubernetes-group-version-kind": gvk
                },
                "put": {
                    "description": format!("replace status of the specified {}", res.kind),
                    "consumes": ["application/json"],
                    "produces": ["application/json"],
                    "parameters": put_params,
                    "responses": {
                        "200": { "description": "OK", "schema": { "$ref": obj_ref } }
                    },
                    "x-kubernetes-action": "put",
                    "x-kubernetes-group-version-kind": gvk
                },
                "patch": {
                    "description": format!("partially update status of the specified {}", res.kind),
                    "consumes": [
                        "application/merge-patch+json",
                        "application/strategic-merge-patch+json",
                        "application/apply-patch+yaml",
                        "application/apply-patch+json"
                    ],
                    "produces": ["application/json"],
                    "parameters": patch_params,
                    "responses": {
                        "200": { "description": "OK", "schema": { "$ref": obj_ref } }
                    },
                    "x-kubernetes-action": "patch",
                    "x-kubernetes-group-version-kind": gvk
                }
            }),
        );
    }
}

/// Builds a Swagger 2.0 OpenAPI discovery document covering built-in and dynamic CRD resources.
pub(crate) fn build_openapi_v2(crds: &CrdRegistry) -> Value {
    let mut defs = Map::new();
    defs.insert(
        "io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta".to_string(),
        json!({
            "description": "ObjectMeta is metadata that all persisted resources must have.",
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Name must be unique within a namespace."
                },
                "namespace": {
                    "type": "string",
                    "description": "Namespace defines the space within which each name must be unique."
                },
                "uid": {
                    "type": "string",
                    "description": "UID is the unique in time and space value for this object."
                },
                "resourceVersion": {
                    "type": "string",
                    "description": "An opaque value that represents the internal version of this object."
                },
                "generation": {
                    "type": "integer",
                    "format": "int64",
                    "description": "A sequence number representing a specific generation of the desired state."
                },
                "creationTimestamp": {
                    "type": "string",
                    "format": "date-time",
                    "description": "CreationTimestamp is a timestamp representing the server time when this object was created. It is not guaranteed to be set in happens-before order across separate operations. Clients may not set this value. It is represented in RFC3339 form and is in UTC."
                },
                "labels": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Map of string keys and values that can be used to organize and categorize objects."
                },
                "annotations": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Annotations is an unstructured key value map stored with a resource."
                },
                "managedFields": {
                    "type": "array",
                    "items": { "type": "object" },
                    "description": "ManagedFields maps workflow-id and version to the set of fields that are managed by that workflow."
                },
                "deletionTimestamp": {
                    "type": "string",
                    "format": "date-time",
                    "description": "DeletionTimestamp is RFC 3339 date and time at which this resource will be deleted."
                },
                "finalizers": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Must be empty before the object is deleted from the registry."
                },
                "ownerReferences": {
                    "type": "array",
                    "items": { "type": "object" },
                    "description": "List of objects depended by this object."
                }
            },
            "x-kubernetes-preserve-unknown-fields": true
        }),
    );
    defs.insert(
        "io.k8s.apimachinery.pkg.apis.meta.v1.ListMeta".to_string(),
        json!({
            "description": "ListMeta describes metadata that synthetic resources must have.",
            "type": "object",
            "properties": {
                "resourceVersion": { "type": "string" },
                "continue": { "type": "string" }
            }
        }),
    );
    defs.insert(
        "io.k8s.apimachinery.pkg.apis.meta.v1.Status".to_string(),
        json!({
            "description": "Status is a return value for calls that do not return other objects.",
            "type": "object",
            "properties": {
                "apiVersion": { "type": "string" },
                "kind": { "type": "string" },
                "metadata": { "$ref": "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.ListMeta" },
                "status": { "type": "string" },
                "message": { "type": "string" },
                "reason": { "type": "string" },
                "code": { "type": "integer", "format": "int32" },
                "details": { "type": "object" }
            },
            "x-kubernetes-group-version-kind": [{
                "group": "",
                "version": "v1",
                "kind": "Status"
            }]
        }),
    );
    defs.insert(
        "io.k8s.api.autoscaling.v1.Scale".to_string(),
        json!({
            "description": "Scale represents a scaling request for a resource.",
            "type": "object",
            "properties": {
                "apiVersion": { "type": "string" },
                "kind": { "type": "string" },
                "metadata": { "$ref": "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta" },
                "spec": {
                    "type": "object",
                    "properties": {
                        "replicas": { "type": "integer", "format": "int32" }
                    }
                },
                "status": {
                    "type": "object",
                    "properties": {
                        "replicas": { "type": "integer", "format": "int32" },
                        "selector": { "type": "string" }
                    }
                }
            },
            "x-kubernetes-group-version-kind": [{
                "group": "autoscaling",
                "version": "v1",
                "kind": "Scale"
            }]
        }),
    );
    defs.insert(
        "io.k8s.apimachinery.pkg.apis.meta.v1.Patch".to_string(),
        json!({
            "description": "Patch is provided to give a concrete name and type to the Kubernetes PATCH request body.",
            "type": "object"
        }),
    );

    let mut paths = Map::new();
    for res in BUILTIN_RESOURCES {
        let spec = from_builtin(res);
        add_resource_definitions(&mut defs, &spec);
        add_resource_paths(&mut paths, &spec);
    }
    for entry in crds.all_entries() {
        let spec = from_crd(&entry);
        add_resource_definitions(&mut defs, &spec);
        add_resource_paths(&mut paths, &spec);
    }

    json!({
        "swagger": "2.0",
        "info": {
            "title": "Kubernetes",
            "version": "v1.38.0-tachyk"
        },
        "paths": paths,
        "definitions": defs
    })
}

/// Returns the OpenAPI v3 discovery index (`GET /openapi/v3`) mapping each
/// group-version path (e.g. `api/v1`, `apis/apps/v1`) to its relative URL.
pub(crate) fn build_openapi_v3_index(crds: &CrdRegistry) -> Value {
    let mut gv_paths = std::collections::BTreeSet::<String>::new();
    for res in BUILTIN_RESOURCES {
        if res.group.is_empty() {
            gv_paths.insert(format!("api/{}", res.version));
        } else {
            gv_paths.insert(format!("apis/{}/{}", res.group, res.version));
        }
    }
    for crd in crds.all_entries() {
        gv_paths.insert(format!("apis/{}/{}", crd.group, crd.version));
    }

    let mut paths = Map::new();
    for gv in gv_paths {
        // Lightweight deterministic hash per path for ETag/cache busting.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in gv.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        paths.insert(
            gv.clone(),
            json!({
                "serverRelativeURL": format!("/openapi/v3/{gv}?hash={h:016X}"),
            }),
        );
    }

    json!({ "paths": Value::Object(paths) })
}

/// Builds an OpenAPI 3.0.0 schema document for a single group-version path
/// such as `api/v1` or `apis/apps/v1`.
pub(crate) fn build_openapi_v3_gv(crds: &CrdRegistry, gv_path: &str) -> Option<Value> {
    let mut resources: Vec<OpenApiResource> = Vec::new();
    if let Some(ver) = gv_path.strip_prefix("api/") {
        for res in BUILTIN_RESOURCES {
            if res.group.is_empty() && res.version == ver {
                resources.push(from_builtin(res));
            }
        }
    } else if let Some(rest) = gv_path.strip_prefix("apis/")
        && let Some((group, ver)) = rest.split_once('/')
    {
        for res in BUILTIN_RESOURCES {
            if res.group == group && res.version == ver {
                resources.push(from_builtin(res));
            }
        }
        for crd in crds.all_entries() {
            if crd.group == group && crd.version == ver {
                resources.push(from_crd(&crd));
            }
        }
    }

    if resources.is_empty() {
        return None;
    }

    let mut schemas = Map::new();
    schemas.insert(
        "io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta".to_string(),
        json!({
            "description": "ObjectMeta is metadata that all persisted resources must have.",
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Name must be unique within a namespace."
                },
                "namespace": {
                    "type": "string",
                    "description": "Namespace defines the space within which each name must be unique."
                },
                "uid": {
                    "type": "string",
                    "description": "UID is the unique in time and space value for this object."
                },
                "resourceVersion": {
                    "type": "string",
                    "description": "An opaque value that represents the internal version of this object."
                },
                "generation": {
                    "type": "integer",
                    "format": "int64",
                    "description": "A sequence number representing a specific generation of the desired state."
                },
                "creationTimestamp": {
                    "type": "string",
                    "format": "date-time",
                    "description": "CreationTimestamp is a timestamp representing the server time when this object was created. It is not guaranteed to be set in happens-before order across separate operations. Clients may not set this value. It is represented in RFC3339 form and is in UTC."
                },
                "deletionTimestamp": {
                    "type": "string",
                    "format": "date-time",
                    "description": "DeletionTimestamp is RFC 3339 date and time at which this resource will be deleted."
                },
                "labels": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Map of string keys and values that can be used to organize and categorize objects."
                },
                "annotations": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Annotations is an unstructured key value map stored with a resource."
                },
                "finalizers": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Must be empty before the object is deleted from the registry."
                }
            }
        }),
    );
    schemas.insert(
        "io.k8s.apimachinery.pkg.apis.meta.v1.ListMeta".to_string(),
        json!({
            "type": "object",
            "properties": {
                "resourceVersion": { "type": "string" },
                "continue": { "type": "string" },
                "remainingItemCount": { "type": "integer", "format": "int64" }
            }
        }),
    );
    schemas.insert(
        "io.k8s.apimachinery.pkg.apis.meta.v1.Status".to_string(),
        json!({
            "type": "object",
            "properties": {
                "apiVersion": { "type": "string" },
                "kind": { "type": "string" },
                "status": { "type": "string" },
                "message": { "type": "string" },
                "reason": { "type": "string" },
                "code": { "type": "integer", "format": "int32" }
            }
        }),
    );

    let mut paths = Map::new();
    for res in &resources {
        let mut obj_props = Map::new();
        obj_props.insert(
            "apiVersion".to_string(),
            json!({
                "description": "APIVersion defines the versioned schema of this representation of an object. Servers should convert recognized schemas to the latest internal value, and may reject unrecognized values.",
                "type": "string"
            }),
        );
        obj_props.insert(
            "kind".to_string(),
            json!({
                "description": "Kind is a string value representing the REST resource this object represents. Servers may infer this from the endpoint the client submits requests to.",
                "type": "string"
            }),
        );
        obj_props.insert(
            "metadata".to_string(),
            json!({
                "description": "Standard object's metadata.",
                "allOf": [{ "$ref": "#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta" }]
            }),
        );
        for (k, v) in &res.extra_properties {
            obj_props.insert(k.clone(), v.clone());
        }

        let mut v3_def = Map::new();
        v3_def.insert("type".to_string(), Value::String("object".to_string()));
        if let Some(ref desc) = res.description {
            v3_def.insert("description".to_string(), Value::String(desc.clone()));
        }
        if !res.required.is_empty() {
            v3_def.insert("required".to_string(), json!(res.required));
        }
        if !res.is_schemaless_crd {
            v3_def.insert("properties".to_string(), Value::Object(obj_props));
        }
        if res.preserve_unknown_fields {
            v3_def.insert(
                "x-kubernetes-preserve-unknown-fields".to_string(),
                Value::Bool(true),
            );
        }
        v3_def.insert(
            "x-kubernetes-group-version-kind".to_string(),
            json!([{
                "group": res.group,
                "version": res.version,
                "kind": res.kind,
            }]),
        );
        schemas.insert(res.def_name.clone(), Value::Object(v3_def));
        schemas.insert(
            res.list_def_name.clone(),
            json!({
                "type": "object",
                "required": ["items"],
                "properties": {
                    "apiVersion": { "type": "string" },
                    "kind": { "type": "string" },
                    "metadata": { "$ref": "#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.ListMeta" },
                    "items": {
                        "type": "array",
                        "items": { "$ref": format!("#/components/schemas/{}", res.def_name) }
                    }
                },
                "x-kubernetes-group-version-kind": [{
                    "group": res.group,
                    "version": res.version,
                    "kind": res.list_kind,
                }]
            }),
        );

        let base_path = if res.group.is_empty() {
            format!("/api/{}", res.version)
        } else {
            format!("/apis/{}/{}", res.group, res.version)
        };
        let collection_path = if res.namespaced {
            format!("{base_path}/namespaces/{{namespace}}/{}", res.plural)
        } else {
            format!("{base_path}/{}", res.plural)
        };
        let item_path = format!("{collection_path}/{{name}}");

        let op_gvk = json!({
            "group": res.group,
            "version": res.version,
            "kind": res.kind,
        });
        paths.insert(
            collection_path,
            json!({
                "get": {
                    "x-kubernetes-action": "list",
                    "x-kubernetes-group-version-kind": op_gvk,
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": format!("#/components/schemas/{}", res.list_def_name) }
                                }
                            }
                        }
                    }
                },
                "post": {
                    "x-kubernetes-action": "post",
                    "x-kubernetes-group-version-kind": op_gvk,
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": { "$ref": format!("#/components/schemas/{}", res.def_name) }
                            }
                        }
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": format!("#/components/schemas/{}", res.def_name) }
                                }
                            }
                        }
                    }
                }
            }),
        );
        paths.insert(
            item_path,
            json!({
                "get": {
                    "x-kubernetes-action": "get",
                    "x-kubernetes-group-version-kind": op_gvk,
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": format!("#/components/schemas/{}", res.def_name) }
                                }
                            }
                        }
                    }
                },
                "put": {
                    "x-kubernetes-action": "put",
                    "x-kubernetes-group-version-kind": op_gvk,
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": { "$ref": format!("#/components/schemas/{}", res.def_name) }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": format!("#/components/schemas/{}", res.def_name) }
                                }
                            }
                        }
                    }
                },
                "delete": {
                    "x-kubernetes-action": "delete",
                    "x-kubernetes-group-version-kind": op_gvk,
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.Status" }
                                }
                            }
                        }
                    }
                },
                "patch": {
                    "x-kubernetes-action": "patch",
                    "x-kubernetes-group-version-kind": op_gvk,
                    "parameters": [
                        {
                            "name": "fieldValidation",
                            "in": "query",
                            "description": "fieldValidation instructs the server on how to handle objects in the request (POST/PUT/PATCH) containing unknown or duplicate fields. Valid values are: Ignore, Warn, Strict.",
                            "schema": { "type": "string", "default": "Warn" }
                        }
                    ],
                    "requestBody": {
                        "content": {
                            "application/apply-patch+yaml": {
                                "schema": { "$ref": "#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.Patch" }
                            },
                            "application/json-patch+json": {
                                "schema": { "$ref": "#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.Patch" }
                            },
                            "application/merge-patch+json": {
                                "schema": { "$ref": "#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.Patch" }
                            },
                            "application/strategic-merge-patch+json": {
                                "schema": { "$ref": "#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.Patch" }
                            }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": format!("#/components/schemas/{}", res.def_name) }
                                }
                            }
                        }
                    }
                }
            }),
        );
    }

    schemas
        .entry("io.k8s.apimachinery.pkg.apis.meta.v1.Patch".to_string())
        .or_insert_with(|| {
            json!({
                "description": "Patch is provided to give a concrete name and type to the Kubernetes PATCH request body.",
                "type": "object"
            })
        });

    Some(json!({
        "openapi": "3.0.0",
        "info": {
            "title": "Kubernetes",
            "version": "v1.38.0-tachyk"
        },
        "paths": Value::Object(paths),
        "components": {
            "schemas": Value::Object(schemas)
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::CrdRegistry;

    #[test]
    fn crd_openapi_v2_publishes_standard_apiversion_and_kind_descriptions() {
        let crds = CrdRegistry::new();
        let crd = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "foos.example.com" },
            "spec": {
                "group": "example.com",
                "names": {
                    "plural": "foos",
                    "singular": "foo",
                    "kind": "Foo",
                    "listKind": "FooList"
                },
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {
                        "openAPIV3Schema": {
                            "description": "Foo CRD for Testing",
                            "type": "object",
                            "properties": {
                                "spec": {
                                    "description": "Specification of Foo",
                                    "type": "object"
                                }
                            }
                        }
                    }
                }]
            }
        });
        crds.upsert_from_crd(&crd).unwrap();
        let doc = build_openapi_v2(&crds);
        let def = &doc["definitions"]["com.example.v1.Foo"];
        assert_eq!(def["description"], "Foo CRD for Testing");
        let av_desc = def["properties"]["apiVersion"]["description"]
            .as_str()
            .unwrap_or("");
        assert!(
            av_desc.contains("APIVersion defines"),
            "missing apiVersion description: {av_desc}"
        );
        let kind_desc = def["properties"]["kind"]["description"]
            .as_str()
            .unwrap_or("");
        assert!(
            kind_desc.contains("Kind is a string value"),
            "missing kind description: {kind_desc}"
        );
        assert_eq!(
            def["properties"]["spec"]["description"],
            "Specification of Foo"
        );

        let v3_doc = build_openapi_v3_gv(&crds, "apis/example.com/v1").unwrap();
        let v3_def = &v3_doc["components"]["schemas"]["com.example.v1.Foo"];
        assert_eq!(v3_def["description"], "Foo CRD for Testing");
        let v3_av_desc = v3_def["properties"]["apiVersion"]["description"]
            .as_str()
            .unwrap_or("");
        assert!(
            v3_av_desc.contains("APIVersion defines"),
            "missing v3 apiVersion description: {v3_av_desc}"
        );
        let v3_kind_desc = v3_def["properties"]["kind"]["description"]
            .as_str()
            .unwrap_or("");
        assert!(
            v3_kind_desc.contains("Kind is a string value"),
            "missing v3 kind description: {v3_kind_desc}"
        );
        assert_eq!(
            v3_def["properties"]["spec"]["description"],
            "Specification of Foo"
        );
    }

    #[test]
    fn openapi_v3_patch_operations_advertise_field_validation() {
        // kubectl and Helm look for a PATCH operation carrying the resource GVK
        // and the `fieldValidation` query parameter in the OpenAPI v3 document.
        // Without it they fall back to the protobuf OpenAPI v2 endpoint.
        let crds = CrdRegistry::new();
        for (gv, path, kind) in [
            (
                "api/v1",
                "/api/v1/namespaces/{namespace}/serviceaccounts/{name}",
                "ServiceAccount",
            ),
            (
                "apis/apps/v1",
                "/apis/apps/v1/namespaces/{namespace}/deployments/{name}",
                "Deployment",
            ),
        ] {
            let doc = build_openapi_v3_gv(&crds, gv).expect("v3 doc");
            let patch = &doc["paths"][path]["patch"];
            assert_eq!(patch["x-kubernetes-group-version-kind"]["kind"], kind);
            assert_eq!(patch["x-kubernetes-action"], "patch");
            let params = patch["parameters"].as_array().expect("patch parameters");
            assert!(
                params
                    .iter()
                    .any(|p| p["name"] == "fieldValidation" && p["in"] == "query"),
                "{kind} PATCH must advertise fieldValidation"
            );
        }
    }

    #[test]
    fn openapi_v2_and_v3_include_object_meta_creation_timestamp_description() {
        let crds = CrdRegistry::new();
        let v2 = build_openapi_v2(&crds);
        let v2_desc = v2["definitions"]["io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"]["properties"]["creationTimestamp"]["description"]
            .as_str()
            .expect("v2 creationTimestamp description");
        assert!(v2_desc.contains("CreationTimestamp is a timestamp"));

        let v3 = build_openapi_v3_gv(&crds, "api/v1").expect("api/v1 v3 doc");
        let v3_desc = v3["components"]["schemas"]["io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"]["properties"]["creationTimestamp"]["description"]
            .as_str()
            .expect("v3 creationTimestamp description");
        assert!(v3_desc.contains("CreationTimestamp is a timestamp"));
    }

    #[test]
    fn crd_openapi_omits_preserve_unknown_fields_unless_declared() {
        let crds = CrdRegistry::new();
        let strict_crd = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "foos.example.com" },
            "spec": {
                "group": "example.com",
                "names": {
                    "plural": "foos",
                    "singular": "foo",
                    "kind": "Foo",
                    "listKind": "FooList"
                },
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {
                        "openAPIV3Schema": {
                            "description": "Foo CRD for Testing",
                            "type": "object",
                            "properties": {
                                "spec": {
                                    "description": "Specification of Foo",
                                    "type": "object"
                                }
                            }
                        }
                    }
                }]
            }
        });
        let open_crd = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "bars.example.com" },
            "spec": {
                "group": "example.com",
                "names": {
                    "plural": "bars",
                    "singular": "bar",
                    "kind": "Bar",
                    "listKind": "BarList"
                },
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {
                        "openAPIV3Schema": {
                            "description": "Bar CRD preserving unknown fields",
                            "type": "object",
                            "x-kubernetes-preserve-unknown-fields": true,
                            "properties": {
                                "spec": { "type": "object" }
                            }
                        }
                    }
                }]
            }
        });
        crds.upsert_from_crd(&strict_crd).unwrap();
        crds.upsert_from_crd(&open_crd).unwrap();

        let v2 = build_openapi_v2(&crds);
        let strict_v2 = &v2["definitions"]["com.example.v1.Foo"];
        assert!(
            strict_v2
                .get("x-kubernetes-preserve-unknown-fields")
                .is_none(),
            "CRD without x-kubernetes-preserve-unknown-fields must not emit it in v2: {strict_v2}"
        );
        let open_v2 = &v2["definitions"]["com.example.v1.Bar"];
        assert_eq!(
            open_v2.get("x-kubernetes-preserve-unknown-fields"),
            Some(&Value::Bool(true)),
            "CRD with x-kubernetes-preserve-unknown-fields: true must emit it in v2"
        );
        // Built-in partial schemas continue to preserve unknown fields.
        assert_eq!(
            v2["definitions"]["io.k8s.api.rbac.v1.ClusterRole"]
                .get("x-kubernetes-preserve-unknown-fields"),
            Some(&Value::Bool(true))
        );

        let v3 = build_openapi_v3_gv(&crds, "apis/example.com/v1").expect("v3 doc");
        let strict_v3 = &v3["components"]["schemas"]["com.example.v1.Foo"];
        assert!(
            strict_v3
                .get("x-kubernetes-preserve-unknown-fields")
                .is_none(),
            "CRD without x-kubernetes-preserve-unknown-fields must not emit it in v3: {strict_v3}"
        );
        let open_v3 = &v3["components"]["schemas"]["com.example.v1.Bar"];
        assert_eq!(
            open_v3.get("x-kubernetes-preserve-unknown-fields"),
            Some(&Value::Bool(true)),
            "CRD with x-kubernetes-preserve-unknown-fields: true must emit it in v3"
        );
    }

    #[test]
    fn crd_openapi_publishes_multiple_crds_in_same_group_version() {
        let crds = CrdRegistry::new();
        for (plural, singular, kind, list_kind, desc) in [
            ("foos", "foo", "Foo", "FooList", "Foo CRD for Testing"),
            (
                "waldos",
                "waldo",
                "Waldo",
                "WaldoList",
                "Waldo CRD for Testing",
            ),
        ] {
            let crd = json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": { "name": format!("{plural}.common.example.com") },
                "spec": {
                    "group": "common.example.com",
                    "names": {
                        "plural": plural,
                        "singular": singular,
                        "kind": kind,
                        "listKind": list_kind
                    },
                    "scope": "Namespaced",
                    "versions": [{
                        "name": "v6",
                        "served": true,
                        "storage": true,
                        "schema": {
                            "openAPIV3Schema": {
                                "description": desc,
                                "type": "object",
                                "properties": {
                                    "spec": { "type": "object" }
                                }
                            }
                        }
                    }]
                }
            });
            crds.upsert_from_crd(&crd).unwrap();
        }

        let v2 = build_openapi_v2(&crds);
        for (def_name, desc) in [
            ("com.example.common.v6.Foo", "Foo CRD for Testing"),
            ("com.example.common.v6.Waldo", "Waldo CRD for Testing"),
        ] {
            let def = &v2["definitions"][def_name];
            assert_eq!(def["description"], desc);
            assert!(def.get("x-kubernetes-preserve-unknown-fields").is_none());
        }

        let v3 = build_openapi_v3_gv(&crds, "apis/common.example.com/v6").expect("v3 doc");
        assert_eq!(
            v3["components"]["schemas"]["com.example.common.v6.Foo"]["description"],
            "Foo CRD for Testing"
        );
        assert_eq!(
            v3["components"]["schemas"]["com.example.common.v6.Waldo"]["description"],
            "Waldo CRD for Testing"
        );
    }

    #[test]
    fn crd_openapi_removes_definition_when_version_becomes_unserved() {
        let crds = CrdRegistry::new();
        let make_crd = |v5_served: bool| {
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": { "name": "widgets.multi.example.com" },
                "spec": {
                    "group": "multi.example.com",
                    "names": {
                        "plural": "widgets",
                        "singular": "widget",
                        "kind": "Widget",
                        "listKind": "WidgetList"
                    },
                    "scope": "Namespaced",
                    "versions": [
                        {
                            "name": "v5",
                            "served": v5_served,
                            "storage": true,
                            "schema": {
                                "openAPIV3Schema": {
                                    "description": "Widget v5",
                                    "type": "object",
                                    "properties": { "spec": { "type": "object" } }
                                }
                            }
                        },
                        {
                            "name": "v6",
                            "served": true,
                            "storage": false,
                            "schema": {
                                "openAPIV3Schema": {
                                    "description": "Widget v6",
                                    "type": "object",
                                    "properties": { "spec": { "type": "object" } }
                                }
                            }
                        }
                    ]
                }
            })
        };

        crds.upsert_from_crd(&make_crd(true)).unwrap();
        let v2_before = build_openapi_v2(&crds);
        assert!(
            v2_before["definitions"]
                .get("com.example.multi.v5.Widget")
                .is_some()
        );
        assert!(
            v2_before["definitions"]
                .get("com.example.multi.v6.Widget")
                .is_some()
        );
        assert!(
            v2_before["definitions"]["com.example.multi.v5.Widget"]
                .get("x-kubernetes-preserve-unknown-fields")
                .is_none()
        );

        crds.upsert_from_crd(&make_crd(false)).unwrap();
        let v2_after = build_openapi_v2(&crds);
        assert!(
            v2_after["definitions"]
                .get("com.example.multi.v5.Widget")
                .is_none(),
            "unserved version v5 must be removed from OpenAPI v2"
        );
        assert!(
            v2_after["definitions"]
                .get("com.example.multi.v6.Widget")
                .is_some()
        );
        assert!(
            build_openapi_v3_gv(&crds, "apis/multi.example.com/v5").is_none(),
            "unserved version v5 must not be published in OpenAPI v3"
        );
        assert!(build_openapi_v3_gv(&crds, "apis/multi.example.com/v6").is_some());
    }
}
