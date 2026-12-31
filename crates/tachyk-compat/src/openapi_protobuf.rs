//! Protobuf encoding of the Swagger 2.0 OpenAPI document (GET /openapi/v2).
//!
//! Kubernetes clients built on client-go (including Argo CD) request the protobuf form
//! application/com.github.proto-openapi.spec.v2@v1.0+protobuf, which is the
//! gnostic.openapiv2.Document message. This module converts the JSON document produced by
//! the OpenAPI builder into that wire format without external dependencies.

use serde_json::Value;

/// Response Content-Type for the protobuf document. kube-openapi answers with the dotted
/// spelling even when the request used `@`, because client-go parses the response
/// Content-Type with Go's mime.ParseMediaType, which rejects `@` in the subtype
/// ("mime: unexpected content after media subtype").
pub(crate) const OPENAPI_PROTOBUF_CONTENT_TYPE: &str =
    "application/com.github.proto-openapi.spec.v2.v1.0+protobuf";

/// client-go sends this spelling in the Accept header.
const OPENAPI_PROTOBUF_ACCEPT_AT: &str =
    "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";

/// True when an Accept header asks for the protobuf OpenAPI v2 document.
pub(crate) fn accepts_openapi_protobuf(accept: &str) -> bool {
    accept.contains(OPENAPI_PROTOBUF_CONTENT_TYPE)
        || accept.contains(OPENAPI_PROTOBUF_ACCEPT_AT)
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_tag(out: &mut Vec<u8>, field: u32, wire: u8) {
    put_varint(out, (u64::from(field) << 3) | u64::from(wire));
}

fn put_bytes(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    put_tag(out, field, 2);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn put_str(out: &mut Vec<u8>, field: u32, s: &str) {
    put_bytes(out, field, s.as_bytes());
}

fn put_msg(out: &mut Vec<u8>, field: u32, msg: &[u8]) {
    put_bytes(out, field, msg);
}

fn put_bool(out: &mut Vec<u8>, field: u32, b: bool) {
    put_tag(out, field, 0);
    put_varint(out, u64::from(b));
}

fn put_int(out: &mut Vec<u8>, field: u32, v: i64) {
    put_tag(out, field, 0);
    put_varint(out, v as u64);
}

fn put_double(out: &mut Vec<u8>, field: u32, v: f64) {
    put_tag(out, field, 1);
    out.extend_from_slice(&v.to_le_bytes());
}

fn s<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// Any { yaml = 2 }: gnostic stores extension and default values as YAML, and JSON is valid YAML.
fn any_yaml(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    put_str(&mut out, 2, &serde_json::to_string(v).unwrap_or_default());
    out
}

/// NamedAny { name = 1, value = 2 }.
fn named_any(name: &str, v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    put_str(&mut out, 1, name);
    put_msg(&mut out, 2, &any_yaml(v));
    out
}

fn vendor_extensions(out: &mut Vec<u8>, field: u32, v: &Value) {
    if let Some(map) = v.as_object() {
        for (k, val) in map {
            if k.starts_with("x-") {
                put_msg(out, field, &named_any(k, val));
            }
        }
    }
}

fn strings(out: &mut Vec<u8>, field: u32, v: Option<&Value>) {
    if let Some(arr) = v.and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                put_str(out, field, s);
            }
        }
    }
}

fn encode_schema(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    let Some(map) = v.as_object() else {
        return out;
    };
    if let Some(r) = s(v, "$ref") {
        put_str(&mut out, 1, r);
    }
    if let Some(f) = s(v, "format") {
        put_str(&mut out, 2, f);
    }
    if let Some(t) = s(v, "title") {
        put_str(&mut out, 3, t);
    }
    if let Some(d) = s(v, "description") {
        put_str(&mut out, 4, d);
    }
    if let Some(d) = map.get("default") {
        put_msg(&mut out, 5, &any_yaml(d));
    }
    for (key, field) in [("multipleOf", 6), ("maximum", 7), ("minimum", 9)] {
        if let Some(n) = map.get(key).and_then(Value::as_f64) {
            put_double(&mut out, field, n);
        }
    }
    if let Some(b) = map.get("exclusiveMaximum").and_then(Value::as_bool) {
        put_bool(&mut out, 8, b);
    }
    if let Some(b) = map.get("exclusiveMinimum").and_then(Value::as_bool) {
        put_bool(&mut out, 10, b);
    }
    for (key, field) in [
        ("maxLength", 11),
        ("minLength", 12),
        ("maxItems", 14),
        ("minItems", 15),
        ("maxProperties", 17),
        ("minProperties", 18),
    ] {
        if let Some(n) = map.get(key).and_then(Value::as_i64) {
            put_int(&mut out, field, n);
        }
    }
    if let Some(p) = s(v, "pattern") {
        put_str(&mut out, 13, p);
    }
    if let Some(b) = map.get("uniqueItems").and_then(Value::as_bool) {
        put_bool(&mut out, 16, b);
    }
    strings(&mut out, 19, map.get("required"));
    if let Some(arr) = map.get("enum").and_then(Value::as_array) {
        for item in arr {
            put_msg(&mut out, 20, &any_yaml(item));
        }
    }
    if let Some(ap) = map.get("additionalProperties") {
        let mut item = Vec::new();
        if let Some(b) = ap.as_bool() {
            put_bool(&mut item, 2, b);
        } else {
            put_msg(&mut item, 1, &encode_schema(ap));
        }
        put_msg(&mut out, 21, &item);
    }
    if let Some(t) = map.get("type") {
        let mut ti = Vec::new();
        if let Some(t) = t.as_str() {
            put_str(&mut ti, 1, t);
        } else {
            strings(&mut ti, 1, Some(t));
        }
        put_msg(&mut out, 22, &ti);
    }
    if let Some(items) = map.get("items") {
        let mut ii = Vec::new();
        if let Some(arr) = items.as_array() {
            for item in arr {
                put_msg(&mut ii, 1, &encode_schema(item));
            }
        } else {
            put_msg(&mut ii, 1, &encode_schema(items));
        }
        put_msg(&mut out, 23, &ii);
    }
    if let Some(arr) = map.get("allOf").and_then(Value::as_array) {
        for item in arr {
            put_msg(&mut out, 24, &encode_schema(item));
        }
    }
    if let Some(props) = map.get("properties").and_then(Value::as_object) {
        let mut p = Vec::new();
        for (name, schema) in props {
            let mut named = Vec::new();
            put_str(&mut named, 1, name);
            put_msg(&mut named, 2, &encode_schema(schema));
            put_msg(&mut p, 1, &named);
        }
        put_msg(&mut out, 25, &p);
    }
    if let Some(d) = s(v, "discriminator") {
        put_str(&mut out, 26, d);
    }
    if let Some(b) = map.get("readOnly").and_then(Value::as_bool) {
        put_bool(&mut out, 27, b);
    }
    if let Some(e) = map.get("example") {
        put_msg(&mut out, 30, &any_yaml(e));
    }
    vendor_extensions(&mut out, 31, v);
    out
}

fn encode_parameter(p: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    let location = s(p, "in").unwrap_or("query");
    if location == "body" || p.get("schema").is_some() {
        let mut body = Vec::new();
        if let Some(d) = s(p, "description") {
            put_str(&mut body, 1, d);
        }
        if let Some(n) = s(p, "name") {
            put_str(&mut body, 2, n);
        }
        put_str(&mut body, 3, location);
        if let Some(r) = p.get("required").and_then(Value::as_bool) {
            put_bool(&mut body, 4, r);
        }
        if let Some(schema) = p.get("schema") {
            put_msg(&mut body, 5, &encode_schema(schema));
        }
        vendor_extensions(&mut body, 6, p);
        put_msg(&mut out, 1, &body);
        return out;
    }
    let (field, header_like) = match location {
        "header" => (1, true),
        "formData" => (2, false),
        "path" => (4, true),
        _ => (3, false),
    };
    let mut sub = Vec::new();
    if let Some(r) = p.get("required").and_then(Value::as_bool) {
        put_bool(&mut sub, 1, r);
    }
    put_str(&mut sub, 2, location);
    if let Some(d) = s(p, "description") {
        put_str(&mut sub, 3, d);
    }
    if let Some(n) = s(p, "name") {
        put_str(&mut sub, 4, n);
    }
    let (type_field, vendor_field) = if header_like { (5, 22) } else { (6, 23) };
    if !header_like && let Some(b) = p.get("allowEmptyValue").and_then(Value::as_bool) {
        put_bool(&mut sub, 5, b);
    }
    if let Some(t) = s(p, "type") {
        put_str(&mut sub, type_field, t);
    }
    if let Some(f) = s(p, "format") {
        put_str(&mut sub, type_field + 1, f);
    }
    vendor_extensions(&mut sub, vendor_field, p);
    let mut non_body = Vec::new();
    put_msg(&mut non_body, field, &sub);
    put_msg(&mut out, 2, &non_body);
    out
}

fn encode_operation(op: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    strings(&mut out, 1, op.get("tags"));
    if let Some(x) = s(op, "summary") {
        put_str(&mut out, 2, x);
    }
    if let Some(x) = s(op, "description") {
        put_str(&mut out, 3, x);
    }
    if let Some(x) = s(op, "operationId") {
        put_str(&mut out, 5, x);
    }
    strings(&mut out, 6, op.get("produces"));
    strings(&mut out, 7, op.get("consumes"));
    if let Some(params) = op.get("parameters").and_then(Value::as_array) {
        for p in params {
            let mut item = Vec::new();
            if let Some(r) = s(p, "$ref") {
                let mut jr = Vec::new();
                put_str(&mut jr, 1, r);
                put_msg(&mut item, 2, &jr);
            } else {
                put_msg(&mut item, 1, &encode_parameter(p));
            }
            put_msg(&mut out, 8, &item);
        }
    }
    if let Some(responses) = op.get("responses").and_then(Value::as_object) {
        let mut rs = Vec::new();
        for (code, resp) in responses {
            let mut value = Vec::new();
            if let Some(r) = s(resp, "$ref") {
                let mut jr = Vec::new();
                put_str(&mut jr, 1, r);
                put_msg(&mut value, 2, &jr);
            } else {
                let mut r = Vec::new();
                if let Some(d) = s(resp, "description") {
                    put_str(&mut r, 1, d);
                }
                if let Some(schema) = resp.get("schema") {
                    let mut item = Vec::new();
                    put_msg(&mut item, 1, &encode_schema(schema));
                    put_msg(&mut r, 2, &item);
                }
                vendor_extensions(&mut r, 5, resp);
                put_msg(&mut value, 1, &r);
            }
            let mut named = Vec::new();
            put_str(&mut named, 1, code);
            put_msg(&mut named, 2, &value);
            put_msg(&mut rs, 1, &named);
        }
        put_msg(&mut out, 9, &rs);
    }
    strings(&mut out, 10, op.get("schemes"));
    if let Some(b) = op.get("deprecated").and_then(Value::as_bool) {
        put_bool(&mut out, 11, b);
    }
    vendor_extensions(&mut out, 13, op);
    out
}

/// Encodes a Swagger 2.0 JSON document as a gnostic.openapiv2.Document protobuf message.
pub(crate) fn encode_openapi_v2_protobuf(doc: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(x) = s(doc, "swagger") {
        put_str(&mut out, 1, x);
    }
    if let Some(info) = doc.get("info") {
        let mut i = Vec::new();
        if let Some(x) = s(info, "title") {
            put_str(&mut i, 1, x);
        }
        if let Some(x) = s(info, "version") {
            put_str(&mut i, 2, x);
        }
        if let Some(x) = s(info, "description") {
            put_str(&mut i, 3, x);
        }
        put_msg(&mut out, 2, &i);
    }
    if let Some(paths) = doc.get("paths").and_then(Value::as_object) {
        let mut ps = Vec::new();
        for (path, item) in paths {
            let mut pi = Vec::new();
            for (method, field) in [
                ("get", 2),
                ("put", 3),
                ("post", 4),
                ("delete", 5),
                ("options", 6),
                ("head", 7),
                ("patch", 8),
            ] {
                if let Some(op) = item.get(method) {
                    put_msg(&mut pi, field, &encode_operation(op));
                }
            }
            let mut named = Vec::new();
            put_str(&mut named, 1, path);
            put_msg(&mut named, 2, &pi);
            put_msg(&mut ps, 2, &named);
        }
        put_msg(&mut out, 8, &ps);
    }
    if let Some(defs) = doc.get("definitions").and_then(Value::as_object) {
        let mut ds = Vec::new();
        for (name, schema) in defs {
            let mut named = Vec::new();
            put_str(&mut named, 1, name);
            put_msg(&mut named, 2, &encode_schema(schema));
            put_msg(&mut ds, 1, &named);
        }
        put_msg(&mut out, 9, &ds);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn encodes_document_header_and_vendor_extensions() {
        let doc = json!({
            "swagger": "2.0",
            "info": {"title": "Kubernetes", "version": "v1"},
            "paths": {},
            "definitions": {
                "io.k8s.api.rbac.v1.ClusterRole": {
                    "type": "object",
                    "properties": {"rules": {"type": "array", "items": {"type": "object"}}},
                    "x-kubernetes-preserve-unknown-fields": true
                }
            }
        });
        let bytes = encode_openapi_v2_protobuf(&doc);
        assert!(bytes.windows(3).any(|w| w == b"2.0"));
        let needle = b"x-kubernetes-preserve-unknown-fields";
        assert!(bytes.windows(needle.len()).any(|w| w == needle));
        assert_ne!(bytes.first(), Some(&b'{'));
    }

    #[test]
    fn recognizes_client_go_protobuf_accept_header() {
        assert!(accepts_openapi_protobuf(
            "application/com.github.proto-openapi.spec.v2@v1.0+protobuf"
        ));
        assert!(accepts_openapi_protobuf(
            "application/com.github.proto-openapi.spec.v2.v1.0+protobuf"
        ));
        assert!(!accepts_openapi_protobuf("application/json"));
    }
}
