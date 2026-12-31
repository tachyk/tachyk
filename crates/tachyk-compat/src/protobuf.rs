//! Zero-dependency Kubernetes Protobuf wire decoder (`application/vnd.kubernetes.protobuf`).
//!
//! Decodes the Kubernetes `k8s\x00` + `runtime.Unknown` envelope and converts standard
//! Kubernetes protobuf payloads into `serde_json::Value` so the HTTP shim handles JSON
//! and Protobuf requests identically with zero overhead on the plain JSON fast path.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde_json::{Map, Value, json};

pub(crate) const K8S_PROTOBUF_CONTENT_TYPE: &str = "application/vnd.kubernetes.protobuf";
const K8S_PROTOBUF_MAGIC: &[u8; 4] = b"k8s\x00";

/// Fast-path check: returns true only when `Content-Type` is Kubernetes Protobuf.
#[inline]
pub(crate) fn is_k8s_protobuf_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let media = ct.split(';').next().unwrap_or(ct).trim();
    media.eq_ignore_ascii_case(K8S_PROTOBUF_CONTENT_TYPE)
}

/// Decodes a request body as JSON (fast path) or Kubernetes Protobuf when `Content-Type`
/// is `application/vnd.kubernetes.protobuf` (or body starts with `k8s\x00`).
pub(crate) fn decode_request_body(
    content_type: Option<&str>,
    body: &[u8],
    fallback_api_version: &str,
    fallback_kind: &str,
) -> Result<Value, String> {
    if is_k8s_protobuf_content_type(content_type)
        || (body.len() >= 4 && &body[..4] == K8S_PROTOBUF_MAGIC)
    {
        return decode_k8s_protobuf(body, fallback_api_version, fallback_kind);
    }
    serde_json::from_slice(body).map_err(|e| e.to_string())
}

/// Wraps a JSON response inside a `k8s\x00` `runtime.Unknown` envelope with
/// `contentType = "application/json"` for clients that accept only Protobuf.
#[allow(dead_code)]
pub(crate) fn encode_unknown_json_envelope(
    api_version: &str,
    kind: &str,
    json_bytes: &[u8],
) -> Vec<u8> {
    let mut type_meta = Vec::with_capacity(api_version.len() + kind.len() + 8);
    if !api_version.is_empty() {
        write_bytes_field(&mut type_meta, 1, api_version.as_bytes());
    }
    if !kind.is_empty() {
        write_bytes_field(&mut type_meta, 2, kind.as_bytes());
    }
    let mut out = Vec::with_capacity(4 + type_meta.len() + json_bytes.len() + 32);
    out.extend_from_slice(K8S_PROTOBUF_MAGIC);
    write_bytes_field(&mut out, 1, &type_meta);
    write_bytes_field(&mut out, 2, json_bytes);
    write_bytes_field(&mut out, 4, b"application/json");
    out
}

/// Low-level protobuf wire reader over a byte slice.
struct PbReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PbReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64, String> {
        let mut out: u64 = 0;
        let mut shift = 0u32;
        while self.pos < self.buf.len() {
            let b = self.buf[self.pos];
            self.pos += 1;
            out |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
            if shift >= 64 {
                return Err("protobuf varint overflow".to_string());
            }
        }
        Err("unexpected EOF reading protobuf varint".to_string())
    }

    fn read_tag(&mut self) -> Result<(u32, u8), String> {
        let tag = self.read_varint()?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 {
            return Err("invalid protobuf field number 0".to_string());
        }
        Ok((field_num, wire_type))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_varint()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "protobuf length overflow".to_string())?;
        if end > self.buf.len() {
            return Err("unexpected EOF reading protobuf length-delimited field".to_string());
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_string(&mut self) -> Result<String, String> {
        let b = self.read_bytes()?;
        std::str::from_utf8(b)
            .map(str::to_string)
            .map_err(|e| format!("invalid UTF-8 in protobuf string: {e}"))
    }

    fn read_f64(&mut self) -> Result<f64, String> {
        if self.pos + 8 > self.buf.len() {
            return Err("unexpected EOF reading protobuf fixed64".to_string());
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(f64::from_le_bytes(bytes))
    }

    fn skip_field(&mut self, wire_type: u8) -> Result<(), String> {
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => {
                if self.pos + 8 > self.buf.len() {
                    return Err("unexpected EOF skipping 64-bit field".to_string());
                }
                self.pos += 8;
                Ok(())
            }
            2 => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            5 => {
                if self.pos + 4 > self.buf.len() {
                    return Err("unexpected EOF skipping 32-bit field".to_string());
                }
                self.pos += 4;
                Ok(())
            }
            _ => Err(format!("unsupported protobuf wire type {wire_type}")),
        }
    }
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn write_bytes_field(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
    write_varint(out, (u64::from(field_num) << 3) | 2);
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn decode_resource_quota(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut hard = Map::new();
                let mut scopes = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let (k, q) = read_map_string_quantity(sr.read_bytes()?)?;
                            hard.insert(k, Value::String(q));
                        }
                        (2, 2) => {
                            let s = sr.read_string()?;
                            if !s.is_empty() {
                                scopes.push(Value::String(s));
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                let mut spec = Map::new();
                if !hard.is_empty() {
                    spec.insert("hard".to_string(), Value::Object(hard));
                }
                if !scopes.is_empty() {
                    spec.insert("scopes".to_string(), Value::Array(scopes));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut hard = Map::new();
                let mut used = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let (k, q) = read_map_string_quantity(sr.read_bytes()?)?;
                            hard.insert(k, Value::String(q));
                        }
                        (2, 2) => {
                            let (k, q) = read_map_string_quantity(sr.read_bytes()?)?;
                            used.insert(k, Value::String(q));
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                let mut status = Map::new();
                if !hard.is_empty() {
                    status.insert("hard".to_string(), Value::Object(hard));
                }
                if !used.is_empty() {
                    status.insert("used".to_string(), Value::Object(used));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

#[cfg(test)]
fn write_varint_field(out: &mut Vec<u8>, field_num: u32, val: u64) {
    write_varint(out, u64::from(field_num) << 3);
    write_varint(out, val);
}

/// Decodes a Kubernetes `k8s\x00` + `runtime.Unknown` protobuf payload into JSON.
pub(crate) fn decode_k8s_protobuf(
    data: &[u8],
    fallback_api_version: &str,
    fallback_kind: &str,
) -> Result<Value, String> {
    if data.len() < 4 || &data[..4] != K8S_PROTOBUF_MAGIC {
        return Err("missing Kubernetes protobuf magic prefix (k8s\0)".to_string());
    }
    let mut r = PbReader::new(&data[4..]);
    let mut api_version = String::new();
    let mut kind = String::new();
    let mut raw: &[u8] = &[];
    let mut content_type = String::new();

    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            (1, 2) => {
                let tm = r.read_bytes()?;
                let mut tr = PbReader::new(tm);
                while !tr.is_eof() {
                    let (tf, twt) = tr.read_tag()?;
                    match (tf, twt) {
                        (1, 2) => api_version = tr.read_string()?,
                        (2, 2) => kind = tr.read_string()?,
                        _ => tr.skip_field(twt)?,
                    }
                }
            }
            (2, 2) => raw = r.read_bytes()?,
            (3, 2) => {
                let _ = r.read_bytes()?; // contentEncoding
            }
            (4, 2) => content_type = r.read_string()?,
            _ => r.skip_field(wt)?,
        }
    }

    let eff_api_version = if api_version.is_empty() {
        fallback_api_version
    } else {
        api_version.as_str()
    };
    let eff_kind = if kind.is_empty() {
        fallback_kind
    } else {
        kind.as_str()
    };

    // Embedded JSON inside runtime.Unknown envelope.
    if content_type.eq_ignore_ascii_case("application/json")
        || raw.first().is_some_and(|&b| b == b'{')
    {
        let mut val: Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
        if let Some(m) = val.as_object_mut() {
            if !eff_api_version.is_empty() {
                m.entry("apiVersion".to_string())
                    .or_insert_with(|| Value::String(eff_api_version.to_string()));
            }
            if !eff_kind.is_empty() {
                m.entry("kind".to_string())
                    .or_insert_with(|| Value::String(eff_kind.to_string()));
            }
        }
        return Ok(val);
    }

    let mut root = Map::new();
    if !eff_api_version.is_empty() {
        root.insert(
            "apiVersion".to_string(),
            Value::String(eff_api_version.to_string()),
        );
    }
    if !eff_kind.is_empty() {
        root.insert("kind".to_string(), Value::String(eff_kind.to_string()));
    }

    match eff_kind {
        "Namespace" => decode_namespace(raw, &mut root)?,
        "ServiceAccount" => decode_service_account(raw, &mut root)?,
        "ConfigMap" => decode_config_map(raw, &mut root)?,
        "Secret" => decode_secret(raw, &mut root)?,
        "Service" => decode_service(raw, &mut root)?,
        "Pod" => decode_pod(raw, &mut root)?,
        "Node" => decode_node(raw, &mut root)?,
        "Role" | "ClusterRole" => decode_role(raw, &mut root)?,
        "RoleBinding" | "ClusterRoleBinding" => decode_role_binding(raw, &mut root)?,
        "DeleteOptions" => decode_delete_options(raw, &mut root)?,
        "Status" => decode_status(raw, &mut root)?,
        "Eviction" => decode_eviction(raw, &mut root)?,
        "TokenRequest" => decode_token_request(raw, &mut root)?,
        "TokenReview" => decode_token_review(raw, &mut root)?,
        "SubjectAccessReview" | "SelfSubjectAccessReview" | "LocalSubjectAccessReview" => {
            decode_subject_access_review(raw, &mut root)?
        }
        "SelfSubjectRulesReview" => decode_self_subject_rules_review(raw, &mut root)?,
        "Lease" => decode_lease(raw, &mut root)?,
        "Event" => {
            if eff_api_version == "events.k8s.io/v1" {
                decode_events_v1_event(raw, &mut root)?;
            } else {
                decode_event(raw, &mut root)?;
            }
        }
        "LimitRange" => decode_limit_range(raw, &mut root)?,
        "ResourceQuota" => decode_resource_quota(raw, &mut root)?,
        "Deployment" => decode_deployment(raw, &mut root)?,
        "ReplicaSet" => decode_replicaset(raw, &mut root)?,
        "StatefulSet" => decode_statefulset(raw, &mut root)?,
        "DaemonSet" => decode_daemonset(raw, &mut root)?,
        "ReplicationController" => decode_replication_controller(raw, &mut root)?,
        "ControllerRevision" => decode_controller_revision(raw, &mut root)?,
        "PodDisruptionBudget" => decode_pod_disruption_budget(raw, &mut root)?,
        "Job" => decode_job(raw, &mut root)?,
        "CronJob" => decode_cronjob(raw, &mut root)?,
        "Scale" => decode_scale(raw, &mut root)?,
        "Endpoints" => decode_endpoints(raw, &mut root)?,
        "EndpointSlice" => decode_endpoint_slice(raw, &mut root)?,
        "CustomResourceDefinition" => decode_custom_resource_definition(raw, &mut root)?,
        "APIService" => decode_api_service(raw, &mut root)?,
        "MutatingAdmissionPolicy" => decode_mutating_admission_policy(raw, &mut root)?,
        "MutatingAdmissionPolicyBinding" => {
            decode_mutating_admission_policy_binding(raw, &mut root)?
        }
        "ValidatingWebhookConfiguration" => decode_webhook_configuration(raw, &mut root, false)?,
        "MutatingWebhookConfiguration" => decode_webhook_configuration(raw, &mut root, true)?,
        "PriorityLevelConfiguration" => decode_priority_level_configuration(raw, &mut root)?,
        "FlowSchema" => decode_flow_schema(raw, &mut root)?,
        "ValidatingAdmissionPolicy" => decode_validating_admission_policy(raw, &mut root)?,
        "ValidatingAdmissionPolicyBinding" => {
            decode_validating_admission_policy_binding(raw, &mut root)?
        }
        "CertificateSigningRequest" => decode_csr(raw, &mut root)?,
        "Ingress" => decode_ingress(raw, &mut root)?,
        "RuntimeClass" => decode_runtime_class(raw, &mut root)?,
        "ClusterTrustBundle" => decode_cluster_trust_bundle(raw, &mut root)?,
        "PodCertificateRequest" => decode_pod_certificate_request(raw, &mut root)?,
        "PersistentVolume" => decode_persistent_volume(raw, &mut root)?,
        "PersistentVolumeClaim" => decode_persistent_volume_claim(raw, &mut root)?,
        "PriorityClass" => decode_priority_class(raw, &mut root)?,
        _ => decode_generic_metadata_only(raw, &mut root)?,
    }

    Ok(Value::Object(root))
}

fn read_map_string_string(buf: &[u8]) -> Result<(String, String), String> {
    let mut r = PbReader::new(buf);
    let mut k = String::new();
    let mut v = String::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => k = r.read_string()?,
            (2, 2) => v = r.read_string()?,
            _ => r.skip_field(wt)?,
        }
    }
    Ok((k, v))
}

fn read_map_string_bytes_b64(buf: &[u8]) -> Result<(String, String), String> {
    let mut r = PbReader::new(buf);
    let mut k = String::new();
    let mut v = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => k = r.read_string()?,
            (2, 2) => v = r.read_bytes()?.to_vec(),
            _ => r.skip_field(wt)?,
        }
    }
    Ok((k, BASE64_STD.encode(v)))
}

fn read_map_string_quantity(buf: &[u8]) -> Result<(String, String), String> {
    let mut r = PbReader::new(buf);
    let mut k = String::new();
    let mut q = String::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => k = r.read_string()?,
            (2, 2) => {
                let qb = r.read_bytes()?;
                let mut qr = PbReader::new(qb);
                while !qr.is_eof() {
                    let (qf, qwt) = qr.read_tag()?;
                    if qf == 1 && qwt == 2 {
                        q = qr.read_string()?;
                    } else {
                        qr.skip_field(qwt)?;
                    }
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok((k, q))
}

fn decode_time_rfc3339(buf: &[u8]) -> Result<Option<String>, String> {
    let mut r = PbReader::new(buf);
    let mut secs: i64 = 0;
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 0) => secs = r.read_varint()? as i64,
            _ => r.skip_field(wt)?,
        }
    }
    if secs == 0 || secs <= -62_135_596_800 {
        return Ok(None);
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u64;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    Ok(Some(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z"
    )))
}

fn decode_micro_time_rfc3339(buf: &[u8]) -> Result<Option<String>, String> {
    let mut r = PbReader::new(buf);
    let mut secs: i64 = 0;
    let mut nanos: i32 = 0;
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 0) => secs = r.read_varint()? as i64,
            (2, 0) => nanos = r.read_varint()? as i32,
            _ => r.skip_field(wt)?,
        }
    }
    if (secs == 0 && nanos == 0) || (secs <= -62_135_596_800 && nanos <= 0) {
        return Ok(None);
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u64;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let micros = (nanos.max(0) as u32) / 1000;
    Ok(Some(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{micros:06}Z"
    )))
}

fn decode_int_or_string(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut kind: u64 = 0;
    let mut int_val: i32 = 0;
    let mut str_val = String::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 0) => kind = r.read_varint()?,
            (2, 0) => int_val = r.read_varint()? as i32,
            (3, 2) => str_val = r.read_string()?,
            _ => r.skip_field(wt)?,
        }
    }
    if kind == 1 || !str_val.is_empty() {
        Ok(Value::String(str_val))
    } else {
        Ok(json!(int_val))
    }
}

fn decode_local_object_ref(buf: &[u8]) -> Result<String, String> {
    let mut r = PbReader::new(buf);
    let mut name = String::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        if f == 1 && wt == 2 {
            name = r.read_string()?;
        } else {
            r.skip_field(wt)?;
        }
    }
    Ok(name)
}

fn decode_object_ref(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "kind", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "namespace", r.read_string()?),
            (3, 2) => insert_non_empty(&mut m, "name", r.read_string()?),
            (4, 2) => insert_non_empty(&mut m, "uid", r.read_string()?),
            (5, 2) => insert_non_empty(&mut m, "apiVersion", r.read_string()?),
            (6, 2) => insert_non_empty(&mut m, "resourceVersion", r.read_string()?),
            (7, 2) => insert_non_empty(&mut m, "fieldPath", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn insert_non_empty(m: &mut Map<String, Value>, key: &str, val: String) {
    if !val.is_empty() {
        m.insert(key.to_string(), Value::String(val));
    }
}

fn decode_object_meta(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    let mut labels = Map::new();
    let mut annotations = Map::new();
    let mut owner_refs = Vec::new();
    let mut finalizers = Vec::new();

    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "name", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "generateName", r.read_string()?),
            (3, 2) => insert_non_empty(&mut m, "namespace", r.read_string()?),
            (4, 2) => {
                let _ = r.read_bytes()?; // selfLink (deprecated)
            }
            (5, 2) => insert_non_empty(&mut m, "uid", r.read_string()?),
            (6, 2) => insert_non_empty(&mut m, "resourceVersion", r.read_string()?),
            (7, 0) => {
                let g = r.read_varint()? as i64;
                if g != 0 {
                    m.insert("generation".to_string(), json!(g));
                }
            }
            (8, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    m.insert("creationTimestamp".to_string(), Value::String(ts));
                }
            }
            (9, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    m.insert("deletionTimestamp".to_string(), Value::String(ts));
                }
            }
            (10, 0) => {
                let grace = r.read_varint()? as i64;
                m.insert("deletionGracePeriodSeconds".to_string(), json!(grace));
            }
            (11, 2) => {
                let (k, v) = read_map_string_string(r.read_bytes()?)?;
                labels.insert(k, Value::String(v));
            }
            (12, 2) => {
                let (k, v) = read_map_string_string(r.read_bytes()?)?;
                annotations.insert(k, Value::String(v));
            }
            (13, 2) => {
                let mut or = PbReader::new(r.read_bytes()?);
                let mut om = Map::new();
                while !or.is_eof() {
                    let (of, owt) = or.read_tag()?;
                    // metav1.OwnerReference: 1=kind, 3=name, 4=uid, 5=apiVersion, 6=controller, 7=blockOwnerDeletion
                    match (of, owt) {
                        (1, 2) => insert_non_empty(&mut om, "kind", or.read_string()?),
                        (3, 2) => insert_non_empty(&mut om, "name", or.read_string()?),
                        (4, 2) => insert_non_empty(&mut om, "uid", or.read_string()?),
                        (5, 2) => insert_non_empty(&mut om, "apiVersion", or.read_string()?),
                        (6, 0) => {
                            om.insert(
                                "controller".to_string(),
                                Value::Bool(or.read_varint()? != 0),
                            );
                        }
                        (7, 0) => {
                            om.insert(
                                "blockOwnerDeletion".to_string(),
                                Value::Bool(or.read_varint()? != 0),
                            );
                        }
                        _ => or.skip_field(owt)?,
                    }
                }
                if !om.is_empty() {
                    owner_refs.push(Value::Object(om));
                }
            }
            (14, 2) => {
                let fin = r.read_string()?;
                if !fin.is_empty() {
                    finalizers.push(Value::String(fin));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }

    if !labels.is_empty() {
        m.insert("labels".to_string(), Value::Object(labels));
    }
    if !annotations.is_empty() {
        m.insert("annotations".to_string(), Value::Object(annotations));
    }
    if !owner_refs.is_empty() {
        m.insert("ownerReferences".to_string(), Value::Array(owner_refs));
    }
    if !finalizers.is_empty() {
        m.insert("finalizers".to_string(), Value::Array(finalizers));
    }
    Ok(Value::Object(m))
}

fn decode_generic_metadata_only(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        if f == 1 && wt == 2 {
            let md = decode_object_meta(r.read_bytes()?)?;
            root.insert("metadata".to_string(), md);
        } else {
            r.skip_field(wt)?;
        }
    }
    Ok(())
}

fn decode_namespace(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut fins = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    if sf == 1 && swt == 2 {
                        let s = sr.read_string()?;
                        if !s.is_empty() {
                            fins.push(Value::String(s));
                        }
                    } else {
                        sr.skip_field(swt)?;
                    }
                }
                if !fins.is_empty() {
                    root.insert("spec".to_string(), json!({ "finalizers": fins }));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut status, "phase", sr.read_string()?),
                        (2, 2) => conditions.push(decode_namespace_condition(sr.read_bytes()?)?),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_namespace_condition(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut cond = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut cond, "type", r.read_string()?),
            (2, 2) => insert_non_empty(&mut cond, "status", r.read_string()?),
            (4, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    cond.insert("lastTransitionTime".to_string(), Value::String(ts));
                }
            }
            (5, 2) => insert_non_empty(&mut cond, "reason", r.read_string()?),
            (6, 2) => insert_non_empty(&mut cond, "message", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(cond))
}

fn decode_service_account(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    let mut secrets = Vec::new();
    let mut pull_secrets = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let oref = decode_object_ref(r.read_bytes()?)?;
                if oref.as_object().is_some_and(|m| !m.is_empty()) {
                    secrets.push(oref);
                }
            }
            (3, 2) => {
                let name = decode_local_object_ref(r.read_bytes()?)?;
                if !name.is_empty() {
                    pull_secrets.push(json!({ "name": name }));
                }
            }
            (4, 0) => {
                root.insert(
                    "automountServiceAccountToken".to_string(),
                    Value::Bool(r.read_varint()? != 0),
                );
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !secrets.is_empty() {
        root.insert("secrets".to_string(), Value::Array(secrets));
    }
    if !pull_secrets.is_empty() {
        root.insert("imagePullSecrets".to_string(), Value::Array(pull_secrets));
    }
    Ok(())
}

fn decode_config_map(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    let mut data = Map::new();
    let mut binary_data = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let (k, v) = read_map_string_string(r.read_bytes()?)?;
                data.insert(k, Value::String(v));
            }
            (3, 2) => {
                let (k, v) = read_map_string_bytes_b64(r.read_bytes()?)?;
                binary_data.insert(k, Value::String(v));
            }
            (4, 0) => {
                root.insert("immutable".to_string(), Value::Bool(r.read_varint()? != 0));
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !data.is_empty() {
        root.insert("data".to_string(), Value::Object(data));
    }
    if !binary_data.is_empty() {
        root.insert("binaryData".to_string(), Value::Object(binary_data));
    }
    Ok(())
}

fn decode_secret(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    let mut data = Map::new();
    let mut string_data = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let (k, v) = read_map_string_bytes_b64(r.read_bytes()?)?;
                data.insert(k, Value::String(v));
            }
            (3, 2) => insert_non_empty(root, "type", r.read_string()?),
            (4, 2) => {
                let (k, v) = read_map_string_string(r.read_bytes()?)?;
                string_data.insert(k, Value::String(v));
            }
            (5, 0) => {
                root.insert("immutable".to_string(), Value::Bool(r.read_varint()? != 0));
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !data.is_empty() {
        root.insert("data".to_string(), Value::Object(data));
    }
    if !string_data.is_empty() {
        root.insert("stringData".to_string(), Value::Object(string_data));
    }
    Ok(())
}

fn decode_service(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut ports = Vec::new();
                let mut selector = Map::new();
                let mut cluster_ips = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let mut pr = PbReader::new(sr.read_bytes()?);
                            let mut pm = Map::new();
                            while !pr.is_eof() {
                                let (pf, pwt) = pr.read_tag()?;
                                match (pf, pwt) {
                                    (1, 2) => insert_non_empty(&mut pm, "name", pr.read_string()?),
                                    (2, 2) => {
                                        insert_non_empty(&mut pm, "protocol", pr.read_string()?)
                                    }
                                    (3, 0) => {
                                        pm.insert(
                                            "port".to_string(),
                                            json!(pr.read_varint()? as i32),
                                        );
                                    }
                                    (4, 2) => {
                                        pm.insert(
                                            "targetPort".to_string(),
                                            decode_int_or_string(pr.read_bytes()?)?,
                                        );
                                    }
                                    (5, 0) => {
                                        let np = pr.read_varint()? as i32;
                                        if np != 0 {
                                            pm.insert("nodePort".to_string(), json!(np));
                                        }
                                    }
                                    (6, 2) => {
                                        insert_non_empty(&mut pm, "appProtocol", pr.read_string()?)
                                    }
                                    _ => pr.skip_field(pwt)?,
                                }
                            }
                            if !pm.is_empty() {
                                ports.push(Value::Object(pm));
                            }
                        }
                        (2, 2) => {
                            let (k, v) = read_map_string_string(sr.read_bytes()?)?;
                            selector.insert(k, Value::String(v));
                        }
                        (3, 2) => insert_non_empty(&mut spec, "clusterIP", sr.read_string()?),
                        (4, 2) => insert_non_empty(&mut spec, "type", sr.read_string()?),
                        (7, 2) => insert_non_empty(&mut spec, "sessionAffinity", sr.read_string()?),
                        (10, 2) => insert_non_empty(&mut spec, "externalName", sr.read_string()?),
                        (18, 2) => {
                            let ip = sr.read_string()?;
                            if !ip.is_empty() {
                                cluster_ips.push(Value::String(ip));
                            }
                        }
                        (20, 2) => insert_non_empty(&mut spec, "ipFamilyPolicy", sr.read_string()?),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !ports.is_empty() {
                    spec.insert("ports".to_string(), Value::Array(ports));
                }
                if !selector.is_empty() {
                    spec.insert("selector".to_string(), Value::Object(selector));
                }
                if !cluster_ips.is_empty() {
                    spec.insert("clusterIPs".to_string(), Value::Array(cluster_ips));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                // ServiceStatus: 1=loadBalancer, 2=conditions
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let mut lbr = PbReader::new(sr.read_bytes()?);
                            let mut ingress_list = Vec::new();
                            while !lbr.is_eof() {
                                let (lf, lwt) = lbr.read_tag()?;
                                if lf == 1 && lwt == 2 {
                                    let mut ir = PbReader::new(lbr.read_bytes()?);
                                    let mut item = Map::new();
                                    let mut lb_ports = Vec::new();
                                    while !ir.is_eof() {
                                        let (inf, inwt) = ir.read_tag()?;
                                        match (inf, inwt) {
                                            (1, 2) => {
                                                insert_non_empty(&mut item, "ip", ir.read_string()?)
                                            }
                                            (2, 2) => insert_non_empty(
                                                &mut item,
                                                "hostname",
                                                ir.read_string()?,
                                            ),
                                            (3, 2) => {
                                                let mut pr = PbReader::new(ir.read_bytes()?);
                                                let mut p = Map::new();
                                                while !pr.is_eof() {
                                                    let (pf, pwt) = pr.read_tag()?;
                                                    match (pf, pwt) {
                                                        (1, 0) => {
                                                            p.insert(
                                                                "port".to_string(),
                                                                json!(pr.read_varint()? as i32),
                                                            );
                                                        }
                                                        (2, 2) => insert_non_empty(
                                                            &mut p,
                                                            "protocol",
                                                            pr.read_string()?,
                                                        ),
                                                        (3, 2) => insert_non_empty(
                                                            &mut p,
                                                            "error",
                                                            pr.read_string()?,
                                                        ),
                                                        _ => pr.skip_field(pwt)?,
                                                    }
                                                }
                                                lb_ports.push(Value::Object(p));
                                            }
                                            (4, 2) => insert_non_empty(
                                                &mut item,
                                                "ipMode",
                                                ir.read_string()?,
                                            ),
                                            _ => ir.skip_field(inwt)?,
                                        }
                                    }
                                    if !lb_ports.is_empty() {
                                        item.insert("ports".to_string(), Value::Array(lb_ports));
                                    }
                                    ingress_list.push(Value::Object(item));
                                } else {
                                    lbr.skip_field(lwt)?;
                                }
                            }
                            status.insert(
                                "loadBalancer".to_string(),
                                json!({ "ingress": ingress_list }),
                            );
                        }
                        (2, 2) => {
                            let mut cr = PbReader::new(sr.read_bytes()?);
                            let mut cond = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut cond, "type", cr.read_string()?)
                                    }
                                    (2, 2) => {
                                        insert_non_empty(&mut cond, "status", cr.read_string()?)
                                    }
                                    (3, 0) => {
                                        cond.insert(
                                            "observedGeneration".to_string(),
                                            json!(cr.read_varint()? as i64),
                                        );
                                    }
                                    (4, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            cond.insert(
                                                "lastTransitionTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (5, 2) => {
                                        insert_non_empty(&mut cond, "reason", cr.read_string()?)
                                    }
                                    (6, 2) => {
                                        insert_non_empty(&mut cond, "message", cr.read_string()?)
                                    }
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            if !cond.is_empty() {
                                conditions.push(Value::Object(cond));
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_exec_action(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut command = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => command.push(Value::String(r.read_string()?)),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(json!({ "command": command }))
}

fn decode_http_get_action(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    let mut headers = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "path", r.read_string()?),
            (2, 2) => {
                m.insert("port".to_string(), decode_int_or_string(r.read_bytes()?)?);
            }
            (3, 2) => insert_non_empty(&mut m, "host", r.read_string()?),
            (4, 2) => insert_non_empty(&mut m, "scheme", r.read_string()?),
            (5, 2) => {
                let mut hr = PbReader::new(r.read_bytes()?);
                let mut hm = Map::new();
                while !hr.is_eof() {
                    let (hf, hwt) = hr.read_tag()?;
                    match (hf, hwt) {
                        (1, 2) => insert_non_empty(&mut hm, "name", hr.read_string()?),
                        (2, 2) => insert_non_empty(&mut hm, "value", hr.read_string()?),
                        _ => hr.skip_field(hwt)?,
                    }
                }
                if !hm.is_empty() {
                    headers.push(Value::Object(hm));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !headers.is_empty() {
        m.insert("httpHeaders".to_string(), Value::Array(headers));
    }
    Ok(Value::Object(m))
}

fn decode_tcp_socket_action(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                m.insert("port".to_string(), decode_int_or_string(r.read_bytes()?)?);
            }
            (2, 2) => insert_non_empty(&mut m, "host", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_lifecycle_handler(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                m.insert("exec".to_string(), decode_exec_action(r.read_bytes()?)?);
            }
            (2, 2) => {
                m.insert(
                    "httpGet".to_string(),
                    decode_http_get_action(r.read_bytes()?)?,
                );
            }
            (3, 2) => {
                m.insert(
                    "tcpSocket".to_string(),
                    decode_tcp_socket_action(r.read_bytes()?)?,
                );
            }
            (4, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut secs = 0i64;
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    if sf == 1 && swt == 0 {
                        secs = sr.read_varint()? as i64;
                    } else {
                        sr.skip_field(swt)?;
                    }
                }
                m.insert("sleep".to_string(), json!({ "seconds": secs }));
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_probe(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                let mut hr = PbReader::new(r.read_bytes()?);
                while !hr.is_eof() {
                    let (hf, hwt) = hr.read_tag()?;
                    match (hf, hwt) {
                        (1, 2) => {
                            m.insert("exec".to_string(), decode_exec_action(hr.read_bytes()?)?);
                        }
                        (2, 2) => {
                            m.insert(
                                "httpGet".to_string(),
                                decode_http_get_action(hr.read_bytes()?)?,
                            );
                        }
                        (3, 2) => {
                            m.insert(
                                "tcpSocket".to_string(),
                                decode_tcp_socket_action(hr.read_bytes()?)?,
                            );
                        }
                        (4, 2) => {
                            let mut gr = PbReader::new(hr.read_bytes()?);
                            let mut gm = Map::new();
                            while !gr.is_eof() {
                                let (gf, gwt) = gr.read_tag()?;
                                match (gf, gwt) {
                                    (1, 0) => {
                                        gm.insert(
                                            "port".to_string(),
                                            json!(gr.read_varint()? as i32),
                                        );
                                    }
                                    (2, 2) => {
                                        insert_non_empty(&mut gm, "service", gr.read_string()?)
                                    }
                                    _ => gr.skip_field(gwt)?,
                                }
                            }
                            if !gm.is_empty() {
                                m.insert("grpc".to_string(), Value::Object(gm));
                            }
                        }
                        _ => hr.skip_field(hwt)?,
                    }
                }
            }
            (2, 0) => {
                let v = r.read_varint()? as i32;
                if v > 0 {
                    m.insert("initialDelaySeconds".to_string(), json!(v));
                }
            }
            (3, 0) => {
                let v = r.read_varint()? as i32;
                if v > 0 {
                    m.insert("timeoutSeconds".to_string(), json!(v));
                }
            }
            (4, 0) => {
                let v = r.read_varint()? as i32;
                if v > 0 {
                    m.insert("periodSeconds".to_string(), json!(v));
                }
            }
            (5, 0) => {
                let v = r.read_varint()? as i32;
                if v > 0 {
                    m.insert("successThreshold".to_string(), json!(v));
                }
            }
            (6, 0) => {
                let v = r.read_varint()? as i32;
                if v > 0 {
                    m.insert("failureThreshold".to_string(), json!(v));
                }
            }
            (7, 0) => {
                m.insert(
                    "terminationGracePeriodSeconds".to_string(),
                    json!(r.read_varint()? as i64),
                );
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_lifecycle(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                let h = decode_lifecycle_handler(r.read_bytes()?)?;
                if !h.as_object().is_none_or(Map::is_empty) {
                    m.insert("postStart".to_string(), h);
                }
            }
            (2, 2) => {
                let h = decode_lifecycle_handler(r.read_bytes()?)?;
                if !h.as_object().is_none_or(Map::is_empty) {
                    m.insert("preStop".to_string(), h);
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_ephemeral_container(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut ec = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                if let Value::Object(common) = decode_container(r.read_bytes()?)? {
                    for (k, v) in common {
                        ec.insert(k, v);
                    }
                }
            }
            (2, 2) => insert_non_empty(&mut ec, "targetContainerName", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(ec))
}

fn decode_container(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut c = Map::new();
    let mut command = Vec::new();
    let mut args = Vec::new();
    let mut ports = Vec::new();
    let mut env = Vec::new();
    let mut env_from = Vec::new();
    let mut volume_mounts = Vec::new();
    let mut resize_policy = Vec::new();

    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut c, "name", r.read_string()?),
            (2, 2) => insert_non_empty(&mut c, "image", r.read_string()?),
            (3, 2) => command.push(Value::String(r.read_string()?)),
            (4, 2) => args.push(Value::String(r.read_string()?)),
            (5, 2) => insert_non_empty(&mut c, "workingDir", r.read_string()?),
            (6, 2) => {
                let mut pr = PbReader::new(r.read_bytes()?);
                let mut pm = Map::new();
                while !pr.is_eof() {
                    let (pf, pwt) = pr.read_tag()?;
                    match (pf, pwt) {
                        (1, 2) => insert_non_empty(&mut pm, "name", pr.read_string()?),
                        (2, 0) => {
                            let hp = pr.read_varint()? as i32;
                            if hp != 0 {
                                pm.insert("hostPort".to_string(), json!(hp));
                            }
                        }
                        (3, 0) => {
                            pm.insert("containerPort".to_string(), json!(pr.read_varint()? as i32));
                        }
                        (4, 2) => insert_non_empty(&mut pm, "protocol", pr.read_string()?),
                        (5, 2) => insert_non_empty(&mut pm, "hostIP", pr.read_string()?),
                        _ => pr.skip_field(pwt)?,
                    }
                }
                if !pm.is_empty() {
                    ports.push(Value::Object(pm));
                }
            }
            (7, 2) => {
                let mut er = PbReader::new(r.read_bytes()?);
                let mut em = Map::new();
                while !er.is_eof() {
                    let (ef, ewt) = er.read_tag()?;
                    match (ef, ewt) {
                        (1, 2) => insert_non_empty(&mut em, "name", er.read_string()?),
                        (2, 2) => {
                            let v = er.read_string()?;
                            if !v.is_empty() {
                                em.insert("value".to_string(), Value::String(v));
                            }
                        }
                        (3, 2) => {
                            let mut vr = PbReader::new(er.read_bytes()?);
                            let mut vm = Map::new();
                            while !vr.is_eof() {
                                let (vf, vwt) = vr.read_tag()?;
                                match (vf, vwt) {
                                    (1, 2) => {
                                        let mut fr = PbReader::new(vr.read_bytes()?);
                                        let mut fm = Map::new();
                                        while !fr.is_eof() {
                                            let (ff, fwt) = fr.read_tag()?;
                                            match (ff, fwt) {
                                                (1, 2) => insert_non_empty(
                                                    &mut fm,
                                                    "apiVersion",
                                                    fr.read_string()?,
                                                ),
                                                (2, 2) => insert_non_empty(
                                                    &mut fm,
                                                    "fieldPath",
                                                    fr.read_string()?,
                                                ),
                                                _ => fr.skip_field(fwt)?,
                                            }
                                        }
                                        if !fm.is_empty() {
                                            vm.insert("fieldRef".to_string(), Value::Object(fm));
                                        }
                                    }
                                    (2, 2) => {
                                        let mut rf = PbReader::new(vr.read_bytes()?);
                                        let mut rfm = Map::new();
                                        while !rf.is_eof() {
                                            let (rff, rfwt) = rf.read_tag()?;
                                            match (rff, rfwt) {
                                                (1, 2) => insert_non_empty(
                                                    &mut rfm,
                                                    "containerName",
                                                    rf.read_string()?,
                                                ),
                                                (2, 2) => insert_non_empty(
                                                    &mut rfm,
                                                    "resource",
                                                    rf.read_string()?,
                                                ),
                                                (3, 2) => {
                                                    let q = decode_quantity(rf.read_bytes()?)?;
                                                    insert_non_empty(&mut rfm, "divisor", q);
                                                }
                                                _ => rf.skip_field(rfwt)?,
                                            }
                                        }
                                        if !rfm.is_empty() {
                                            vm.insert(
                                                "resourceFieldRef".to_string(),
                                                Value::Object(rfm),
                                            );
                                        }
                                    }
                                    (3, 2) => {
                                        let mut kr = PbReader::new(vr.read_bytes()?);
                                        let mut km = Map::new();
                                        while !kr.is_eof() {
                                            let (kf, kwt) = kr.read_tag()?;
                                            match (kf, kwt) {
                                                (1, 2) => insert_non_empty(
                                                    &mut km,
                                                    "name",
                                                    decode_local_object_ref(kr.read_bytes()?)?,
                                                ),
                                                (2, 2) => insert_non_empty(
                                                    &mut km,
                                                    "key",
                                                    kr.read_string()?,
                                                ),
                                                (3, 0) => {
                                                    km.insert(
                                                        "optional".to_string(),
                                                        Value::Bool(kr.read_varint()? != 0),
                                                    );
                                                }
                                                _ => kr.skip_field(kwt)?,
                                            }
                                        }
                                        if !km.is_empty() {
                                            vm.insert(
                                                "configMapKeyRef".to_string(),
                                                Value::Object(km),
                                            );
                                        }
                                    }
                                    (4, 2) => {
                                        let mut kr = PbReader::new(vr.read_bytes()?);
                                        let mut km = Map::new();
                                        while !kr.is_eof() {
                                            let (kf, kwt) = kr.read_tag()?;
                                            match (kf, kwt) {
                                                (1, 2) => insert_non_empty(
                                                    &mut km,
                                                    "name",
                                                    decode_local_object_ref(kr.read_bytes()?)?,
                                                ),
                                                (2, 2) => insert_non_empty(
                                                    &mut km,
                                                    "key",
                                                    kr.read_string()?,
                                                ),
                                                (3, 0) => {
                                                    km.insert(
                                                        "optional".to_string(),
                                                        Value::Bool(kr.read_varint()? != 0),
                                                    );
                                                }
                                                _ => kr.skip_field(kwt)?,
                                            }
                                        }
                                        if !km.is_empty() {
                                            vm.insert(
                                                "secretKeyRef".to_string(),
                                                Value::Object(km),
                                            );
                                        }
                                    }
                                    _ => vr.skip_field(vwt)?,
                                }
                            }
                            if !vm.is_empty() {
                                em.insert("valueFrom".to_string(), Value::Object(vm));
                            }
                        }
                        _ => er.skip_field(ewt)?,
                    }
                }
                if !em.is_empty() {
                    env.push(Value::Object(em));
                }
            }
            (8, 2) => {
                let mut rr = PbReader::new(r.read_bytes()?);
                let mut limits = Map::new();
                let mut requests = Map::new();
                while !rr.is_eof() {
                    let (rf, rwt) = rr.read_tag()?;
                    match (rf, rwt) {
                        (1, 2) => {
                            let (k, q) = read_map_string_quantity(rr.read_bytes()?)?;
                            limits.insert(k, Value::String(q));
                        }
                        (2, 2) => {
                            let (k, q) = read_map_string_quantity(rr.read_bytes()?)?;
                            requests.insert(k, Value::String(q));
                        }
                        _ => rr.skip_field(rwt)?,
                    }
                }
                let mut rm = Map::new();
                if !limits.is_empty() {
                    rm.insert("limits".to_string(), Value::Object(limits));
                }
                if !requests.is_empty() {
                    rm.insert("requests".to_string(), Value::Object(requests));
                }
                if !rm.is_empty() {
                    c.insert("resources".to_string(), Value::Object(rm));
                }
            }
            (9, 2) => {
                let mut mr = PbReader::new(r.read_bytes()?);
                let mut mm = Map::new();
                while !mr.is_eof() {
                    let (mf, mwt) = mr.read_tag()?;
                    match (mf, mwt) {
                        (1, 2) => insert_non_empty(&mut mm, "name", mr.read_string()?),
                        (2, 0) => {
                            let ro = mr.read_varint()? != 0;
                            if ro {
                                mm.insert("readOnly".to_string(), Value::Bool(true));
                            }
                        }
                        (3, 2) => insert_non_empty(&mut mm, "mountPath", mr.read_string()?),
                        (4, 2) => insert_non_empty(&mut mm, "subPath", mr.read_string()?),
                        (6, 2) => insert_non_empty(&mut mm, "subPathExpr", mr.read_string()?),
                        _ => mr.skip_field(mwt)?,
                    }
                }
                if !mm.is_empty() {
                    volume_mounts.push(Value::Object(mm));
                }
            }
            (10, 2) => {
                let p = decode_probe(r.read_bytes()?)?;
                if !p.as_object().is_none_or(Map::is_empty) {
                    c.insert("livenessProbe".to_string(), p);
                }
            }
            (11, 2) => {
                let p = decode_probe(r.read_bytes()?)?;
                if !p.as_object().is_none_or(Map::is_empty) {
                    c.insert("readinessProbe".to_string(), p);
                }
            }
            (12, 2) => {
                let lc = decode_lifecycle(r.read_bytes()?)?;
                if !lc.as_object().is_none_or(Map::is_empty) {
                    c.insert("lifecycle".to_string(), lc);
                }
            }
            (13, 2) => insert_non_empty(&mut c, "terminationMessagePath", r.read_string()?),
            (14, 2) => insert_non_empty(&mut c, "imagePullPolicy", r.read_string()?),
            (20, 2) => insert_non_empty(&mut c, "terminationMessagePolicy", r.read_string()?),
            (22, 2) => {
                let p = decode_probe(r.read_bytes()?)?;
                if !p.as_object().is_none_or(Map::is_empty) {
                    c.insert("startupProbe".to_string(), p);
                }
            }
            (23, 2) => {
                let mut rpr = PbReader::new(r.read_bytes()?);
                let mut rpm = Map::new();
                while !rpr.is_eof() {
                    let (rf, rwt) = rpr.read_tag()?;
                    match (rf, rwt) {
                        (1, 2) => insert_non_empty(&mut rpm, "resourceName", rpr.read_string()?),
                        (2, 2) => insert_non_empty(&mut rpm, "restartPolicy", rpr.read_string()?),
                        _ => rpr.skip_field(rwt)?,
                    }
                }
                if !rpm.is_empty() {
                    resize_policy.push(Value::Object(rpm));
                }
            }
            (24, 2) => insert_non_empty(&mut c, "restartPolicy", r.read_string()?),
            (15, 2) => {
                let sc = decode_container_security_context(r.read_bytes()?)?;
                if !sc.as_object().is_none_or(Map::is_empty) {
                    c.insert("securityContext".to_string(), sc);
                }
            }
            (19, 2) => {
                let ef = decode_env_from_source(r.read_bytes()?)?;
                if !ef.as_object().is_none_or(Map::is_empty) {
                    env_from.push(ef);
                }
            }
            (16, 0) => {
                if r.read_varint()? != 0 {
                    c.insert("stdin".to_string(), Value::Bool(true));
                }
            }
            (18, 0) => {
                if r.read_varint()? != 0 {
                    c.insert("tty".to_string(), Value::Bool(true));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }

    if !command.is_empty() {
        c.insert("command".to_string(), Value::Array(command));
    }
    if !args.is_empty() {
        c.insert("args".to_string(), Value::Array(args));
    }
    if !ports.is_empty() {
        c.insert("ports".to_string(), Value::Array(ports));
    }
    if !env.is_empty() {
        c.insert("env".to_string(), Value::Array(env));
    }
    if !env_from.is_empty() {
        c.insert("envFrom".to_string(), Value::Array(env_from));
    }
    if !volume_mounts.is_empty() {
        c.insert("volumeMounts".to_string(), Value::Array(volume_mounts));
    }
    if !resize_policy.is_empty() {
        c.insert("resizePolicy".to_string(), Value::Array(resize_policy));
    }
    Ok(Value::Object(c))
}

fn decode_quantity(buf: &[u8]) -> Result<String, String> {
    let mut r = PbReader::new(buf);
    let mut s = String::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => s = r.read_string()?,
            _ => r.skip_field(wt)?,
        }
    }
    Ok(s)
}

fn decode_resource_requirements(buf: &[u8]) -> Result<Value, String> {
    let mut rr = PbReader::new(buf);
    let mut limits = Map::new();
    let mut requests = Map::new();
    while !rr.is_eof() {
        let (rf, rwt) = rr.read_tag()?;
        match (rf, rwt) {
            (1, 2) => {
                let (k, q) = read_map_string_quantity(rr.read_bytes()?)?;
                limits.insert(k, Value::String(q));
            }
            (2, 2) => {
                let (k, q) = read_map_string_quantity(rr.read_bytes()?)?;
                requests.insert(k, Value::String(q));
            }
            _ => rr.skip_field(rwt)?,
        }
    }
    let mut rm = Map::new();
    if !limits.is_empty() {
        rm.insert("limits".to_string(), Value::Object(limits));
    }
    if !requests.is_empty() {
        rm.insert("requests".to_string(), Value::Object(requests));
    }
    Ok(Value::Object(rm))
}

fn decode_capabilities(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut add = Vec::new();
    let mut drop = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                let s = r.read_string()?;
                if !s.is_empty() {
                    add.push(Value::String(s));
                }
            }
            (2, 2) => {
                let s = r.read_string()?;
                if !s.is_empty() {
                    drop.push(Value::String(s));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    let mut m = Map::new();
    if !add.is_empty() {
        m.insert("add".to_string(), Value::Array(add));
    }
    if !drop.is_empty() {
        m.insert("drop".to_string(), Value::Array(drop));
    }
    Ok(Value::Object(m))
}

fn decode_selinux_options(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "user", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "role", r.read_string()?),
            (3, 2) => insert_non_empty(&mut m, "type", r.read_string()?),
            (4, 2) => insert_non_empty(&mut m, "level", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_windows_security_context_options(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "gmsaCredentialSpecName", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "gmsaCredentialSpec", r.read_string()?),
            (3, 2) => insert_non_empty(&mut m, "runAsUserName", r.read_string()?),
            (4, 0) => {
                m.insert(
                    "hostProcess".to_string(),
                    Value::Bool(r.read_varint()? != 0),
                );
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_typed_profile(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "type", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "localhostProfile", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_container_security_context(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                let caps = decode_capabilities(r.read_bytes()?)?;
                if !caps.as_object().is_none_or(Map::is_empty) {
                    m.insert("capabilities".to_string(), caps);
                }
            }
            (2, 0) => {
                m.insert("privileged".to_string(), Value::Bool(r.read_varint()? != 0));
            }
            (3, 2) => {
                let sel = decode_selinux_options(r.read_bytes()?)?;
                if !sel.as_object().is_none_or(Map::is_empty) {
                    m.insert("seLinuxOptions".to_string(), sel);
                }
            }
            (4, 0) => {
                m.insert("runAsUser".to_string(), json!(r.read_varint()? as i64));
            }
            (5, 0) => {
                m.insert(
                    "runAsNonRoot".to_string(),
                    Value::Bool(r.read_varint()? != 0),
                );
            }
            (6, 0) => {
                m.insert(
                    "readOnlyRootFilesystem".to_string(),
                    Value::Bool(r.read_varint()? != 0),
                );
            }
            (7, 0) => {
                m.insert(
                    "allowPrivilegeEscalation".to_string(),
                    Value::Bool(r.read_varint()? != 0),
                );
            }
            (8, 0) => {
                m.insert("runAsGroup".to_string(), json!(r.read_varint()? as i64));
            }
            (9, 2) => insert_non_empty(&mut m, "procMount", r.read_string()?),
            (10, 2) => {
                let win = decode_windows_security_context_options(r.read_bytes()?)?;
                if !win.as_object().is_none_or(Map::is_empty) {
                    m.insert("windowsOptions".to_string(), win);
                }
            }
            (11, 2) => {
                let sp = decode_typed_profile(r.read_bytes()?)?;
                if !sp.as_object().is_none_or(Map::is_empty) {
                    m.insert("seccompProfile".to_string(), sp);
                }
            }
            (12, 2) => {
                let aa = decode_typed_profile(r.read_bytes()?)?;
                if !aa.as_object().is_none_or(Map::is_empty) {
                    m.insert("appArmorProfile".to_string(), aa);
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_pod_security_context(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    let mut supp_groups = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                let sel = decode_selinux_options(r.read_bytes()?)?;
                if !sel.as_object().is_none_or(Map::is_empty) {
                    m.insert("seLinuxOptions".to_string(), sel);
                }
            }
            (2, 0) => {
                m.insert("runAsUser".to_string(), json!(r.read_varint()? as i64));
            }
            (3, 0) => {
                m.insert(
                    "runAsNonRoot".to_string(),
                    Value::Bool(r.read_varint()? != 0),
                );
            }
            (4, 0) => supp_groups.push(json!(r.read_varint()? as i64)),
            (4, 2) => {
                let mut pr = PbReader::new(r.read_bytes()?);
                while !pr.is_eof() {
                    supp_groups.push(json!(pr.read_varint()? as i64));
                }
            }
            (5, 0) => {
                m.insert("fsGroup".to_string(), json!(r.read_varint()? as i64));
            }
            (6, 0) => {
                m.insert("runAsGroup".to_string(), json!(r.read_varint()? as i64));
            }
            (7, 2) => {
                let mut syr = PbReader::new(r.read_bytes()?);
                let mut sym = Map::new();
                while !syr.is_eof() {
                    let (syf, sywt) = syr.read_tag()?;
                    match (syf, sywt) {
                        (1, 2) => {
                            sym.insert("name".to_string(), Value::String(syr.read_string()?));
                        }
                        (2, 2) => {
                            sym.insert("value".to_string(), Value::String(syr.read_string()?));
                        }
                        _ => syr.skip_field(sywt)?,
                    }
                }
                if !sym.is_empty() {
                    m.entry("sysctls".to_string())
                        .or_insert_with(|| Value::Array(Vec::new()))
                        .as_array_mut()
                        .unwrap()
                        .push(Value::Object(sym));
                }
            }
            (8, 2) => {
                let win = decode_windows_security_context_options(r.read_bytes()?)?;
                if !win.as_object().is_none_or(Map::is_empty) {
                    m.insert("windowsOptions".to_string(), win);
                }
            }
            (9, 2) => insert_non_empty(&mut m, "fsGroupChangePolicy", r.read_string()?),
            (10, 2) => {
                let sp = decode_typed_profile(r.read_bytes()?)?;
                if !sp.as_object().is_none_or(Map::is_empty) {
                    m.insert("seccompProfile".to_string(), sp);
                }
            }
            (11, 2) => {
                let aa = decode_typed_profile(r.read_bytes()?)?;
                if !aa.as_object().is_none_or(Map::is_empty) {
                    m.insert("appArmorProfile".to_string(), aa);
                }
            }
            (12, 2) => insert_non_empty(&mut m, "supplementalGroupsPolicy", r.read_string()?),
            (13, 2) => insert_non_empty(&mut m, "seLinuxChangePolicy", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    if !supp_groups.is_empty() {
        m.insert("supplementalGroups".to_string(), Value::Array(supp_groups));
    }
    Ok(Value::Object(m))
}

fn decode_env_from_source(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "prefix", r.read_string()?),
            (2, 2) => {
                let mut cr = PbReader::new(r.read_bytes()?);
                let mut cm = Map::new();
                while !cr.is_eof() {
                    let (cf, cwt) = cr.read_tag()?;
                    match (cf, cwt) {
                        (1, 2) => insert_non_empty(
                            &mut cm,
                            "name",
                            decode_local_object_ref(cr.read_bytes()?)?,
                        ),
                        (2, 0) => {
                            cm.insert("optional".to_string(), Value::Bool(cr.read_varint()? != 0));
                        }
                        _ => cr.skip_field(cwt)?,
                    }
                }
                if !cm.is_empty() {
                    m.insert("configMapRef".to_string(), Value::Object(cm));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut sm = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(
                            &mut sm,
                            "name",
                            decode_local_object_ref(sr.read_bytes()?)?,
                        ),
                        (2, 0) => {
                            sm.insert("optional".to_string(), Value::Bool(sr.read_varint()? != 0));
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !sm.is_empty() {
                    m.insert("secretRef".to_string(), Value::Object(sm));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_key_to_path(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "key", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "path", r.read_string()?),
            (3, 0) => {
                m.insert("mode".to_string(), json!(r.read_varint()? as i32));
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_downward_api_file(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "path", r.read_string()?),
            (2, 2) => {
                let mut fr = PbReader::new(r.read_bytes()?);
                let mut fm = Map::new();
                while !fr.is_eof() {
                    let (ff, fwt) = fr.read_tag()?;
                    match (ff, fwt) {
                        (1, 2) => insert_non_empty(&mut fm, "apiVersion", fr.read_string()?),
                        (2, 2) => insert_non_empty(&mut fm, "fieldPath", fr.read_string()?),
                        _ => fr.skip_field(fwt)?,
                    }
                }
                if !fm.is_empty() {
                    m.insert("fieldRef".to_string(), Value::Object(fm));
                }
            }
            (3, 2) => {
                let mut rf = PbReader::new(r.read_bytes()?);
                let mut rfm = Map::new();
                while !rf.is_eof() {
                    let (rff, rfwt) = rf.read_tag()?;
                    match (rff, rfwt) {
                        (1, 2) => insert_non_empty(&mut rfm, "containerName", rf.read_string()?),
                        (2, 2) => insert_non_empty(&mut rfm, "resource", rf.read_string()?),
                        (3, 2) => {
                            let q = decode_quantity(rf.read_bytes()?)?;
                            insert_non_empty(&mut rfm, "divisor", q);
                        }
                        _ => rf.skip_field(rfwt)?,
                    }
                }
                if !rfm.is_empty() {
                    m.insert("resourceFieldRef".to_string(), Value::Object(rfm));
                }
            }
            (4, 0) => {
                m.insert("mode".to_string(), json!(r.read_varint()? as i32));
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_volume(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut v = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut v, "name", r.read_string()?),
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let mut hr = PbReader::new(sr.read_bytes()?);
                            let mut hm = Map::new();
                            while !hr.is_eof() {
                                let (hf, hwt) = hr.read_tag()?;
                                match (hf, hwt) {
                                    (1, 2) => insert_non_empty(&mut hm, "path", hr.read_string()?),
                                    (2, 2) => insert_non_empty(&mut hm, "type", hr.read_string()?),
                                    _ => hr.skip_field(hwt)?,
                                }
                            }
                            v.insert("hostPath".to_string(), Value::Object(hm));
                        }
                        (2, 2) => {
                            let mut er = PbReader::new(sr.read_bytes()?);
                            let mut em = Map::new();
                            while !er.is_eof() {
                                let (ef, ewt) = er.read_tag()?;
                                match (ef, ewt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut em, "medium", er.read_string()?)
                                    }
                                    (2, 2) => {
                                        let q = decode_quantity(er.read_bytes()?)?;
                                        insert_non_empty(&mut em, "sizeLimit", q);
                                    }
                                    _ => er.skip_field(ewt)?,
                                }
                            }
                            v.insert("emptyDir".to_string(), Value::Object(em));
                        }
                        (6, 2) => {
                            let mut secr = PbReader::new(sr.read_bytes()?);
                            let mut sm = Map::new();
                            let mut items = Vec::new();
                            while !secr.is_eof() {
                                let (scf, scwt) = secr.read_tag()?;
                                match (scf, scwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut sm, "secretName", secr.read_string()?)
                                    }
                                    (2, 2) => items.push(decode_key_to_path(secr.read_bytes()?)?),
                                    (3, 0) => {
                                        sm.insert(
                                            "defaultMode".to_string(),
                                            json!(secr.read_varint()? as i32),
                                        );
                                    }
                                    (4, 0) => {
                                        sm.insert(
                                            "optional".to_string(),
                                            Value::Bool(secr.read_varint()? != 0),
                                        );
                                    }
                                    _ => secr.skip_field(scwt)?,
                                }
                            }
                            if !items.is_empty() {
                                sm.insert("items".to_string(), Value::Array(items));
                            }
                            v.insert("secret".to_string(), Value::Object(sm));
                        }
                        (16, 2) => {
                            let mut dr = PbReader::new(sr.read_bytes()?);
                            let mut dm = Map::new();
                            let mut items = Vec::new();
                            while !dr.is_eof() {
                                let (df, dwt) = dr.read_tag()?;
                                match (df, dwt) {
                                    (1, 2) => {
                                        items.push(decode_downward_api_file(dr.read_bytes()?)?)
                                    }
                                    (2, 0) => {
                                        dm.insert(
                                            "defaultMode".to_string(),
                                            json!(dr.read_varint()? as i32),
                                        );
                                    }
                                    _ => dr.skip_field(dwt)?,
                                }
                            }
                            if !items.is_empty() {
                                dm.insert("items".to_string(), Value::Array(items));
                            }
                            v.insert("downwardAPI".to_string(), Value::Object(dm));
                        }
                        (19, 2) => {
                            let mut cmr = PbReader::new(sr.read_bytes()?);
                            let mut cm = Map::new();
                            let mut items = Vec::new();
                            while !cmr.is_eof() {
                                let (cf, cwt) = cmr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => insert_non_empty(
                                        &mut cm,
                                        "name",
                                        decode_local_object_ref(cmr.read_bytes()?)?,
                                    ),
                                    (2, 2) => items.push(decode_key_to_path(cmr.read_bytes()?)?),
                                    (3, 0) => {
                                        cm.insert(
                                            "defaultMode".to_string(),
                                            json!(cmr.read_varint()? as i32),
                                        );
                                    }
                                    (4, 0) => {
                                        cm.insert(
                                            "optional".to_string(),
                                            Value::Bool(cmr.read_varint()? != 0),
                                        );
                                    }
                                    _ => cmr.skip_field(cwt)?,
                                }
                            }
                            if !items.is_empty() {
                                cm.insert("items".to_string(), Value::Array(items));
                            }
                            v.insert("configMap".to_string(), Value::Object(cm));
                        }
                        (26, 2) => {
                            let mut pr = PbReader::new(sr.read_bytes()?);
                            let mut pm = Map::new();
                            let mut sources = Vec::new();
                            while !pr.is_eof() {
                                let (pf, pwt) = pr.read_tag()?;
                                match (pf, pwt) {
                                    (1, 2) => {
                                        let mut vpr = PbReader::new(pr.read_bytes()?);
                                        let mut src = Map::new();
                                        while !vpr.is_eof() {
                                            let (vpf, vpwt) = vpr.read_tag()?;
                                            match (vpf, vpwt) {
                                                (1, 2) => {
                                                    let mut secr = PbReader::new(vpr.read_bytes()?);
                                                    let mut sm = Map::new();
                                                    let mut items = Vec::new();
                                                    while !secr.is_eof() {
                                                        let (scf, scwt) = secr.read_tag()?;
                                                        match (scf, scwt) {
                                                            (1, 2) => insert_non_empty(
                                                                &mut sm,
                                                                "name",
                                                                decode_local_object_ref(
                                                                    secr.read_bytes()?,
                                                                )?,
                                                            ),
                                                            (2, 2) => {
                                                                items.push(decode_key_to_path(
                                                                    secr.read_bytes()?,
                                                                )?)
                                                            }
                                                            (4, 0) => {
                                                                sm.insert(
                                                                    "optional".to_string(),
                                                                    Value::Bool(
                                                                        secr.read_varint()? != 0,
                                                                    ),
                                                                );
                                                            }
                                                            _ => secr.skip_field(scwt)?,
                                                        }
                                                    }
                                                    if !items.is_empty() {
                                                        sm.insert(
                                                            "items".to_string(),
                                                            Value::Array(items),
                                                        );
                                                    }
                                                    src.insert(
                                                        "secret".to_string(),
                                                        Value::Object(sm),
                                                    );
                                                }
                                                (2, 2) => {
                                                    let mut dr = PbReader::new(vpr.read_bytes()?);
                                                    let mut dm = Map::new();
                                                    let mut items = Vec::new();
                                                    while !dr.is_eof() {
                                                        let (df, dwt) = dr.read_tag()?;
                                                        if df == 1 && dwt == 2 {
                                                            items.push(decode_downward_api_file(
                                                                dr.read_bytes()?,
                                                            )?);
                                                        } else {
                                                            dr.skip_field(dwt)?;
                                                        }
                                                    }
                                                    if !items.is_empty() {
                                                        dm.insert(
                                                            "items".to_string(),
                                                            Value::Array(items),
                                                        );
                                                    }
                                                    src.insert(
                                                        "downwardAPI".to_string(),
                                                        Value::Object(dm),
                                                    );
                                                }
                                                (3, 2) => {
                                                    let mut cmr = PbReader::new(vpr.read_bytes()?);
                                                    let mut cm = Map::new();
                                                    let mut items = Vec::new();
                                                    while !cmr.is_eof() {
                                                        let (cf, cwt) = cmr.read_tag()?;
                                                        match (cf, cwt) {
                                                            (1, 2) => insert_non_empty(
                                                                &mut cm,
                                                                "name",
                                                                decode_local_object_ref(
                                                                    cmr.read_bytes()?,
                                                                )?,
                                                            ),
                                                            (2, 2) => {
                                                                items.push(decode_key_to_path(
                                                                    cmr.read_bytes()?,
                                                                )?)
                                                            }
                                                            (4, 0) => {
                                                                cm.insert(
                                                                    "optional".to_string(),
                                                                    Value::Bool(
                                                                        cmr.read_varint()? != 0,
                                                                    ),
                                                                );
                                                            }
                                                            _ => cmr.skip_field(cwt)?,
                                                        }
                                                    }
                                                    if !items.is_empty() {
                                                        cm.insert(
                                                            "items".to_string(),
                                                            Value::Array(items),
                                                        );
                                                    }
                                                    src.insert(
                                                        "configMap".to_string(),
                                                        Value::Object(cm),
                                                    );
                                                }
                                                (4, 2) => {
                                                    let mut tr = PbReader::new(vpr.read_bytes()?);
                                                    let mut tm = Map::new();
                                                    while !tr.is_eof() {
                                                        let (tf, twt) = tr.read_tag()?;
                                                        match (tf, twt) {
                                                            (1, 2) => insert_non_empty(
                                                                &mut tm,
                                                                "audience",
                                                                tr.read_string()?,
                                                            ),
                                                            (2, 0) => {
                                                                tm.insert(
                                                                    "expirationSeconds".to_string(),
                                                                    json!(tr.read_varint()? as i64),
                                                                );
                                                            }
                                                            (3, 2) => insert_non_empty(
                                                                &mut tm,
                                                                "path",
                                                                tr.read_string()?,
                                                            ),
                                                            _ => tr.skip_field(twt)?,
                                                        }
                                                    }
                                                    src.insert(
                                                        "serviceAccountToken".to_string(),
                                                        Value::Object(tm),
                                                    );
                                                }
                                                (5, 2) => {
                                                    let mut cr = PbReader::new(vpr.read_bytes()?);
                                                    let mut cm = Map::new();
                                                    while !cr.is_eof() {
                                                        let (cf, cwt) = cr.read_tag()?;
                                                        match (cf, cwt) {
                                                            (1, 2) => insert_non_empty(
                                                                &mut cm,
                                                                "name",
                                                                cr.read_string()?,
                                                            ),
                                                            (2, 2) => insert_non_empty(
                                                                &mut cm,
                                                                "signerName",
                                                                cr.read_string()?,
                                                            ),
                                                            (3, 2) => {
                                                                cm.insert(
                                                                    "labelSelector".to_string(),
                                                                    decode_label_selector(
                                                                        cr.read_bytes()?,
                                                                    )?,
                                                                );
                                                            }
                                                            (4, 2) => insert_non_empty(
                                                                &mut cm,
                                                                "path",
                                                                cr.read_string()?,
                                                            ),
                                                            (5, 0) => {
                                                                cm.insert(
                                                                    "optional".to_string(),
                                                                    Value::Bool(
                                                                        cr.read_varint()? != 0,
                                                                    ),
                                                                );
                                                            }
                                                            _ => cr.skip_field(cwt)?,
                                                        }
                                                    }
                                                    src.insert(
                                                        "clusterTrustBundle".to_string(),
                                                        Value::Object(cm),
                                                    );
                                                }
                                                (6, 2) => {
                                                    let mut pr = PbReader::new(vpr.read_bytes()?);
                                                    let mut pm = Map::new();
                                                    let mut user_ann = Map::new();
                                                    while !pr.is_eof() {
                                                        let (pf, pwt) = pr.read_tag()?;
                                                        match (pf, pwt) {
                                                            (1, 2) => insert_non_empty(
                                                                &mut pm,
                                                                "signerName",
                                                                pr.read_string()?,
                                                            ),
                                                            (2, 2) => insert_non_empty(
                                                                &mut pm,
                                                                "keyType",
                                                                pr.read_string()?,
                                                            ),
                                                            (3, 0) => {
                                                                pm.insert(
                                                                    "maxExpirationSeconds"
                                                                        .to_string(),
                                                                    json!(pr.read_varint()? as i32),
                                                                );
                                                            }
                                                            (4, 2) => insert_non_empty(
                                                                &mut pm,
                                                                "credentialBundlePath",
                                                                pr.read_string()?,
                                                            ),
                                                            (5, 2) => insert_non_empty(
                                                                &mut pm,
                                                                "keyPath",
                                                                pr.read_string()?,
                                                            ),
                                                            (6, 2) => insert_non_empty(
                                                                &mut pm,
                                                                "certificateChainPath",
                                                                pr.read_string()?,
                                                            ),
                                                            (7, 2) => {
                                                                let (k, v) =
                                                                    read_map_string_string(
                                                                        pr.read_bytes()?,
                                                                    )?;
                                                                user_ann
                                                                    .insert(k, Value::String(v));
                                                            }
                                                            _ => pr.skip_field(pwt)?,
                                                        }
                                                    }
                                                    if !user_ann.is_empty() {
                                                        pm.insert(
                                                            "userAnnotations".to_string(),
                                                            Value::Object(user_ann),
                                                        );
                                                    }
                                                    src.insert(
                                                        "podCertificate".to_string(),
                                                        Value::Object(pm),
                                                    );
                                                }
                                                _ => vpr.skip_field(vpwt)?,
                                            }
                                        }
                                        if !src.is_empty() {
                                            sources.push(Value::Object(src));
                                        }
                                    }
                                    (2, 0) => {
                                        pm.insert(
                                            "defaultMode".to_string(),
                                            json!(pr.read_varint()? as i32),
                                        );
                                    }
                                    _ => pr.skip_field(pwt)?,
                                }
                            }
                            if !sources.is_empty() {
                                pm.insert("sources".to_string(), Value::Array(sources));
                            }
                            v.insert("projected".to_string(), Value::Object(pm));
                        }
                        // Kubernetes VolumeSource.image is field 30.
                        (30, 2) => {
                            let mut ir = PbReader::new(sr.read_bytes()?);
                            let mut im = Map::new();
                            while !ir.is_eof() {
                                let (ifield, iwt) = ir.read_tag()?;
                                match (ifield, iwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut im, "reference", ir.read_string()?)
                                    }
                                    (2, 2) => {
                                        insert_non_empty(&mut im, "pullPolicy", ir.read_string()?)
                                    }
                                    _ => ir.skip_field(iwt)?,
                                }
                            }
                            v.insert("image".to_string(), Value::Object(im));
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(v))
}
fn decode_label_selector(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut match_labels = Map::new();
    let mut match_exprs = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                let (k, v) = read_map_string_string(r.read_bytes()?)?;
                match_labels.insert(k, Value::String(v));
            }
            (2, 2) => {
                let mut er = PbReader::new(r.read_bytes()?);
                let mut expr = Map::new();
                let mut values = Vec::new();
                while !er.is_eof() {
                    let (ef, ewt) = er.read_tag()?;
                    match (ef, ewt) {
                        (1, 2) => insert_non_empty(&mut expr, "key", er.read_string()?),
                        (2, 2) => insert_non_empty(&mut expr, "operator", er.read_string()?),
                        (3, 2) => values.push(Value::String(er.read_string()?)),
                        _ => er.skip_field(ewt)?,
                    }
                }
                if !values.is_empty() {
                    expr.insert("values".to_string(), Value::Array(values));
                }
                if !expr.is_empty() {
                    match_exprs.push(Value::Object(expr));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    let mut sel = Map::new();
    if !match_labels.is_empty() {
        sel.insert("matchLabels".to_string(), Value::Object(match_labels));
    }
    if !match_exprs.is_empty() {
        sel.insert("matchExpressions".to_string(), Value::Array(match_exprs));
    }
    Ok(Value::Object(sel))
}

fn decode_pod_template_spec(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut tmpl = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                tmpl.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let spec = decode_pod_spec(r.read_bytes()?)?;
                if spec.as_object().is_some_and(|m| !m.is_empty()) {
                    tmpl.insert("spec".to_string(), spec);
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(tmpl))
}

fn decode_deployment(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            spec.insert("replicas".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (2, 2) => {
                            spec.insert(
                                "selector".to_string(),
                                decode_label_selector(sr.read_bytes()?)?,
                            );
                        }
                        (3, 2) => {
                            spec.insert(
                                "template".to_string(),
                                decode_pod_template_spec(sr.read_bytes()?)?,
                            );
                        }
                        (4, 2) => {
                            let mut str_r = PbReader::new(sr.read_bytes()?);
                            let mut strategy = Map::new();
                            while !str_r.is_eof() {
                                let (stf, stwt) = str_r.read_tag()?;
                                match (stf, stwt) {
                                    (1, 2) => insert_non_empty(
                                        &mut strategy,
                                        "type",
                                        str_r.read_string()?,
                                    ),
                                    (2, 2) => {
                                        let mut rur = PbReader::new(str_r.read_bytes()?);
                                        let mut ru = Map::new();
                                        while !rur.is_eof() {
                                            let (rf, rwt) = rur.read_tag()?;
                                            match (rf, rwt) {
                                                (1, 2) => {
                                                    ru.insert(
                                                        "maxUnavailable".to_string(),
                                                        decode_int_or_string(rur.read_bytes()?)?,
                                                    );
                                                }
                                                (2, 2) => {
                                                    ru.insert(
                                                        "maxSurge".to_string(),
                                                        decode_int_or_string(rur.read_bytes()?)?,
                                                    );
                                                }
                                                _ => rur.skip_field(rwt)?,
                                            }
                                        }
                                        if !ru.is_empty() {
                                            strategy.insert(
                                                "rollingUpdate".to_string(),
                                                Value::Object(ru),
                                            );
                                        }
                                    }
                                    _ => str_r.skip_field(stwt)?,
                                }
                            }
                            if !strategy.is_empty() {
                                spec.insert("strategy".to_string(), Value::Object(strategy));
                            }
                        }
                        (5, 0) => {
                            spec.insert(
                                "minReadySeconds".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (6, 0) => {
                            spec.insert(
                                "revisionHistoryLimit".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (7, 0) => {
                            if sr.read_varint()? != 0 {
                                spec.insert("paused".to_string(), Value::Bool(true));
                            }
                        }
                        (9, 0) => {
                            spec.insert(
                                "progressDeadlineSeconds".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            status.insert(
                                "observedGeneration".to_string(),
                                json!(sr.read_varint()? as i64),
                            );
                        }
                        (2, 0) => {
                            status.insert("replicas".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (3, 0) => {
                            status.insert(
                                "updatedReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (4, 0) => {
                            status.insert(
                                "availableReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (5, 0) => {
                            status.insert(
                                "unavailableReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (6, 2) => {
                            conditions.push(decode_workload_condition(sr.read_bytes()?)?);
                        }
                        (7, 0) => {
                            status.insert(
                                "readyReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_replicaset(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            spec.insert("replicas".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (2, 2) => {
                            spec.insert(
                                "selector".to_string(),
                                decode_label_selector(sr.read_bytes()?)?,
                            );
                        }
                        (3, 2) => {
                            spec.insert(
                                "template".to_string(),
                                decode_pod_template_spec(sr.read_bytes()?)?,
                            );
                        }
                        (4, 0) => {
                            spec.insert(
                                "minReadySeconds".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            status.insert("replicas".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (2, 0) => {
                            status.insert(
                                "fullyLabeledReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (3, 0) => {
                            status.insert(
                                "observedGeneration".to_string(),
                                json!(sr.read_varint()? as i64),
                            );
                        }
                        (4, 0) => {
                            status.insert(
                                "readyReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (5, 0) => {
                            status.insert(
                                "availableReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (6, 2) => {
                            conditions.push(decode_workload_condition(sr.read_bytes()?)?);
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_workload_condition(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut cond = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut cond, "type", r.read_string()?),
            (2, 2) => insert_non_empty(&mut cond, "status", r.read_string()?),
            (3, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    cond.insert("lastTransitionTime".to_string(), Value::String(ts));
                }
            }
            (4, 2) => insert_non_empty(&mut cond, "reason", r.read_string()?),
            (5, 2) => insert_non_empty(&mut cond, "message", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(cond))
}

fn decode_statefulset(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            spec.insert("replicas".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (2, 2) => {
                            spec.insert(
                                "selector".to_string(),
                                decode_label_selector(sr.read_bytes()?)?,
                            );
                        }
                        (3, 2) => {
                            spec.insert(
                                "template".to_string(),
                                decode_pod_template_spec(sr.read_bytes()?)?,
                            );
                        }
                        (5, 2) => insert_non_empty(&mut spec, "serviceName", sr.read_string()?),
                        (6, 2) => {
                            insert_non_empty(&mut spec, "podManagementPolicy", sr.read_string()?)
                        }
                        (7, 2) => {
                            let mut ur = PbReader::new(sr.read_bytes()?);
                            let mut strat = Map::new();
                            while !ur.is_eof() {
                                let (uf, uwt) = ur.read_tag()?;
                                match (uf, uwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut strat, "type", ur.read_string()?)
                                    }
                                    (2, 2) => {
                                        let mut rur = PbReader::new(ur.read_bytes()?);
                                        let mut ru = Map::new();
                                        while !rur.is_eof() {
                                            let (rf, rwt) = rur.read_tag()?;
                                            match (rf, rwt) {
                                                (1, 0) => {
                                                    ru.insert(
                                                        "partition".to_string(),
                                                        json!(rur.read_varint()? as i32),
                                                    );
                                                }
                                                (2, 2) => {
                                                    ru.insert(
                                                        "maxUnavailable".to_string(),
                                                        decode_int_or_string(rur.read_bytes()?)?,
                                                    );
                                                }
                                                _ => rur.skip_field(rwt)?,
                                            }
                                        }
                                        if !ru.is_empty() {
                                            strat.insert(
                                                "rollingUpdate".to_string(),
                                                Value::Object(ru),
                                            );
                                        }
                                    }
                                    _ => ur.skip_field(uwt)?,
                                }
                            }
                            if !strat.is_empty() {
                                spec.insert("updateStrategy".to_string(), Value::Object(strat));
                            }
                        }
                        (8, 0) => {
                            spec.insert(
                                "revisionHistoryLimit".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (9, 0) => {
                            spec.insert(
                                "minReadySeconds".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            status.insert(
                                "observedGeneration".to_string(),
                                json!(sr.read_varint()? as i64),
                            );
                        }
                        (2, 0) => {
                            status.insert("replicas".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (3, 0) => {
                            status.insert(
                                "readyReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (4, 0) => {
                            status.insert(
                                "currentReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (5, 0) => {
                            status.insert(
                                "updatedReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (6, 2) => {
                            insert_non_empty(&mut status, "currentRevision", sr.read_string()?)
                        }
                        (7, 2) => {
                            insert_non_empty(&mut status, "updateRevision", sr.read_string()?)
                        }
                        (9, 0) => {
                            status.insert(
                                "collisionCount".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (10, 2) => {
                            let cond = decode_workload_condition(sr.read_bytes()?)?;
                            if !cond.as_object().is_none_or(Map::is_empty) {
                                match status.get_mut("conditions").and_then(Value::as_array_mut) {
                                    Some(arr) => arr.push(cond),
                                    None => {
                                        status.insert(
                                            "conditions".to_string(),
                                            Value::Array(vec![cond]),
                                        );
                                    }
                                }
                            }
                        }
                        (11, 0) => {
                            status.insert(
                                "availableReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_daemonset(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            spec.insert(
                                "selector".to_string(),
                                decode_label_selector(sr.read_bytes()?)?,
                            );
                        }
                        (2, 2) => {
                            spec.insert(
                                "template".to_string(),
                                decode_pod_template_spec(sr.read_bytes()?)?,
                            );
                        }
                        (3, 2) => {
                            let mut ur = PbReader::new(sr.read_bytes()?);
                            let mut strat = Map::new();
                            while !ur.is_eof() {
                                let (uf, uwt) = ur.read_tag()?;
                                match (uf, uwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut strat, "type", ur.read_string()?)
                                    }
                                    (2, 2) => {
                                        let mut rur = PbReader::new(ur.read_bytes()?);
                                        let mut ru = Map::new();
                                        while !rur.is_eof() {
                                            let (rf, rwt) = rur.read_tag()?;
                                            match (rf, rwt) {
                                                (1, 2) => {
                                                    ru.insert(
                                                        "maxUnavailable".to_string(),
                                                        decode_int_or_string(rur.read_bytes()?)?,
                                                    );
                                                }
                                                (2, 2) => {
                                                    ru.insert(
                                                        "maxSurge".to_string(),
                                                        decode_int_or_string(rur.read_bytes()?)?,
                                                    );
                                                }
                                                _ => rur.skip_field(rwt)?,
                                            }
                                        }
                                        if !ru.is_empty() {
                                            strat.insert(
                                                "rollingUpdate".to_string(),
                                                Value::Object(ru),
                                            );
                                        }
                                    }
                                    _ => ur.skip_field(uwt)?,
                                }
                            }
                            if !strat.is_empty() {
                                spec.insert("updateStrategy".to_string(), Value::Object(strat));
                            }
                        }
                        (4, 0) => {
                            spec.insert(
                                "minReadySeconds".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (6, 0) => {
                            spec.insert(
                                "revisionHistoryLimit".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            status.insert(
                                "currentNumberScheduled".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (2, 0) => {
                            status.insert(
                                "numberMisscheduled".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (3, 0) => {
                            status.insert(
                                "desiredNumberScheduled".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (4, 0) => {
                            status
                                .insert("numberReady".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (5, 0) => {
                            status.insert(
                                "observedGeneration".to_string(),
                                json!(sr.read_varint()? as i64),
                            );
                        }
                        (6, 0) => {
                            status.insert(
                                "updatedNumberScheduled".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (7, 0) => {
                            status.insert(
                                "numberAvailable".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (8, 0) => {
                            status.insert(
                                "numberUnavailable".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (9, 0) => {
                            status.insert(
                                "collisionCount".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (10, 2) => {
                            let cond = decode_daemonset_condition(sr.read_bytes()?)?;
                            let arr = status
                                .entry("conditions".to_string())
                                .or_insert_with(|| Value::Array(Vec::new()));
                            if let Some(v) = arr.as_array_mut() {
                                v.push(cond);
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_daemonset_condition(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut cond = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut cond, "type", r.read_string()?),
            (2, 2) => insert_non_empty(&mut cond, "status", r.read_string()?),
            (3, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    cond.insert("lastTransitionTime".to_string(), Value::String(ts));
                }
            }
            (4, 2) => insert_non_empty(&mut cond, "reason", r.read_string()?),
            (5, 2) => insert_non_empty(&mut cond, "message", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(cond))
}

fn decode_replication_controller(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut selector = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            spec.insert("replicas".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (2, 2) => {
                            let (k, v) = read_map_string_string(sr.read_bytes()?)?;
                            selector.insert(k, Value::String(v));
                        }
                        (3, 2) => {
                            spec.insert(
                                "template".to_string(),
                                decode_pod_template_spec(sr.read_bytes()?)?,
                            );
                        }
                        (4, 0) => {
                            spec.insert(
                                "minReadySeconds".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !selector.is_empty() {
                    spec.insert("selector".to_string(), Value::Object(selector));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            status.insert("replicas".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (2, 0) => {
                            status.insert(
                                "fullyLabeledReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (3, 0) => {
                            status.insert(
                                "observedGeneration".to_string(),
                                json!(sr.read_varint()? as i64),
                            );
                        }
                        (4, 0) => {
                            status.insert(
                                "readyReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (5, 0) => {
                            status.insert(
                                "availableReplicas".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_controller_revision(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut dr = PbReader::new(r.read_bytes()?);
                while !dr.is_eof() {
                    let (df, dwt) = dr.read_tag()?;
                    if df == 1 && dwt == 2 {
                        let raw_json = dr.read_bytes()?;
                        if let Ok(val) = serde_json::from_slice::<Value>(raw_json) {
                            root.insert("data".to_string(), val);
                        }
                    } else {
                        dr.skip_field(dwt)?;
                    }
                }
            }
            (3, 0) => {
                root.insert("revision".to_string(), json!(r.read_varint()? as i64));
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_pod_disruption_budget(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            spec.insert(
                                "minAvailable".to_string(),
                                decode_int_or_string(sr.read_bytes()?)?,
                            );
                        }
                        (2, 2) => {
                            spec.insert(
                                "selector".to_string(),
                                decode_label_selector(sr.read_bytes()?)?,
                            );
                        }
                        (3, 2) => {
                            spec.insert(
                                "maxUnavailable".to_string(),
                                decode_int_or_string(sr.read_bytes()?)?,
                            );
                        }
                        (4, 2) => insert_non_empty(
                            &mut spec,
                            "unhealthyPodEvictionPolicy",
                            sr.read_string()?,
                        ),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut disrupted_pods = Map::new();
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            status.insert(
                                "observedGeneration".to_string(),
                                json!(sr.read_varint()? as i64),
                            );
                        }
                        (2, 2) => {
                            let mut er = PbReader::new(sr.read_bytes()?);
                            let mut k = String::new();
                            let mut v: Option<String> = None;
                            while !er.is_eof() {
                                let (ef, ewt) = er.read_tag()?;
                                match (ef, ewt) {
                                    (1, 2) => k = er.read_string()?,
                                    (2, 2) => v = decode_time_rfc3339(er.read_bytes()?)?,
                                    _ => er.skip_field(ewt)?,
                                }
                            }
                            if !k.is_empty() {
                                disrupted_pods.insert(
                                    k,
                                    Value::String(
                                        v.unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string()),
                                    ),
                                );
                            }
                        }
                        (3, 0) => {
                            status.insert(
                                "disruptionsAllowed".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (4, 0) => {
                            status.insert(
                                "currentHealthy".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (5, 0) => {
                            status.insert(
                                "desiredHealthy".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (6, 0) => {
                            status.insert(
                                "expectedPods".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (7, 2) => {
                            let mut cr = PbReader::new(sr.read_bytes()?);
                            let mut cond = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut cond, "type", cr.read_string()?)
                                    }
                                    (2, 2) => {
                                        insert_non_empty(&mut cond, "status", cr.read_string()?)
                                    }
                                    (3, 0) => {
                                        cond.insert(
                                            "observedGeneration".to_string(),
                                            json!(cr.read_varint()? as i64),
                                        );
                                    }
                                    (4, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            cond.insert(
                                                "lastTransitionTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (5, 2) => {
                                        insert_non_empty(&mut cond, "reason", cr.read_string()?)
                                    }
                                    (6, 2) => {
                                        insert_non_empty(&mut cond, "message", cr.read_string()?)
                                    }
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            if !cond.is_empty() {
                                conditions.push(Value::Object(cond));
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !disrupted_pods.is_empty() {
                    status.insert("disruptedPods".to_string(), Value::Object(disrupted_pods));
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_cronjob(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut spec, "schedule", sr.read_string()?),
                        (2, 0) => {
                            spec.insert(
                                "startingDeadlineSeconds".to_string(),
                                json!(sr.read_varint()? as i64),
                            );
                        }
                        (3, 2) => {
                            insert_non_empty(&mut spec, "concurrencyPolicy", sr.read_string()?)
                        }
                        (4, 0) => {
                            spec.insert("suspend".to_string(), Value::Bool(sr.read_varint()? != 0));
                        }
                        (5, 2) => {
                            let mut jtr = PbReader::new(sr.read_bytes()?);
                            let mut jt = Map::new();
                            while !jtr.is_eof() {
                                let (jf, jwt) = jtr.read_tag()?;
                                match (jf, jwt) {
                                    (1, 2) => {
                                        jt.insert(
                                            "metadata".to_string(),
                                            decode_object_meta(jtr.read_bytes()?)?,
                                        );
                                    }
                                    (2, 2) => {
                                        let mut job_root = Map::new();
                                        // Wrap as field 2 of Job so decode_job parses JobSpec
                                        let bytes = jtr.read_bytes()?;
                                        let mut wrapped = Vec::with_capacity(bytes.len() + 10);
                                        wrapped.push(0x12);
                                        let mut len = bytes.len();
                                        loop {
                                            let b = (len & 0x7f) as u8;
                                            len >>= 7;
                                            if len == 0 {
                                                wrapped.push(b);
                                                break;
                                            }
                                            wrapped.push(b | 0x80);
                                        }
                                        wrapped.extend_from_slice(bytes);
                                        decode_job(&wrapped, &mut job_root)?;
                                        if let Some(js) = job_root.remove("spec") {
                                            jt.insert("spec".to_string(), js);
                                        }
                                    }
                                    _ => jtr.skip_field(jwt)?,
                                }
                            }
                            if !jt.is_empty() {
                                spec.insert("jobTemplate".to_string(), Value::Object(jt));
                            }
                        }
                        (6, 0) => {
                            spec.insert(
                                "successfulJobsHistoryLimit".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (7, 0) => {
                            spec.insert(
                                "failedJobsHistoryLimit".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (8, 2) => insert_non_empty(&mut spec, "timeZone", sr.read_string()?),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut active = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => active.push(decode_object_ref(sr.read_bytes()?)?),
                        (4, 2) => {
                            if let Some(ts) = decode_time_rfc3339(sr.read_bytes()?)? {
                                status.insert("lastScheduleTime".to_string(), Value::String(ts));
                            }
                        }
                        (5, 2) => {
                            if let Some(ts) = decode_time_rfc3339(sr.read_bytes()?)? {
                                status.insert("lastSuccessfulTime".to_string(), Value::String(ts));
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !active.is_empty() {
                    status.insert("active".to_string(), Value::Array(active));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_endpoints(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    let mut subsets = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut subset = Map::new();
                let mut addresses = Vec::new();
                let mut not_ready = Vec::new();
                let mut ports = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) | (2, 2) => {
                            let mut ar = PbReader::new(sr.read_bytes()?);
                            let mut addr = Map::new();
                            while !ar.is_eof() {
                                let (af, awt) = ar.read_tag()?;
                                match (af, awt) {
                                    (1, 2) => insert_non_empty(&mut addr, "ip", ar.read_string()?),
                                    (3, 2) => {
                                        insert_non_empty(&mut addr, "hostname", ar.read_string()?)
                                    }
                                    (4, 2) => {
                                        insert_non_empty(&mut addr, "nodeName", ar.read_string()?)
                                    }
                                    _ => ar.skip_field(awt)?,
                                }
                            }
                            if !addr.is_empty() {
                                if sf == 1 {
                                    addresses.push(Value::Object(addr));
                                } else {
                                    not_ready.push(Value::Object(addr));
                                }
                            }
                        }
                        (3, 2) => {
                            let mut pr = PbReader::new(sr.read_bytes()?);
                            let mut port = Map::new();
                            while !pr.is_eof() {
                                let (pf, pwt) = pr.read_tag()?;
                                match (pf, pwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut port, "name", pr.read_string()?)
                                    }
                                    (2, 0) => {
                                        port.insert(
                                            "port".to_string(),
                                            json!(pr.read_varint()? as i32),
                                        );
                                    }
                                    (3, 2) => {
                                        insert_non_empty(&mut port, "protocol", pr.read_string()?)
                                    }
                                    (4, 2) => insert_non_empty(
                                        &mut port,
                                        "appProtocol",
                                        pr.read_string()?,
                                    ),
                                    _ => pr.skip_field(pwt)?,
                                }
                            }
                            if !port.is_empty() {
                                ports.push(Value::Object(port));
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !addresses.is_empty() {
                    subset.insert("addresses".to_string(), Value::Array(addresses));
                }
                if !not_ready.is_empty() {
                    subset.insert("notReadyAddresses".to_string(), Value::Array(not_ready));
                }
                if !ports.is_empty() {
                    subset.insert("ports".to_string(), Value::Array(ports));
                }
                subsets.push(Value::Object(subset));
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !subsets.is_empty() {
        root.insert("subsets".to_string(), Value::Array(subsets));
    }
    Ok(())
}

fn decode_endpoint_slice(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    let mut endpoints = Vec::new();
    let mut ports = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut er = PbReader::new(r.read_bytes()?);
                let mut ep = Map::new();
                let mut addrs = Vec::new();
                while !er.is_eof() {
                    let (ef, ewt) = er.read_tag()?;
                    match (ef, ewt) {
                        (1, 2) => addrs.push(Value::String(er.read_string()?)),
                        (2, 2) => {
                            let mut cr = PbReader::new(er.read_bytes()?);
                            let mut cond = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 0) => {
                                        cond.insert(
                                            "ready".to_string(),
                                            Value::Bool(cr.read_varint()? != 0),
                                        );
                                    }
                                    (2, 0) => {
                                        cond.insert(
                                            "serving".to_string(),
                                            Value::Bool(cr.read_varint()? != 0),
                                        );
                                    }
                                    (3, 0) => {
                                        cond.insert(
                                            "terminating".to_string(),
                                            Value::Bool(cr.read_varint()? != 0),
                                        );
                                    }
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            if !cond.is_empty() {
                                ep.insert("conditions".to_string(), Value::Object(cond));
                            }
                        }
                        (3, 2) => insert_non_empty(&mut ep, "hostname", er.read_string()?),
                        (6, 2) => insert_non_empty(&mut ep, "nodeName", er.read_string()?),
                        _ => er.skip_field(ewt)?,
                    }
                }
                if !addrs.is_empty() {
                    ep.insert("addresses".to_string(), Value::Array(addrs));
                }
                if !ep.is_empty() {
                    endpoints.push(Value::Object(ep));
                }
            }
            (3, 2) => {
                let mut pr = PbReader::new(r.read_bytes()?);
                let mut port = Map::new();
                while !pr.is_eof() {
                    let (pf, pwt) = pr.read_tag()?;
                    match (pf, pwt) {
                        (1, 2) => insert_non_empty(&mut port, "name", pr.read_string()?),
                        (2, 2) => insert_non_empty(&mut port, "protocol", pr.read_string()?),
                        (3, 0) => {
                            port.insert("port".to_string(), json!(pr.read_varint()? as i32));
                        }
                        (4, 2) => insert_non_empty(&mut port, "appProtocol", pr.read_string()?),
                        _ => pr.skip_field(pwt)?,
                    }
                }
                if !port.is_empty() {
                    ports.push(Value::Object(port));
                }
            }
            (4, 2) => insert_non_empty(root, "addressType", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    if !endpoints.is_empty() {
        root.insert("endpoints".to_string(), Value::Array(endpoints));
    }
    if !ports.is_empty() {
        root.insert("ports".to_string(), Value::Array(ports));
    }
    Ok(())
}

fn decode_scale(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            spec.insert("replicas".to_string(), json!(sr.read_varint()? as i32));
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            status.insert("replicas".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (2, 2) => insert_non_empty(&mut status, "selector", sr.read_string()?),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_json_raw_msg(buf: &[u8]) -> Result<Option<Value>, String> {
    let mut r = PbReader::new(buf);
    let mut raw_bytes: Option<&[u8]> = None;
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => raw_bytes = Some(r.read_bytes()?),
            _ => r.skip_field(wt)?,
        }
    }
    match raw_bytes {
        Some(b) if !b.is_empty() => {
            let v: Value = serde_json::from_slice(b).map_err(|e| e.to_string())?;
            Ok(Some(v))
        }
        _ => Ok(None),
    }
}

fn decode_json_schema_props(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut map = Map::new();
    let mut required = Vec::new();
    let mut enum_vals = Vec::new();
    let mut properties = Map::new();
    let mut pattern_properties = Map::new();
    let mut definitions = Map::new();
    let mut all_of = Vec::new();
    let mut one_of = Vec::new();
    let mut any_of = Vec::new();
    let mut list_map_keys = Vec::new();

    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut map, "id", r.read_string()?),
            (2, 2) => insert_non_empty(&mut map, "$schema", r.read_string()?),
            (3, 2) => insert_non_empty(&mut map, "$ref", r.read_string()?),
            (4, 2) => insert_non_empty(&mut map, "description", r.read_string()?),
            (5, 2) => insert_non_empty(&mut map, "type", r.read_string()?),
            (6, 2) => insert_non_empty(&mut map, "format", r.read_string()?),
            (7, 2) => insert_non_empty(&mut map, "title", r.read_string()?),
            (8, 2) => {
                if let Some(v) = decode_json_raw_msg(r.read_bytes()?)? {
                    map.insert("default".to_string(), v);
                }
            }
            (9, 1) => {
                map.insert("maximum".to_string(), json!(r.read_f64()?));
            }
            (10, 0) => {
                if r.read_varint()? != 0 {
                    map.insert("exclusiveMaximum".to_string(), Value::Bool(true));
                }
            }
            (11, 1) => {
                map.insert("minimum".to_string(), json!(r.read_f64()?));
            }
            (12, 0) => {
                if r.read_varint()? != 0 {
                    map.insert("exclusiveMinimum".to_string(), Value::Bool(true));
                }
            }
            (13, 0) => {
                map.insert("maxLength".to_string(), json!(r.read_varint()? as i64));
            }
            (14, 0) => {
                map.insert("minLength".to_string(), json!(r.read_varint()? as i64));
            }
            (15, 2) => insert_non_empty(&mut map, "pattern", r.read_string()?),
            (16, 0) => {
                map.insert("maxItems".to_string(), json!(r.read_varint()? as i64));
            }
            (17, 0) => {
                map.insert("minItems".to_string(), json!(r.read_varint()? as i64));
            }
            (18, 0) => {
                if r.read_varint()? != 0 {
                    map.insert("uniqueItems".to_string(), Value::Bool(true));
                }
            }
            (19, 1) => {
                map.insert("multipleOf".to_string(), json!(r.read_f64()?));
            }
            (20, 2) => {
                if let Some(v) = decode_json_raw_msg(r.read_bytes()?)? {
                    enum_vals.push(v);
                }
            }
            (21, 0) => {
                map.insert("maxProperties".to_string(), json!(r.read_varint()? as i64));
            }
            (22, 0) => {
                map.insert("minProperties".to_string(), json!(r.read_varint()? as i64));
            }
            (23, 2) => required.push(Value::String(r.read_string()?)),
            (24, 2) => {
                // JSONSchemaPropsOrArray: field 1 = schema, field 2 = repeated jSONSchemas
                let mut ir = PbReader::new(r.read_bytes()?);
                let mut single: Option<Value> = None;
                let mut multi = Vec::new();
                while !ir.is_eof() {
                    let (if_, iwt) = ir.read_tag()?;
                    match (if_, iwt) {
                        (1, 2) => single = Some(decode_json_schema_props(ir.read_bytes()?)?),
                        (2, 2) => multi.push(decode_json_schema_props(ir.read_bytes()?)?),
                        _ => ir.skip_field(iwt)?,
                    }
                }
                if let Some(s) = single {
                    map.insert("items".to_string(), s);
                } else if !multi.is_empty() {
                    map.insert("items".to_string(), Value::Array(multi));
                }
            }
            (25, 2) => all_of.push(decode_json_schema_props(r.read_bytes()?)?),
            (26, 2) => one_of.push(decode_json_schema_props(r.read_bytes()?)?),
            (27, 2) => any_of.push(decode_json_schema_props(r.read_bytes()?)?),
            (28, 2) => {
                map.insert(
                    "not".to_string(),
                    decode_json_schema_props(r.read_bytes()?)?,
                );
            }
            (29, 2) => {
                let mut mr = PbReader::new(r.read_bytes()?);
                let mut k = String::new();
                let mut v = Value::Object(Map::new());
                while !mr.is_eof() {
                    let (mf, mwt) = mr.read_tag()?;
                    match (mf, mwt) {
                        (1, 2) => k = mr.read_string()?,
                        (2, 2) => v = decode_json_schema_props(mr.read_bytes()?)?,
                        _ => mr.skip_field(mwt)?,
                    }
                }
                if !k.is_empty() {
                    properties.insert(k, v);
                }
            }
            (30, 2) => {
                // JSONSchemaPropsOrBool: field 1 = allows (bool), field 2 = schema
                let mut ar = PbReader::new(r.read_bytes()?);
                let mut allows: Option<bool> = None;
                let mut schema: Option<Value> = None;
                while !ar.is_eof() {
                    let (af, awt) = ar.read_tag()?;
                    match (af, awt) {
                        (1, 0) => allows = Some(ar.read_varint()? != 0),
                        (2, 2) => schema = Some(decode_json_schema_props(ar.read_bytes()?)?),
                        _ => ar.skip_field(awt)?,
                    }
                }
                if let Some(s) = schema {
                    map.insert("additionalProperties".to_string(), s);
                } else if let Some(b) = allows {
                    map.insert("additionalProperties".to_string(), Value::Bool(b));
                }
            }
            (31, 2) => {
                let mut mr = PbReader::new(r.read_bytes()?);
                let mut k = String::new();
                let mut v = Value::Object(Map::new());
                while !mr.is_eof() {
                    let (mf, mwt) = mr.read_tag()?;
                    match (mf, mwt) {
                        (1, 2) => k = mr.read_string()?,
                        (2, 2) => v = decode_json_schema_props(mr.read_bytes()?)?,
                        _ => mr.skip_field(mwt)?,
                    }
                }
                if !k.is_empty() {
                    pattern_properties.insert(k, v);
                }
            }
            (34, 2) => {
                let mut mr = PbReader::new(r.read_bytes()?);
                let mut k = String::new();
                let mut v = Value::Object(Map::new());
                while !mr.is_eof() {
                    let (mf, mwt) = mr.read_tag()?;
                    match (mf, mwt) {
                        (1, 2) => k = mr.read_string()?,
                        (2, 2) => v = decode_json_schema_props(mr.read_bytes()?)?,
                        _ => mr.skip_field(mwt)?,
                    }
                }
                if !k.is_empty() {
                    definitions.insert(k, v);
                }
            }
            (36, 2) => {
                if let Some(v) = decode_json_raw_msg(r.read_bytes()?)? {
                    map.insert("example".to_string(), v);
                }
            }
            (37, 0) => {
                if r.read_varint()? != 0 {
                    map.insert("nullable".to_string(), Value::Bool(true));
                }
            }
            (38, 0) => {
                if r.read_varint()? != 0 {
                    map.insert(
                        "x-kubernetes-preserve-unknown-fields".to_string(),
                        Value::Bool(true),
                    );
                }
            }
            (39, 0) => {
                if r.read_varint()? != 0 {
                    map.insert(
                        "x-kubernetes-embedded-resource".to_string(),
                        Value::Bool(true),
                    );
                }
            }
            (40, 0) => {
                if r.read_varint()? != 0 {
                    map.insert("x-kubernetes-int-or-string".to_string(), Value::Bool(true));
                }
            }
            (41, 2) => list_map_keys.push(Value::String(r.read_string()?)),
            (42, 2) => insert_non_empty(&mut map, "x-kubernetes-list-type", r.read_string()?),
            (43, 2) => insert_non_empty(&mut map, "x-kubernetes-map-type", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    if !required.is_empty() {
        map.insert("required".to_string(), Value::Array(required));
    }
    if !enum_vals.is_empty() {
        map.insert("enum".to_string(), Value::Array(enum_vals));
    }
    if !properties.is_empty() {
        map.insert("properties".to_string(), Value::Object(properties));
    }
    if !pattern_properties.is_empty() {
        map.insert(
            "patternProperties".to_string(),
            Value::Object(pattern_properties),
        );
    }
    if !definitions.is_empty() {
        map.insert("definitions".to_string(), Value::Object(definitions));
    }
    if !all_of.is_empty() {
        map.insert("allOf".to_string(), Value::Array(all_of));
    }
    if !one_of.is_empty() {
        map.insert("oneOf".to_string(), Value::Array(one_of));
    }
    if !any_of.is_empty() {
        map.insert("anyOf".to_string(), Value::Array(any_of));
    }
    if !list_map_keys.is_empty() {
        map.insert(
            "x-kubernetes-list-map-keys".to_string(),
            Value::Array(list_map_keys),
        );
    }
    Ok(Value::Object(map))
}

fn decode_crd_version(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut ver = Map::new();
    let mut selectable_fields = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut ver, "name", r.read_string()?),
            (2, 0) => {
                ver.insert("served".to_string(), Value::Bool(r.read_varint()? != 0));
            }
            (3, 0) => {
                ver.insert("storage".to_string(), Value::Bool(r.read_varint()? != 0));
            }
            (4, 2) => {
                let mut vr = PbReader::new(r.read_bytes()?);
                let mut schema = Map::new();
                while !vr.is_eof() {
                    let (vf, vwt) = vr.read_tag()?;
                    match (vf, vwt) {
                        (1, 2) => {
                            schema.insert(
                                "openAPIV3Schema".to_string(),
                                decode_json_schema_props(vr.read_bytes()?)?,
                            );
                        }
                        _ => vr.skip_field(vwt)?,
                    }
                }
                if !schema.is_empty() {
                    ver.insert("schema".to_string(), Value::Object(schema));
                }
            }
            (5, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut sub = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let _ = sr.read_bytes()?;
                            sub.insert("status".to_string(), json!({}));
                        }
                        (2, 2) => {
                            let mut scr = PbReader::new(sr.read_bytes()?);
                            let mut scale = Map::new();
                            while !scr.is_eof() {
                                let (scf, scwt) = scr.read_tag()?;
                                match (scf, scwt) {
                                    (1, 2) => insert_non_empty(
                                        &mut scale,
                                        "specReplicasPath",
                                        scr.read_string()?,
                                    ),
                                    (2, 2) => insert_non_empty(
                                        &mut scale,
                                        "statusReplicasPath",
                                        scr.read_string()?,
                                    ),
                                    (3, 2) => insert_non_empty(
                                        &mut scale,
                                        "labelSelectorPath",
                                        scr.read_string()?,
                                    ),
                                    _ => scr.skip_field(scwt)?,
                                }
                            }
                            sub.insert("scale".to_string(), Value::Object(scale));
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !sub.is_empty() {
                    ver.insert("subresources".to_string(), Value::Object(sub));
                }
            }
            (7, 0) => {
                if r.read_varint()? != 0 {
                    ver.insert("deprecated".to_string(), Value::Bool(true));
                }
            }
            (8, 2) => insert_non_empty(&mut ver, "deprecationWarning", r.read_string()?),
            (9, 2) => {
                let mut sfr = PbReader::new(r.read_bytes()?);
                let mut sf = Map::new();
                while !sfr.is_eof() {
                    let (sff, sfwt) = sfr.read_tag()?;
                    match (sff, sfwt) {
                        (1, 2) => insert_non_empty(&mut sf, "jsonPath", sfr.read_string()?),
                        _ => sfr.skip_field(sfwt)?,
                    }
                }
                if !sf.is_empty() {
                    selectable_fields.push(Value::Object(sf));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !selectable_fields.is_empty() {
        ver.insert(
            "selectableFields".to_string(),
            Value::Array(selectable_fields),
        );
    }
    Ok(Value::Object(ver))
}

fn decode_crd_conversion(buf: &[u8]) -> Result<Value, String> {
    use base64::Engine as _;
    let mut r = PbReader::new(buf);
    let mut conv = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut conv, "strategy", r.read_string()?),
            (2, 2) => {
                let mut wr = PbReader::new(r.read_bytes()?);
                let mut wh = Map::new();
                let mut review_versions = Vec::new();
                while !wr.is_eof() {
                    let (wf, wwt) = wr.read_tag()?;
                    match (wf, wwt) {
                        (1, 2) => {
                            let mut ccr = PbReader::new(wr.read_bytes()?);
                            let mut cc = Map::new();
                            while !ccr.is_eof() {
                                let (cf, cwt) = ccr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => insert_non_empty(&mut cc, "url", ccr.read_string()?),
                                    (2, 2) => {
                                        let mut svcr = PbReader::new(ccr.read_bytes()?);
                                        let mut svc = Map::new();
                                        while !svcr.is_eof() {
                                            let (sf, swt) = svcr.read_tag()?;
                                            match (sf, swt) {
                                                (1, 2) => insert_non_empty(
                                                    &mut svc,
                                                    "namespace",
                                                    svcr.read_string()?,
                                                ),
                                                (2, 2) => insert_non_empty(
                                                    &mut svc,
                                                    "name",
                                                    svcr.read_string()?,
                                                ),
                                                (3, 2) => insert_non_empty(
                                                    &mut svc,
                                                    "path",
                                                    svcr.read_string()?,
                                                ),
                                                (4, 0) => {
                                                    svc.insert(
                                                        "port".to_string(),
                                                        json!(svcr.read_varint()? as i32),
                                                    );
                                                }
                                                _ => svcr.skip_field(swt)?,
                                            }
                                        }
                                        if !svc.is_empty() {
                                            cc.insert("service".to_string(), Value::Object(svc));
                                        }
                                    }
                                    (3, 2) => {
                                        let ca = ccr.read_bytes()?;
                                        if !ca.is_empty() {
                                            cc.insert(
                                                "caBundle".to_string(),
                                                Value::String(
                                                    base64::engine::general_purpose::STANDARD
                                                        .encode(ca),
                                                ),
                                            );
                                        }
                                    }
                                    _ => ccr.skip_field(cwt)?,
                                }
                            }
                            if !cc.is_empty() {
                                wh.insert("clientConfig".to_string(), Value::Object(cc));
                            }
                        }
                        (2, 2) => review_versions.push(Value::String(wr.read_string()?)),
                        _ => wr.skip_field(wwt)?,
                    }
                }
                if !review_versions.is_empty() {
                    wh.insert(
                        "conversionReviewVersions".to_string(),
                        Value::Array(review_versions),
                    );
                }
                if !wh.is_empty() {
                    conv.insert("webhook".to_string(), Value::Object(wh));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(conv))
}

fn decode_api_service(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    use base64::Engine as _;
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let mut svcr = PbReader::new(sr.read_bytes()?);
                            let mut svc = Map::new();
                            while !svcr.is_eof() {
                                let (f2, wt2) = svcr.read_tag()?;
                                match (f2, wt2) {
                                    (1, 2) => {
                                        insert_non_empty(&mut svc, "namespace", svcr.read_string()?)
                                    }
                                    (2, 2) => {
                                        insert_non_empty(&mut svc, "name", svcr.read_string()?)
                                    }
                                    (3, 0) => {
                                        svc.insert(
                                            "port".to_string(),
                                            json!(svcr.read_varint()? as i32),
                                        );
                                    }
                                    _ => svcr.skip_field(wt2)?,
                                }
                            }
                            if !svc.is_empty() {
                                spec.insert("service".to_string(), Value::Object(svc));
                            }
                        }
                        (2, 2) => insert_non_empty(&mut spec, "group", sr.read_string()?),
                        (3, 2) => insert_non_empty(&mut spec, "version", sr.read_string()?),
                        (4, 0) => {
                            if sr.read_varint()? != 0 {
                                spec.insert("insecureSkipTLSVerify".to_string(), Value::Bool(true));
                            }
                        }
                        (5, 2) => {
                            let ca = sr.read_bytes()?;
                            if !ca.is_empty() {
                                spec.insert(
                                    "caBundle".to_string(),
                                    Value::String(
                                        base64::engine::general_purpose::STANDARD.encode(ca),
                                    ),
                                );
                            }
                        }
                        (6, 0) => {
                            spec.insert(
                                "groupPriorityMinimum".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (7, 0) => {
                            spec.insert(
                                "versionPriority".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut str_r = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                while !str_r.is_eof() {
                    let (sf, swt) = str_r.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let mut cr = PbReader::new(str_r.read_bytes()?);
                            let mut c = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => insert_non_empty(&mut c, "type", cr.read_string()?),
                                    (2, 2) => insert_non_empty(&mut c, "status", cr.read_string()?),
                                    (3, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            c.insert(
                                                "lastTransitionTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (4, 2) => insert_non_empty(&mut c, "reason", cr.read_string()?),
                                    (5, 2) => {
                                        insert_non_empty(&mut c, "message", cr.read_string()?)
                                    }
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            if !c.is_empty() {
                                conditions.push(Value::Object(c));
                            }
                        }
                        _ => str_r.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_custom_resource_definition(
    raw: &[u8],
    root: &mut Map<String, Value>,
) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut versions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut spec, "group", sr.read_string()?),
                        (3, 2) => {
                            let mut nr = PbReader::new(sr.read_bytes()?);
                            let mut names = Map::new();
                            let mut short_names = Vec::new();
                            let mut categories = Vec::new();
                            while !nr.is_eof() {
                                let (nf, nwt) = nr.read_tag()?;
                                match (nf, nwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut names, "plural", nr.read_string()?)
                                    }
                                    (2, 2) => {
                                        insert_non_empty(&mut names, "singular", nr.read_string()?)
                                    }
                                    (3, 2) => short_names.push(Value::String(nr.read_string()?)),
                                    (4, 2) => {
                                        insert_non_empty(&mut names, "kind", nr.read_string()?)
                                    }
                                    (5, 2) => {
                                        insert_non_empty(&mut names, "listKind", nr.read_string()?)
                                    }
                                    (6, 2) => categories.push(Value::String(nr.read_string()?)),
                                    _ => nr.skip_field(nwt)?,
                                }
                            }
                            if !short_names.is_empty() {
                                names.insert("shortNames".to_string(), Value::Array(short_names));
                            }
                            if !categories.is_empty() {
                                names.insert("categories".to_string(), Value::Array(categories));
                            }
                            if !names.is_empty() {
                                spec.insert("names".to_string(), Value::Object(names));
                            }
                        }
                        (4, 2) => insert_non_empty(&mut spec, "scope", sr.read_string()?),
                        (7, 2) => versions.push(decode_crd_version(sr.read_bytes()?)?),
                        (9, 2) => {
                            let conv = decode_crd_conversion(sr.read_bytes()?)?;
                            if conv.as_object().is_some_and(|m| !m.is_empty()) {
                                spec.insert("conversion".to_string(), conv);
                            }
                        }
                        (10, 0) => {
                            spec.insert(
                                "preserveUnknownFields".to_string(),
                                Value::Bool(sr.read_varint()? != 0),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !versions.is_empty() {
                    spec.insert("versions".to_string(), Value::Array(versions));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                let mut stored_versions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let mut cr = PbReader::new(sr.read_bytes()?);
                            let mut c = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => c.insert(
                                        "type".to_string(),
                                        Value::String(cr.read_string()?),
                                    ),
                                    (2, 2) => c.insert(
                                        "status".to_string(),
                                        Value::String(cr.read_string()?),
                                    ),
                                    (3, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            c.insert(
                                                "lastTransitionTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                        None
                                    }
                                    (4, 2) => c.insert(
                                        "reason".to_string(),
                                        Value::String(cr.read_string()?),
                                    ),
                                    (5, 2) => c.insert(
                                        "message".to_string(),
                                        Value::String(cr.read_string()?),
                                    ),
                                    _ => {
                                        cr.skip_field(cwt)?;
                                        None
                                    }
                                };
                            }
                            conditions.push(Value::Object(c));
                        }
                        (3, 2) => stored_versions.push(Value::String(sr.read_string()?)),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !stored_versions.is_empty() {
                    status.insert("storedVersions".to_string(), Value::Array(stored_versions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_pod_spec(buf: &[u8]) -> Result<Value, String> {
    let mut sr = PbReader::new(buf);
    let mut spec = Map::new();
    let mut volumes = Vec::new();
    let mut containers = Vec::new();
    let mut init_containers = Vec::new();
    let mut ephemeral_containers = Vec::new();
    let mut node_selector = Map::new();
    let mut pull_secrets = Vec::new();
    let mut tolerations = Vec::new();
    let mut host_aliases = Vec::new();

    while !sr.is_eof() {
        let (sf, swt) = sr.read_tag()?;
        match (sf, swt) {
            (1, 2) => volumes.push(decode_volume(sr.read_bytes()?)?),
            (2, 2) => containers.push(decode_container(sr.read_bytes()?)?),
            (3, 2) => insert_non_empty(&mut spec, "restartPolicy", sr.read_string()?),
            (4, 0) => {
                spec.insert(
                    "terminationGracePeriodSeconds".to_string(),
                    json!(sr.read_varint()? as i64),
                );
            }
            (5, 0) => {
                spec.insert(
                    "activeDeadlineSeconds".to_string(),
                    json!(sr.read_varint()? as i64),
                );
            }
            (6, 2) => insert_non_empty(&mut spec, "dnsPolicy", sr.read_string()?),
            (7, 2) => {
                let (k, v) = read_map_string_string(sr.read_bytes()?)?;
                node_selector.insert(k, Value::String(v));
            }
            (8, 2) => insert_non_empty(&mut spec, "serviceAccountName", sr.read_string()?),
            (9, 2) => {
                let sa = sr.read_string()?;
                if !sa.is_empty() {
                    spec.insert("serviceAccount".to_string(), Value::String(sa.clone()));
                    spec.entry("serviceAccountName".to_string())
                        .or_insert_with(|| Value::String(sa));
                }
            }
            (10, 2) => insert_non_empty(&mut spec, "nodeName", sr.read_string()?),
            (11, 0) => {
                if sr.read_varint()? != 0 {
                    spec.insert("hostNetwork".to_string(), Value::Bool(true));
                }
            }
            (12, 0) => {
                if sr.read_varint()? != 0 {
                    spec.insert("hostPID".to_string(), Value::Bool(true));
                }
            }
            (13, 0) => {
                if sr.read_varint()? != 0 {
                    spec.insert("hostIPC".to_string(), Value::Bool(true));
                }
            }
            (15, 2) => {
                let name = decode_local_object_ref(sr.read_bytes()?)?;
                if !name.is_empty() {
                    pull_secrets.push(json!({ "name": name }));
                }
            }
            (16, 2) => insert_non_empty(&mut spec, "hostname", sr.read_string()?),
            (17, 2) => insert_non_empty(&mut spec, "subdomain", sr.read_string()?),
            (20, 2) => init_containers.push(decode_container(sr.read_bytes()?)?),
            (34, 2) => ephemeral_containers.push(decode_ephemeral_container(sr.read_bytes()?)?),
            (21, 0) => {
                spec.insert(
                    "automountServiceAccountToken".to_string(),
                    Value::Bool(sr.read_varint()? != 0),
                );
            }
            (22, 2) => {
                let mut tr = PbReader::new(sr.read_bytes()?);
                let mut tm = Map::new();
                while !tr.is_eof() {
                    let (tf, twt) = tr.read_tag()?;
                    match (tf, twt) {
                        (1, 2) => insert_non_empty(&mut tm, "key", tr.read_string()?),
                        (2, 2) => insert_non_empty(&mut tm, "operator", tr.read_string()?),
                        (3, 2) => insert_non_empty(&mut tm, "value", tr.read_string()?),
                        (4, 2) => insert_non_empty(&mut tm, "effect", tr.read_string()?),
                        (5, 0) => {
                            tm.insert(
                                "tolerationSeconds".to_string(),
                                json!(tr.read_varint()? as i64),
                            );
                        }
                        _ => tr.skip_field(twt)?,
                    }
                }
                if !tm.is_empty() {
                    tolerations.push(Value::Object(tm));
                }
            }
            (14, 2) => {
                let sc = decode_pod_security_context(sr.read_bytes()?)?;
                if !sc.as_object().is_none_or(Map::is_empty) {
                    spec.insert("securityContext".to_string(), sc);
                }
            }
            (26, 2) => {
                let mut dr = PbReader::new(sr.read_bytes()?);
                let mut dns_cfg = Map::new();
                let mut nameservers = Vec::new();
                let mut searches = Vec::new();
                let mut options = Vec::new();
                while !dr.is_eof() {
                    let (df, dwt) = dr.read_tag()?;
                    match (df, dwt) {
                        (1, 2) => nameservers.push(Value::String(dr.read_string()?)),
                        (2, 2) => searches.push(Value::String(dr.read_string()?)),
                        (3, 2) => {
                            let mut or = PbReader::new(dr.read_bytes()?);
                            let mut opt = Map::new();
                            while !or.is_eof() {
                                let (of, owt) = or.read_tag()?;
                                match (of, owt) {
                                    (1, 2) => insert_non_empty(&mut opt, "name", or.read_string()?),
                                    (2, 2) => {
                                        insert_non_empty(&mut opt, "value", or.read_string()?)
                                    }
                                    _ => or.skip_field(owt)?,
                                }
                            }
                            if !opt.is_empty() {
                                options.push(Value::Object(opt));
                            }
                        }
                        _ => dr.skip_field(dwt)?,
                    }
                }
                if !nameservers.is_empty() {
                    dns_cfg.insert("nameservers".to_string(), Value::Array(nameservers));
                }
                if !searches.is_empty() {
                    dns_cfg.insert("searches".to_string(), Value::Array(searches));
                }
                if !options.is_empty() {
                    dns_cfg.insert("options".to_string(), Value::Array(options));
                }
                if !dns_cfg.is_empty() {
                    spec.insert("dnsConfig".to_string(), Value::Object(dns_cfg));
                }
            }
            (23, 2) => {
                let mut hr = PbReader::new(sr.read_bytes()?);
                let mut hm = Map::new();
                let mut hostnames = Vec::new();
                while !hr.is_eof() {
                    let (hf, hwt) = hr.read_tag()?;
                    match (hf, hwt) {
                        (1, 2) => insert_non_empty(&mut hm, "ip", hr.read_string()?),
                        (2, 2) => hostnames.push(Value::String(hr.read_string()?)),
                        _ => hr.skip_field(hwt)?,
                    }
                }
                if !hostnames.is_empty() {
                    hm.insert("hostnames".to_string(), Value::Array(hostnames));
                }
                if !hm.is_empty() {
                    host_aliases.push(Value::Object(hm));
                }
            }
            (24, 2) => insert_non_empty(&mut spec, "priorityClassName", sr.read_string()?),
            (25, 0) => {
                spec.insert("priority".to_string(), json!(sr.read_varint()? as i32));
            }
            (29, 2) => insert_non_empty(&mut spec, "runtimeClassName", sr.read_string()?),
            (32, 2) => {
                let (k, q) = read_map_string_quantity(sr.read_bytes()?)?;
                spec.entry("overhead".to_string())
                    .or_insert_with(|| Value::Object(Map::new()))
                    .as_object_mut()
                    .unwrap()
                    .insert(k, Value::String(q));
            }
            (33, 0) => {
                spec.insert(
                    "enableServiceLinks".to_string(),
                    Value::Bool(sr.read_varint()? != 0),
                );
            }
            (40, 2) => {
                let res = decode_resource_requirements(sr.read_bytes()?)?;
                if !res.as_object().is_none_or(Map::is_empty) {
                    spec.insert("resources".to_string(), res);
                }
            }
            _ => sr.skip_field(swt)?,
        }
    }
    if !volumes.is_empty() {
        spec.insert("volumes".to_string(), Value::Array(volumes));
    }
    if !init_containers.is_empty() {
        spec.insert("initContainers".to_string(), Value::Array(init_containers));
    }
    if !containers.is_empty() {
        spec.insert("containers".to_string(), Value::Array(containers));
    }
    if !ephemeral_containers.is_empty() {
        spec.insert(
            "ephemeralContainers".to_string(),
            Value::Array(ephemeral_containers),
        );
    }
    if !node_selector.is_empty() {
        spec.insert("nodeSelector".to_string(), Value::Object(node_selector));
    }
    if !pull_secrets.is_empty() {
        spec.insert("imagePullSecrets".to_string(), Value::Array(pull_secrets));
    }
    if !tolerations.is_empty() {
        spec.insert("tolerations".to_string(), Value::Array(tolerations));
    }
    if !host_aliases.is_empty() {
        spec.insert("hostAliases".to_string(), Value::Array(host_aliases));
    }
    Ok(Value::Object(spec))
}

fn decode_pod(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let spec = decode_pod_spec(r.read_bytes()?)?;
                if spec.as_object().is_some_and(|m| !m.is_empty()) {
                    root.insert("spec".to_string(), spec);
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut status, "phase", sr.read_string()?),
                        (2, 2) => {
                            let mut cr = PbReader::new(sr.read_bytes()?);
                            let mut cm = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => insert_non_empty(&mut cm, "type", cr.read_string()?),
                                    (2, 2) => {
                                        insert_non_empty(&mut cm, "status", cr.read_string()?)
                                    }
                                    (3, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            cm.insert(
                                                "lastProbeTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (4, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            cm.insert(
                                                "lastTransitionTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (5, 2) => {
                                        insert_non_empty(&mut cm, "reason", cr.read_string()?)
                                    }
                                    (6, 2) => {
                                        insert_non_empty(&mut cm, "message", cr.read_string()?)
                                    }
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            if !cm.is_empty() {
                                conditions.push(Value::Object(cm));
                            }
                        }
                        (3, 2) => insert_non_empty(&mut status, "message", sr.read_string()?),
                        (4, 2) => insert_non_empty(&mut status, "reason", sr.read_string()?),
                        (5, 2) => insert_non_empty(&mut status, "hostIP", sr.read_string()?),
                        (6, 2) => insert_non_empty(&mut status, "podIP", sr.read_string()?),
                        (7, 2) => {
                            if let Some(ts) = decode_time_rfc3339(sr.read_bytes()?)? {
                                status.insert("startTime".to_string(), Value::String(ts));
                            }
                        }
                        (9, 2) => insert_non_empty(&mut status, "qosClass", sr.read_string()?),
                        (11, 2) => {
                            insert_non_empty(&mut status, "nominatedNodeName", sr.read_string()?)
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_node(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut taints = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut spec, "podCIDR", sr.read_string()?),
                        (3, 2) => insert_non_empty(&mut spec, "providerID", sr.read_string()?),
                        (4, 0) => {
                            spec.insert(
                                "unschedulable".to_string(),
                                Value::Bool(sr.read_varint()? != 0),
                            );
                        }
                        (5, 2) => {
                            let mut tr = PbReader::new(sr.read_bytes()?);
                            let mut tm = Map::new();
                            while !tr.is_eof() {
                                let (tf, twt) = tr.read_tag()?;
                                match (tf, twt) {
                                    (1, 2) => insert_non_empty(&mut tm, "key", tr.read_string()?),
                                    (2, 2) => insert_non_empty(&mut tm, "value", tr.read_string()?),
                                    (3, 2) => {
                                        insert_non_empty(&mut tm, "effect", tr.read_string()?)
                                    }
                                    _ => tr.skip_field(twt)?,
                                }
                            }
                            if !tm.is_empty() {
                                taints.push(Value::Object(tm));
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !taints.is_empty() {
                    spec.insert("taints".to_string(), Value::Array(taints));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut capacity = Map::new();
                let mut allocatable = Map::new();
                let mut conditions = Vec::new();
                let mut addresses = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let (k, q) = read_map_string_quantity(sr.read_bytes()?)?;
                            if !k.is_empty() {
                                capacity.insert(k, Value::String(q));
                            }
                        }
                        (2, 2) => {
                            let (k, q) = read_map_string_quantity(sr.read_bytes()?)?;
                            if !k.is_empty() {
                                allocatable.insert(k, Value::String(q));
                            }
                        }
                        (3, 2) => insert_non_empty(&mut status, "phase", sr.read_string()?),
                        (4, 2) => {
                            let mut cr = PbReader::new(sr.read_bytes()?);
                            let mut cm = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => insert_non_empty(&mut cm, "type", cr.read_string()?),
                                    (2, 2) => {
                                        insert_non_empty(&mut cm, "status", cr.read_string()?)
                                    }
                                    (3, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            cm.insert(
                                                "lastHeartbeatTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (4, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            cm.insert(
                                                "lastTransitionTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (5, 2) => {
                                        insert_non_empty(&mut cm, "reason", cr.read_string()?)
                                    }
                                    (6, 2) => {
                                        insert_non_empty(&mut cm, "message", cr.read_string()?)
                                    }
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            if !cm.is_empty() {
                                conditions.push(Value::Object(cm));
                            }
                        }
                        (5, 2) => {
                            let mut ar = PbReader::new(sr.read_bytes()?);
                            let mut am = Map::new();
                            while !ar.is_eof() {
                                let (af, awt) = ar.read_tag()?;
                                match (af, awt) {
                                    (1, 2) => insert_non_empty(&mut am, "type", ar.read_string()?),
                                    (2, 2) => {
                                        insert_non_empty(&mut am, "address", ar.read_string()?)
                                    }
                                    _ => ar.skip_field(awt)?,
                                }
                            }
                            if !am.is_empty() {
                                addresses.push(Value::Object(am));
                            }
                        }
                        (7, 2) => {
                            let mut ir = PbReader::new(sr.read_bytes()?);
                            let mut info = Map::new();
                            while !ir.is_eof() {
                                let (ifld, iwt) = ir.read_tag()?;
                                match (ifld, iwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut info, "machineID", ir.read_string()?)
                                    }
                                    (2, 2) => {
                                        insert_non_empty(&mut info, "systemUUID", ir.read_string()?)
                                    }
                                    (3, 2) => {
                                        insert_non_empty(&mut info, "bootID", ir.read_string()?)
                                    }
                                    (4, 2) => insert_non_empty(
                                        &mut info,
                                        "kernelVersion",
                                        ir.read_string()?,
                                    ),
                                    (5, 2) => {
                                        insert_non_empty(&mut info, "osImage", ir.read_string()?)
                                    }
                                    (6, 2) => insert_non_empty(
                                        &mut info,
                                        "containerRuntimeVersion",
                                        ir.read_string()?,
                                    ),
                                    (7, 2) => insert_non_empty(
                                        &mut info,
                                        "kubeletVersion",
                                        ir.read_string()?,
                                    ),
                                    (8, 2) => insert_non_empty(
                                        &mut info,
                                        "kubeProxyVersion",
                                        ir.read_string()?,
                                    ),
                                    (9, 2) => insert_non_empty(
                                        &mut info,
                                        "operatingSystem",
                                        ir.read_string()?,
                                    ),
                                    (10, 2) => insert_non_empty(
                                        &mut info,
                                        "architecture",
                                        ir.read_string()?,
                                    ),
                                    _ => ir.skip_field(iwt)?,
                                }
                            }
                            if !info.is_empty() {
                                status.insert("nodeInfo".to_string(), Value::Object(info));
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !capacity.is_empty() {
                    status.insert("capacity".to_string(), Value::Object(capacity));
                }
                if !allocatable.is_empty() {
                    status.insert("allocatable".to_string(), Value::Object(allocatable));
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !addresses.is_empty() {
                    status.insert("addresses".to_string(), Value::Array(addresses));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_priority_class(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    let mut has_value = false;
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 0) => {
                let v = r.read_varint()? as i32 as i64;
                root.insert("value".to_string(), json!(v));
                has_value = true;
            }
            (3, 0) => {
                root.insert(
                    "globalDefault".to_string(),
                    Value::Bool(r.read_varint()? != 0),
                );
            }
            (4, 2) => insert_non_empty(root, "description", r.read_string()?),
            (5, 2) => insert_non_empty(root, "preemptionPolicy", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    if !has_value {
        root.insert("value".to_string(), json!(0));
    }
    Ok(())
}

fn decode_role(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    let mut rules = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut rr = PbReader::new(r.read_bytes()?);
                let mut verbs = Vec::new();
                let mut api_groups = Vec::new();
                let mut resources = Vec::new();
                let mut resource_names = Vec::new();
                let mut non_resource_urls = Vec::new();
                while !rr.is_eof() {
                    let (rf, rwt) = rr.read_tag()?;
                    match (rf, rwt) {
                        (1, 2) => verbs.push(Value::String(rr.read_string()?)),
                        (2, 2) => api_groups.push(Value::String(rr.read_string()?)),
                        (3, 2) => resources.push(Value::String(rr.read_string()?)),
                        (4, 2) => resource_names.push(Value::String(rr.read_string()?)),
                        (5, 2) => non_resource_urls.push(Value::String(rr.read_string()?)),
                        _ => rr.skip_field(rwt)?,
                    }
                }
                let mut rm = Map::new();
                if !verbs.is_empty() {
                    rm.insert("verbs".to_string(), Value::Array(verbs));
                }
                if !api_groups.is_empty() {
                    rm.insert("apiGroups".to_string(), Value::Array(api_groups));
                }
                if !resources.is_empty() {
                    rm.insert("resources".to_string(), Value::Array(resources));
                }
                if !resource_names.is_empty() {
                    rm.insert("resourceNames".to_string(), Value::Array(resource_names));
                }
                if !non_resource_urls.is_empty() {
                    rm.insert(
                        "nonResourceURLs".to_string(),
                        Value::Array(non_resource_urls),
                    );
                }
                if !rm.is_empty() {
                    rules.push(Value::Object(rm));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !rules.is_empty() {
        root.insert("rules".to_string(), Value::Array(rules));
    }
    Ok(())
}

fn decode_role_binding(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    let mut subjects = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut sm = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut sm, "kind", sr.read_string()?),
                        (2, 2) => insert_non_empty(&mut sm, "apiGroup", sr.read_string()?),
                        (3, 2) => insert_non_empty(&mut sm, "name", sr.read_string()?),
                        (4, 2) => insert_non_empty(&mut sm, "namespace", sr.read_string()?),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !sm.is_empty() {
                    subjects.push(Value::Object(sm));
                }
            }
            (3, 2) => {
                let mut rr = PbReader::new(r.read_bytes()?);
                let mut rm = Map::new();
                while !rr.is_eof() {
                    let (rf, rwt) = rr.read_tag()?;
                    match (rf, rwt) {
                        (1, 2) => insert_non_empty(&mut rm, "apiGroup", rr.read_string()?),
                        (2, 2) => insert_non_empty(&mut rm, "kind", rr.read_string()?),
                        (3, 2) => insert_non_empty(&mut rm, "name", rr.read_string()?),
                        _ => rr.skip_field(rwt)?,
                    }
                }
                if !rm.is_empty() {
                    root.insert("roleRef".to_string(), Value::Object(rm));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !subjects.is_empty() {
        root.insert("subjects".to_string(), Value::Array(subjects));
    }
    Ok(())
}

fn decode_delete_options(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    let mut dry_run = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 0) => {
                root.insert(
                    "gracePeriodSeconds".to_string(),
                    json!(r.read_varint()? as i64),
                );
            }
            (2, 2) => {
                let mut pr = PbReader::new(r.read_bytes()?);
                let mut pm = Map::new();
                while !pr.is_eof() {
                    let (pf, pwt) = pr.read_tag()?;
                    match (pf, pwt) {
                        (1, 2) => insert_non_empty(&mut pm, "uid", pr.read_string()?),
                        (2, 2) => insert_non_empty(&mut pm, "resourceVersion", pr.read_string()?),
                        _ => pr.skip_field(pwt)?,
                    }
                }
                if !pm.is_empty() {
                    root.insert("preconditions".to_string(), Value::Object(pm));
                }
            }
            (3, 0) => {
                root.insert(
                    "orphanDependents".to_string(),
                    Value::Bool(r.read_varint()? != 0),
                );
            }
            (4, 2) => insert_non_empty(root, "propagationPolicy", r.read_string()?),
            (5, 2) => {
                let d = r.read_string()?;
                if !d.is_empty() {
                    dry_run.push(Value::String(d));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !dry_run.is_empty() {
        root.insert("dryRun".to_string(), Value::Array(dry_run));
    }
    Ok(())
}

fn decode_status(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (2, 2) => insert_non_empty(root, "status", r.read_string()?),
            (3, 2) => insert_non_empty(root, "message", r.read_string()?),
            (4, 2) => insert_non_empty(root, "reason", r.read_string()?),
            (6, 0) => {
                let code = r.read_varint()? as i32;
                if code != 0 {
                    root.insert("code".to_string(), json!(code));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_eviction(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut opts = Map::new();
                decode_delete_options(r.read_bytes()?, &mut opts)?;
                if !opts.is_empty() {
                    root.insert("deleteOptions".to_string(), Value::Object(opts));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_token_request(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut audiences = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => audiences.push(Value::String(sr.read_string()?)),
                        (4, 0) => {
                            spec.insert(
                                "expirationSeconds".to_string(),
                                json!(sr.read_varint()? as i64),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !audiences.is_empty() {
                    spec.insert("audiences".to_string(), Value::Array(audiences));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_resource_attributes(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "namespace", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "verb", r.read_string()?),
            (3, 2) => insert_non_empty(&mut m, "group", r.read_string()?),
            (4, 2) => insert_non_empty(&mut m, "version", r.read_string()?),
            (5, 2) => insert_non_empty(&mut m, "resource", r.read_string()?),
            (6, 2) => insert_non_empty(&mut m, "subresource", r.read_string()?),
            (7, 2) => insert_non_empty(&mut m, "name", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_non_resource_attributes(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "path", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "verb", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_subject_access_review(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut groups = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let ra = decode_resource_attributes(sr.read_bytes()?)?;
                            spec.insert("resourceAttributes".to_string(), ra);
                        }
                        (2, 2) => {
                            let nra = decode_non_resource_attributes(sr.read_bytes()?)?;
                            spec.insert("nonResourceAttributes".to_string(), nra);
                        }
                        (3, 2) => insert_non_empty(&mut spec, "user", sr.read_string()?),
                        (4, 2) => groups.push(Value::String(sr.read_string()?)),
                        (6, 2) => insert_non_empty(&mut spec, "uid", sr.read_string()?),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !groups.is_empty() {
                    spec.insert("groups".to_string(), Value::Array(groups));
                }
                root.insert("spec".to_string(), Value::Object(spec));
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_self_subject_rules_review(
    raw: &[u8],
    root: &mut Map<String, Value>,
) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut spec, "namespace", sr.read_string()?),
                        _ => sr.skip_field(swt)?,
                    }
                }
                root.insert("spec".to_string(), Value::Object(spec));
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_token_review(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut audiences = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            spec.insert("token".to_string(), Value::String(sr.read_string()?));
                        }
                        (2, 2) => audiences.push(Value::String(sr.read_string()?)),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !audiences.is_empty() {
                    spec.insert("audiences".to_string(), Value::Array(audiences));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_lease(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut spec, "holderIdentity", sr.read_string()?),
                        (2, 0) => {
                            spec.insert(
                                "leaseDurationSeconds".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (3, 2) => {
                            if let Some(ts) = decode_micro_time_rfc3339(sr.read_bytes()?)? {
                                spec.insert("acquireTime".to_string(), Value::String(ts));
                            }
                        }
                        (4, 2) => {
                            if let Some(ts) = decode_micro_time_rfc3339(sr.read_bytes()?)? {
                                spec.insert("renewTime".to_string(), Value::String(ts));
                            }
                        }
                        (6, 2) => insert_non_empty(&mut spec, "strategy", sr.read_string()?),
                        (7, 2) => insert_non_empty(&mut spec, "preferredHolder", sr.read_string()?),
                        (5, 0) => {
                            spec.insert(
                                "leaseTransitions".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_event_source(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "component", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "host", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_event_series(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 0) => {
                let count = r.read_varint()? as i32;
                if count != 0 {
                    m.insert("count".to_string(), json!(count));
                }
            }
            (2, 2) => {
                if let Some(ts) = decode_micro_time_rfc3339(r.read_bytes()?)? {
                    m.insert("lastObservedTime".to_string(), Value::String(ts));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_event(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                root.insert(
                    "involvedObject".to_string(),
                    decode_object_ref(r.read_bytes()?)?,
                );
            }
            (3, 2) => insert_non_empty(root, "reason", r.read_string()?),
            (4, 2) => insert_non_empty(root, "message", r.read_string()?),
            (5, 2) => {
                let src = decode_event_source(r.read_bytes()?)?;
                if src.as_object().is_some_and(|m| !m.is_empty()) {
                    root.insert("source".to_string(), src);
                }
            }
            (6, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    root.insert("firstTimestamp".to_string(), Value::String(ts));
                }
            }
            (7, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    root.insert("lastTimestamp".to_string(), Value::String(ts));
                }
            }
            (8, 0) => {
                let count = r.read_varint()? as i32;
                if count != 0 {
                    root.insert("count".to_string(), json!(count));
                }
            }
            (9, 2) => insert_non_empty(root, "type", r.read_string()?),
            (10, 2) => {
                if let Some(ts) = decode_micro_time_rfc3339(r.read_bytes()?)? {
                    root.insert("eventTime".to_string(), Value::String(ts));
                }
            }
            (11, 2) => {
                let series = decode_event_series(r.read_bytes()?)?;
                if series.as_object().is_some_and(|m| !m.is_empty()) {
                    root.insert("series".to_string(), series);
                }
            }
            (12, 2) => insert_non_empty(root, "action", r.read_string()?),
            (13, 2) => {
                root.insert("related".to_string(), decode_object_ref(r.read_bytes()?)?);
            }
            (14, 2) => insert_non_empty(root, "reportingComponent", r.read_string()?),
            (15, 2) => insert_non_empty(root, "reportingInstance", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_events_v1_event(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                if let Some(ts) = decode_micro_time_rfc3339(r.read_bytes()?)? {
                    root.insert("eventTime".to_string(), Value::String(ts));
                }
            }
            (3, 2) => {
                let series = decode_event_series(r.read_bytes()?)?;
                if series.as_object().is_some_and(|m| !m.is_empty()) {
                    root.insert("series".to_string(), series);
                }
            }
            (4, 2) => insert_non_empty(root, "reportingController", r.read_string()?),
            (5, 2) => insert_non_empty(root, "reportingInstance", r.read_string()?),
            (6, 2) => insert_non_empty(root, "action", r.read_string()?),
            (7, 2) => insert_non_empty(root, "reason", r.read_string()?),
            (8, 2) => {
                root.insert("regarding".to_string(), decode_object_ref(r.read_bytes()?)?);
            }
            (9, 2) => {
                root.insert("related".to_string(), decode_object_ref(r.read_bytes()?)?);
            }
            (10, 2) => insert_non_empty(root, "note", r.read_string()?),
            (11, 2) => insert_non_empty(root, "type", r.read_string()?),
            (12, 2) => {
                let src = decode_event_source(r.read_bytes()?)?;
                if src.as_object().is_some_and(|m| !m.is_empty()) {
                    root.insert("deprecatedSource".to_string(), src);
                }
            }
            (13, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    root.insert("deprecatedFirstTimestamp".to_string(), Value::String(ts));
                }
            }
            (14, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    root.insert("deprecatedLastTimestamp".to_string(), Value::String(ts));
                }
            }
            (15, 0) => {
                let count = r.read_varint()? as i32;
                if count != 0 {
                    root.insert("deprecatedCount".to_string(), json!(count));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_limit_range_item(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    let mut max_map = Map::new();
    let mut min_map = Map::new();
    let mut default_map = Map::new();
    let mut default_req_map = Map::new();
    let mut max_ratio_map = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "type", r.read_string()?),
            (2, 2) => {
                let (k, q) = read_map_string_quantity(r.read_bytes()?)?;
                max_map.insert(k, Value::String(q));
            }
            (3, 2) => {
                let (k, q) = read_map_string_quantity(r.read_bytes()?)?;
                min_map.insert(k, Value::String(q));
            }
            (4, 2) => {
                let (k, q) = read_map_string_quantity(r.read_bytes()?)?;
                default_map.insert(k, Value::String(q));
            }
            (5, 2) => {
                let (k, q) = read_map_string_quantity(r.read_bytes()?)?;
                default_req_map.insert(k, Value::String(q));
            }
            (6, 2) => {
                let (k, q) = read_map_string_quantity(r.read_bytes()?)?;
                max_ratio_map.insert(k, Value::String(q));
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !max_map.is_empty() {
        m.insert("max".to_string(), Value::Object(max_map));
    }
    if !min_map.is_empty() {
        m.insert("min".to_string(), Value::Object(min_map));
    }
    if !default_map.is_empty() {
        m.insert("default".to_string(), Value::Object(default_map));
    }
    if !default_req_map.is_empty() {
        m.insert("defaultRequest".to_string(), Value::Object(default_req_map));
    }
    if !max_ratio_map.is_empty() {
        m.insert(
            "maxLimitRequestRatio".to_string(),
            Value::Object(max_ratio_map),
        );
    }
    Ok(Value::Object(m))
}

fn decode_limit_range(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut limits = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => limits.push(decode_limit_range_item(sr.read_bytes()?)?),
                        _ => sr.skip_field(swt)?,
                    }
                }
                let mut spec = Map::new();
                spec.insert("limits".to_string(), Value::Array(limits));
                root.insert("spec".to_string(), Value::Object(spec));
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_admission_rule(buf: &[u8]) -> Result<Map<String, Value>, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    let mut api_groups = Vec::new();
    let mut api_versions = Vec::new();
    let mut resources = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => api_groups.push(Value::String(r.read_string()?)),
            (2, 2) => api_versions.push(Value::String(r.read_string()?)),
            (3, 2) => resources.push(Value::String(r.read_string()?)),
            (4, 2) => insert_non_empty(&mut m, "scope", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    if !api_groups.is_empty() {
        m.insert("apiGroups".to_string(), Value::Array(api_groups));
    }
    if !api_versions.is_empty() {
        m.insert("apiVersions".to_string(), Value::Array(api_versions));
    }
    if !resources.is_empty() {
        m.insert("resources".to_string(), Value::Array(resources));
    }
    Ok(m)
}

fn decode_rule_with_operations(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    let mut ops = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => ops.push(Value::String(r.read_string()?)),
            (2, 2) => {
                for (k, v) in decode_admission_rule(r.read_bytes()?)? {
                    m.insert(k, v);
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !ops.is_empty() {
        m.insert("operations".to_string(), Value::Array(ops));
    }
    Ok(Value::Object(m))
}

fn decode_named_rule_with_operations(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    let mut resource_names = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => resource_names.push(Value::String(r.read_string()?)),
            (2, 2) => {
                if let Value::Object(rwo) = decode_rule_with_operations(r.read_bytes()?)? {
                    for (k, v) in rwo {
                        m.insert(k, v);
                    }
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !resource_names.is_empty() {
        m.insert("resourceNames".to_string(), Value::Array(resource_names));
    }
    Ok(Value::Object(m))
}

fn decode_match_resources(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    let mut resource_rules = Vec::new();
    let mut exclude_rules = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                let sel = decode_label_selector(r.read_bytes()?)?;
                if sel.as_object().is_some_and(|o| !o.is_empty()) {
                    m.insert("namespaceSelector".to_string(), sel);
                }
            }
            (2, 2) => {
                let sel = decode_label_selector(r.read_bytes()?)?;
                if sel.as_object().is_some_and(|o| !o.is_empty()) {
                    m.insert("objectSelector".to_string(), sel);
                }
            }
            (3, 2) => resource_rules.push(decode_named_rule_with_operations(r.read_bytes()?)?),
            (4, 2) => exclude_rules.push(decode_named_rule_with_operations(r.read_bytes()?)?),
            (5, 2) => insert_non_empty(&mut m, "matchPolicy", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    if !resource_rules.is_empty() {
        m.insert("resourceRules".to_string(), Value::Array(resource_rules));
    }
    if !exclude_rules.is_empty() {
        m.insert(
            "excludeResourceRules".to_string(),
            Value::Array(exclude_rules),
        );
    }
    Ok(Value::Object(m))
}

fn decode_mutating_admission_policy(
    raw: &[u8],
    root: &mut Map<String, Value>,
) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut mutations = Vec::new();
                let mut variables = Vec::new();
                let mut match_conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let mut pr = PbReader::new(sr.read_bytes()?);
                            let mut pk = Map::new();
                            while !pr.is_eof() {
                                let (pf, pwt) = pr.read_tag()?;
                                match (pf, pwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut pk, "apiVersion", pr.read_string()?)
                                    }
                                    (2, 2) => insert_non_empty(&mut pk, "kind", pr.read_string()?),
                                    _ => pr.skip_field(pwt)?,
                                }
                            }
                            if !pk.is_empty() {
                                spec.insert("paramKind".to_string(), Value::Object(pk));
                            }
                        }
                        (2, 2) => {
                            let mc = decode_match_resources(sr.read_bytes()?)?;
                            if mc.as_object().is_some_and(|o| !o.is_empty()) {
                                spec.insert("matchConstraints".to_string(), mc);
                            }
                        }
                        (3, 2) => {
                            let mut vr = PbReader::new(sr.read_bytes()?);
                            let mut vm = Map::new();
                            while !vr.is_eof() {
                                let (vf, vwt) = vr.read_tag()?;
                                match (vf, vwt) {
                                    (1, 2) => insert_non_empty(&mut vm, "name", vr.read_string()?),
                                    (2, 2) => {
                                        insert_non_empty(&mut vm, "expression", vr.read_string()?)
                                    }
                                    _ => vr.skip_field(vwt)?,
                                }
                            }
                            if !vm.is_empty() {
                                variables.push(Value::Object(vm));
                            }
                        }
                        (4, 2) => {
                            let mut mr = PbReader::new(sr.read_bytes()?);
                            let mut mm = Map::new();
                            while !mr.is_eof() {
                                let (mf, mwt) = mr.read_tag()?;
                                match (mf, mwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut mm, "patchType", mr.read_string()?)
                                    }
                                    (2, 2) => {
                                        let mut ar = PbReader::new(mr.read_bytes()?);
                                        let mut am = Map::new();
                                        while !ar.is_eof() {
                                            let (af, awt) = ar.read_tag()?;
                                            if af == 1 && awt == 2 {
                                                insert_non_empty(
                                                    &mut am,
                                                    "expression",
                                                    ar.read_string()?,
                                                );
                                            } else {
                                                ar.skip_field(awt)?;
                                            }
                                        }
                                        if !am.is_empty() {
                                            mm.insert(
                                                "applyConfiguration".to_string(),
                                                Value::Object(am),
                                            );
                                        }
                                    }
                                    (3, 2) => {
                                        let mut jr = PbReader::new(mr.read_bytes()?);
                                        let mut jm = Map::new();
                                        while !jr.is_eof() {
                                            let (jf, jwt) = jr.read_tag()?;
                                            if jf == 1 && jwt == 2 {
                                                insert_non_empty(
                                                    &mut jm,
                                                    "expression",
                                                    jr.read_string()?,
                                                );
                                            } else {
                                                jr.skip_field(jwt)?;
                                            }
                                        }
                                        if !jm.is_empty() {
                                            mm.insert("jsonPatch".to_string(), Value::Object(jm));
                                        }
                                    }
                                    _ => mr.skip_field(mwt)?,
                                }
                            }
                            if !mm.is_empty() {
                                mutations.push(Value::Object(mm));
                            }
                        }
                        (5, 2) => insert_non_empty(&mut spec, "failurePolicy", sr.read_string()?),
                        (6, 2) => {
                            let mut cr = PbReader::new(sr.read_bytes()?);
                            let mut cm = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => insert_non_empty(&mut cm, "name", cr.read_string()?),
                                    (2, 2) => {
                                        insert_non_empty(&mut cm, "expression", cr.read_string()?)
                                    }
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            if !cm.is_empty() {
                                match_conditions.push(Value::Object(cm));
                            }
                        }
                        (7, 2) => {
                            insert_non_empty(&mut spec, "reinvocationPolicy", sr.read_string()?)
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !variables.is_empty() {
                    spec.insert("variables".to_string(), Value::Array(variables));
                }
                if !mutations.is_empty() {
                    spec.insert("mutations".to_string(), Value::Array(mutations));
                }
                if !match_conditions.is_empty() {
                    spec.insert(
                        "matchConditions".to_string(),
                        Value::Array(match_conditions),
                    );
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_mutating_admission_policy_binding(
    raw: &[u8],
    root: &mut Map<String, Value>,
) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut spec, "policyName", sr.read_string()?),
                        (3, 2) => {
                            let mr = decode_match_resources(sr.read_bytes()?)?;
                            if mr.as_object().is_some_and(|o| !o.is_empty()) {
                                spec.insert("matchResources".to_string(), mr);
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_success_policy_rule(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "succeededIndexes", r.read_string()?),
            (2, 0) => {
                m.insert("succeededCount".to_string(), json!(r.read_varint()? as i32));
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_success_policy(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut rules = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                let rule = decode_success_policy_rule(r.read_bytes()?)?;
                if rule.as_object().is_some_and(|o| !o.is_empty()) {
                    rules.push(rule);
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    let mut m = Map::new();
    if !rules.is_empty() {
        m.insert("rules".to_string(), Value::Array(rules));
    }
    Ok(Value::Object(m))
}

fn decode_job_condition(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "type", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "status", r.read_string()?),
            (3, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    m.insert("lastProbeTime".to_string(), Value::String(ts));
                }
            }
            (4, 2) => {
                if let Some(ts) = decode_time_rfc3339(r.read_bytes()?)? {
                    m.insert("lastTransitionTime".to_string(), Value::String(ts));
                }
            }
            (5, 2) => insert_non_empty(&mut m, "reason", r.read_string()?),
            (6, 2) => insert_non_empty(&mut m, "message", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_pod_failure_policy(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut rules = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                let mut rr = PbReader::new(r.read_bytes()?);
                let mut rule = Map::new();
                let mut on_pod_conditions = Vec::new();
                while !rr.is_eof() {
                    let (rf, rwt) = rr.read_tag()?;
                    match (rf, rwt) {
                        (1, 2) => insert_non_empty(&mut rule, "action", rr.read_string()?),
                        (2, 2) => {
                            let mut er = PbReader::new(rr.read_bytes()?);
                            let mut oec = Map::new();
                            let mut values = Vec::new();
                            while !er.is_eof() {
                                let (ef, ewt) = er.read_tag()?;
                                match (ef, ewt) {
                                    (1, 2) => insert_non_empty(
                                        &mut oec,
                                        "containerName",
                                        er.read_string()?,
                                    ),
                                    (2, 2) => {
                                        insert_non_empty(&mut oec, "operator", er.read_string()?)
                                    }
                                    (3, 0) => values.push(json!(er.read_varint()? as i32)),
                                    (3, 2) => {
                                        let mut pr = PbReader::new(er.read_bytes()?);
                                        while !pr.is_eof() {
                                            values.push(json!(pr.read_varint()? as i32));
                                        }
                                    }
                                    _ => er.skip_field(ewt)?,
                                }
                            }
                            if !values.is_empty() {
                                oec.insert("values".to_string(), Value::Array(values));
                            }
                            if !oec.is_empty() {
                                rule.insert("onExitCodes".to_string(), Value::Object(oec));
                            }
                        }
                        (3, 2) => {
                            let mut cr = PbReader::new(rr.read_bytes()?);
                            let mut pat = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => insert_non_empty(&mut pat, "type", cr.read_string()?),
                                    (2, 2) => {
                                        insert_non_empty(&mut pat, "status", cr.read_string()?)
                                    }
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            if !pat.is_empty() {
                                on_pod_conditions.push(Value::Object(pat));
                            }
                        }
                        _ => rr.skip_field(rwt)?,
                    }
                }
                if !on_pod_conditions.is_empty() {
                    rule.insert(
                        "onPodConditions".to_string(),
                        Value::Array(on_pod_conditions),
                    );
                }
                if !rule.is_empty() {
                    rules.push(Value::Object(rule));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    let mut out = Map::new();
    if !rules.is_empty() {
        out.insert("rules".to_string(), Value::Array(rules));
    }
    Ok(Value::Object(out))
}

fn decode_job(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            spec.insert("parallelism".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (2, 0) => {
                            spec.insert("completions".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (3, 0) => {
                            spec.insert(
                                "activeDeadlineSeconds".to_string(),
                                json!(sr.read_varint()? as i64),
                            );
                        }
                        (4, 2) => {
                            let sel = decode_label_selector(sr.read_bytes()?)?;
                            if sel.as_object().is_some_and(|o| !o.is_empty()) {
                                spec.insert("selector".to_string(), sel);
                            }
                        }
                        (5, 0) => {
                            spec.insert(
                                "manualSelector".to_string(),
                                Value::Bool(sr.read_varint()? != 0),
                            );
                        }
                        (6, 2) => {
                            spec.insert(
                                "template".to_string(),
                                decode_pod_template_spec(sr.read_bytes()?)?,
                            );
                        }
                        (7, 0) => {
                            spec.insert(
                                "backoffLimit".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (8, 0) => {
                            spec.insert(
                                "ttlSecondsAfterFinished".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (9, 2) => insert_non_empty(&mut spec, "completionMode", sr.read_string()?),
                        (10, 0) => {
                            spec.insert("suspend".to_string(), Value::Bool(sr.read_varint()? != 0));
                        }
                        (11, 2) => {
                            let pfp = decode_pod_failure_policy(sr.read_bytes()?)?;
                            if pfp.as_object().is_some_and(|o| !o.is_empty()) {
                                spec.insert("podFailurePolicy".to_string(), pfp);
                            }
                        }
                        (12, 0) => {
                            spec.insert(
                                "backoffLimitPerIndex".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (13, 0) => {
                            spec.insert(
                                "maxFailedIndexes".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (14, 2) => {
                            insert_non_empty(&mut spec, "podReplacementPolicy", sr.read_string()?)
                        }
                        (15, 2) => insert_non_empty(&mut spec, "managedBy", sr.read_string()?),
                        (16, 2) => {
                            let sp = decode_success_policy(sr.read_bytes()?)?;
                            if sp.as_object().is_some_and(|o| !o.is_empty()) {
                                spec.insert("successPolicy".to_string(), sp);
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => conditions.push(decode_job_condition(sr.read_bytes()?)?),
                        (2, 2) => {
                            if let Some(ts) = decode_time_rfc3339(sr.read_bytes()?)? {
                                status.insert("startTime".to_string(), Value::String(ts));
                            }
                        }
                        (3, 2) => {
                            if let Some(ts) = decode_time_rfc3339(sr.read_bytes()?)? {
                                status.insert("completionTime".to_string(), Value::String(ts));
                            }
                        }
                        (4, 0) => {
                            status.insert("active".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (5, 0) => {
                            status.insert("succeeded".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (6, 0) => {
                            status.insert("failed".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (7, 2) => {
                            insert_non_empty(&mut status, "completedIndexes", sr.read_string()?)
                        }
                        (9, 0) => {
                            status.insert("ready".to_string(), json!(sr.read_varint()? as i32));
                        }
                        (10, 2) => {
                            insert_non_empty(&mut status, "failedIndexes", sr.read_string()?)
                        }
                        (11, 0) => {
                            status
                                .insert("terminating".to_string(), json!(sr.read_varint()? as i32));
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_match_condition(buf: &[u8]) -> Result<Value, String> {
    let mut r = PbReader::new(buf);
    let mut m = Map::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => insert_non_empty(&mut m, "name", r.read_string()?),
            (2, 2) => insert_non_empty(&mut m, "expression", r.read_string()?),
            _ => r.skip_field(wt)?,
        }
    }
    Ok(Value::Object(m))
}

fn decode_webhook_client_config(buf: &[u8]) -> Result<Value, String> {
    let mut cr = PbReader::new(buf);
    let mut cc = Map::new();
    while !cr.is_eof() {
        let (cf, cwt) = cr.read_tag()?;
        match (cf, cwt) {
            (1, 2) => {
                let mut svr = PbReader::new(cr.read_bytes()?);
                let mut svm = Map::new();
                while !svr.is_eof() {
                    let (svf, svwt) = svr.read_tag()?;
                    match (svf, svwt) {
                        (1, 2) => insert_non_empty(&mut svm, "namespace", svr.read_string()?),
                        (2, 2) => insert_non_empty(&mut svm, "name", svr.read_string()?),
                        (3, 2) => insert_non_empty(&mut svm, "path", svr.read_string()?),
                        (4, 0) => {
                            svm.insert("port".to_string(), json!(svr.read_varint()? as i32));
                        }
                        _ => svr.skip_field(svwt)?,
                    }
                }
                if !svm.is_empty() {
                    cc.insert("service".to_string(), Value::Object(svm));
                }
            }
            (2, 2) => {
                let ca = cr.read_bytes()?;
                if !ca.is_empty() {
                    cc.insert("caBundle".to_string(), Value::String(BASE64_STD.encode(ca)));
                }
            }
            (3, 2) => insert_non_empty(&mut cc, "url", cr.read_string()?),
            _ => cr.skip_field(cwt)?,
        }
    }
    Ok(Value::Object(cc))
}

fn decode_webhook_configuration(
    raw: &[u8],
    root: &mut Map<String, Value>,
    is_mutating: bool,
) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    let mut webhooks = Vec::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut wr = PbReader::new(r.read_bytes()?);
                let mut wm = Map::new();
                let mut rules = Vec::new();
                let mut review_versions = Vec::new();
                let mut match_conditions = Vec::new();
                while !wr.is_eof() {
                    let (wf, wwt) = wr.read_tag()?;
                    match (wf, wwt) {
                        (1, 2) => insert_non_empty(&mut wm, "name", wr.read_string()?),
                        (2, 2) => {
                            let cc = decode_webhook_client_config(wr.read_bytes()?)?;
                            if cc.as_object().is_some_and(|o| !o.is_empty()) {
                                wm.insert("clientConfig".to_string(), cc);
                            }
                        }
                        (3, 2) => rules.push(decode_rule_with_operations(wr.read_bytes()?)?),
                        (4, 2) => insert_non_empty(&mut wm, "failurePolicy", wr.read_string()?),
                        (5, 2) => {
                            let sel = decode_label_selector(wr.read_bytes()?)?;
                            if sel.as_object().is_some_and(|o| !o.is_empty()) {
                                wm.insert("namespaceSelector".to_string(), sel);
                            }
                        }
                        (6, 2) => insert_non_empty(&mut wm, "sideEffects", wr.read_string()?),
                        (7, 0) => {
                            wm.insert(
                                "timeoutSeconds".to_string(),
                                json!(wr.read_varint()? as i32),
                            );
                        }
                        (8, 2) => review_versions.push(Value::String(wr.read_string()?)),
                        (9, 2) => insert_non_empty(&mut wm, "matchPolicy", wr.read_string()?),
                        (10, 2) if is_mutating => {
                            insert_non_empty(&mut wm, "reinvocationPolicy", wr.read_string()?)
                        }
                        (10, 2) if !is_mutating => {
                            let sel = decode_label_selector(wr.read_bytes()?)?;
                            if sel.as_object().is_some_and(|o| !o.is_empty()) {
                                wm.insert("objectSelector".to_string(), sel);
                            }
                        }
                        (11, 2) if is_mutating => {
                            let sel = decode_label_selector(wr.read_bytes()?)?;
                            if sel.as_object().is_some_and(|o| !o.is_empty()) {
                                wm.insert("objectSelector".to_string(), sel);
                            }
                        }
                        (11, 2) if !is_mutating => {
                            let mc = decode_match_condition(wr.read_bytes()?)?;
                            if mc.as_object().is_some_and(|o| !o.is_empty()) {
                                match_conditions.push(mc);
                            }
                        }
                        (12, 2) if is_mutating => {
                            let mc = decode_match_condition(wr.read_bytes()?)?;
                            if mc.as_object().is_some_and(|o| !o.is_empty()) {
                                match_conditions.push(mc);
                            }
                        }
                        _ => wr.skip_field(wwt)?,
                    }
                }
                if !rules.is_empty() {
                    wm.insert("rules".to_string(), Value::Array(rules));
                }
                if !review_versions.is_empty() {
                    wm.insert(
                        "admissionReviewVersions".to_string(),
                        Value::Array(review_versions),
                    );
                }
                if !match_conditions.is_empty() {
                    wm.insert(
                        "matchConditions".to_string(),
                        Value::Array(match_conditions),
                    );
                }
                if !wm.is_empty() {
                    webhooks.push(Value::Object(wm));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    if !webhooks.is_empty() {
        root.insert("webhooks".to_string(), Value::Array(webhooks));
    }
    Ok(())
}

fn decode_priority_level_configuration(
    raw: &[u8],
    root: &mut Map<String, Value>,
) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut spec, "type", sr.read_string()?),
                        (2, 2) => {
                            let mut lr = PbReader::new(sr.read_bytes()?);
                            let mut limited = Map::new();
                            while !lr.is_eof() {
                                let (lf, lwt) = lr.read_tag()?;
                                match (lf, lwt) {
                                    (1, 0) => {
                                        limited.insert(
                                            "nominalConcurrencyShares".to_string(),
                                            json!(lr.read_varint()? as i32),
                                        );
                                    }
                                    (2, 2) => {
                                        let mut rr = PbReader::new(lr.read_bytes()?);
                                        let mut lresp = Map::new();
                                        while !rr.is_eof() {
                                            let (rf, rwt) = rr.read_tag()?;
                                            match (rf, rwt) {
                                                (1, 2) => insert_non_empty(
                                                    &mut lresp,
                                                    "type",
                                                    rr.read_string()?,
                                                ),
                                                (2, 2) => {
                                                    let mut qr = PbReader::new(rr.read_bytes()?);
                                                    let mut queuing = Map::new();
                                                    while !qr.is_eof() {
                                                        let (qf, qwt) = qr.read_tag()?;
                                                        match (qf, qwt) {
                                                            (1, 0) => {
                                                                queuing.insert(
                                                                    "queues".to_string(),
                                                                    json!(qr.read_varint()? as i32),
                                                                );
                                                            }
                                                            (2, 0) => {
                                                                queuing.insert(
                                                                    "handSize".to_string(),
                                                                    json!(qr.read_varint()? as i32),
                                                                );
                                                            }
                                                            (3, 0) => {
                                                                queuing.insert(
                                                                    "queueLengthLimit".to_string(),
                                                                    json!(qr.read_varint()? as i32),
                                                                );
                                                            }
                                                            _ => qr.skip_field(qwt)?,
                                                        }
                                                    }
                                                    if !queuing.is_empty() {
                                                        lresp.insert(
                                                            "queuing".to_string(),
                                                            Value::Object(queuing),
                                                        );
                                                    }
                                                }
                                                _ => rr.skip_field(rwt)?,
                                            }
                                        }
                                        if !lresp.is_empty() {
                                            limited.insert(
                                                "limitResponse".to_string(),
                                                Value::Object(lresp),
                                            );
                                        }
                                    }
                                    (3, 0) => {
                                        limited.insert(
                                            "lendablePercent".to_string(),
                                            json!(lr.read_varint()? as i32),
                                        );
                                    }
                                    (4, 0) => {
                                        limited.insert(
                                            "borrowingLimitPercent".to_string(),
                                            json!(lr.read_varint()? as i32),
                                        );
                                    }
                                    (5, 0) => {
                                        limited.insert(
                                            "nominalConcurrencyShares".to_string(),
                                            json!(lr.read_varint()? as i32),
                                        );
                                    }
                                    _ => lr.skip_field(lwt)?,
                                }
                            }
                            if !limited.is_empty() {
                                spec.insert("limited".to_string(), Value::Object(limited));
                            }
                        }
                        (3, 2) => {
                            let mut er = PbReader::new(sr.read_bytes()?);
                            let mut exempt = Map::new();
                            while !er.is_eof() {
                                let (ef, ewt) = er.read_tag()?;
                                match (ef, ewt) {
                                    (1, 0) => {
                                        exempt.insert(
                                            "nominalConcurrencyShares".to_string(),
                                            json!(er.read_varint()? as i32),
                                        );
                                    }
                                    (2, 0) => {
                                        exempt.insert(
                                            "lendablePercent".to_string(),
                                            json!(er.read_varint()? as i32),
                                        );
                                    }
                                    _ => er.skip_field(ewt)?,
                                }
                            }
                            spec.insert("exempt".to_string(), Value::Object(exempt));
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    if sf == 1 && swt == 2 {
                        conditions.push(decode_workload_condition(sr.read_bytes()?)?);
                    } else {
                        sr.skip_field(swt)?;
                    }
                }
                if !conditions.is_empty() {
                    root.insert("status".to_string(), json!({ "conditions": conditions }));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_flow_schema(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut rules = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let mut pr = PbReader::new(sr.read_bytes()?);
                            let mut name = String::new();
                            while !pr.is_eof() {
                                let (pf, pwt) = pr.read_tag()?;
                                if pf == 1 && pwt == 2 {
                                    name = pr.read_string()?;
                                } else {
                                    pr.skip_field(pwt)?;
                                }
                            }
                            if !name.is_empty() {
                                spec.insert(
                                    "priorityLevelConfiguration".to_string(),
                                    json!({ "name": name }),
                                );
                            }
                        }
                        (2, 0) => {
                            spec.insert(
                                "matchingPrecedence".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (3, 2) => {
                            let mut dr = PbReader::new(sr.read_bytes()?);
                            let mut ty = String::new();
                            while !dr.is_eof() {
                                let (df, dwt) = dr.read_tag()?;
                                if df == 1 && dwt == 2 {
                                    ty = dr.read_string()?;
                                } else {
                                    dr.skip_field(dwt)?;
                                }
                            }
                            if !ty.is_empty() {
                                spec.insert(
                                    "distinguisherMethod".to_string(),
                                    json!({ "type": ty }),
                                );
                            }
                        }
                        (4, 2) => {
                            let mut rr = PbReader::new(sr.read_bytes()?);
                            let mut rule = Map::new();
                            let mut subjects = Vec::new();
                            let mut res_rules = Vec::new();
                            let mut non_res_rules = Vec::new();
                            while !rr.is_eof() {
                                let (rf, rwt) = rr.read_tag()?;
                                match (rf, rwt) {
                                    (1, 2) => {
                                        let mut subr = PbReader::new(rr.read_bytes()?);
                                        let mut sub = Map::new();
                                        while !subr.is_eof() {
                                            let (subf, subwt) = subr.read_tag()?;
                                            match (subf, subwt) {
                                                (1, 2) => insert_non_empty(
                                                    &mut sub,
                                                    "kind",
                                                    subr.read_string()?,
                                                ),
                                                (2, 2) => {
                                                    let n = decode_local_object_ref(
                                                        subr.read_bytes()?,
                                                    )?;
                                                    if !n.is_empty() {
                                                        sub.insert(
                                                            "user".to_string(),
                                                            json!({ "name": n }),
                                                        );
                                                    }
                                                }
                                                (3, 2) => {
                                                    let n = decode_local_object_ref(
                                                        subr.read_bytes()?,
                                                    )?;
                                                    if !n.is_empty() {
                                                        sub.insert(
                                                            "group".to_string(),
                                                            json!({ "name": n }),
                                                        );
                                                    }
                                                }
                                                (4, 2) => {
                                                    let mut sar = PbReader::new(subr.read_bytes()?);
                                                    let mut sa = Map::new();
                                                    while !sar.is_eof() {
                                                        let (saf, sawt) = sar.read_tag()?;
                                                        match (saf, sawt) {
                                                            (1, 2) => insert_non_empty(
                                                                &mut sa,
                                                                "namespace",
                                                                sar.read_string()?,
                                                            ),
                                                            (2, 2) => insert_non_empty(
                                                                &mut sa,
                                                                "name",
                                                                sar.read_string()?,
                                                            ),
                                                            _ => sar.skip_field(sawt)?,
                                                        }
                                                    }
                                                    if !sa.is_empty() {
                                                        sub.insert(
                                                            "serviceAccount".to_string(),
                                                            Value::Object(sa),
                                                        );
                                                    }
                                                }
                                                _ => subr.skip_field(subwt)?,
                                            }
                                        }
                                        subjects.push(Value::Object(sub));
                                    }
                                    (2, 2) => {
                                        let mut rpr = PbReader::new(rr.read_bytes()?);
                                        let mut verbs = Vec::new();
                                        let mut api_groups = Vec::new();
                                        let mut resources = Vec::new();
                                        let mut namespaces = Vec::new();
                                        let mut cluster_scope = false;
                                        while !rpr.is_eof() {
                                            let (rpf, rpwt) = rpr.read_tag()?;
                                            match (rpf, rpwt) {
                                                (1, 2) => {
                                                    verbs.push(Value::String(rpr.read_string()?))
                                                }
                                                (2, 2) => api_groups
                                                    .push(Value::String(rpr.read_string()?)),
                                                (3, 2) => resources
                                                    .push(Value::String(rpr.read_string()?)),
                                                (4, 0) => cluster_scope = rpr.read_varint()? != 0,
                                                (5, 2) => namespaces
                                                    .push(Value::String(rpr.read_string()?)),
                                                _ => rpr.skip_field(rpwt)?,
                                            }
                                        }
                                        let mut rpo = Map::new();
                                        if !verbs.is_empty() {
                                            rpo.insert("verbs".to_string(), Value::Array(verbs));
                                        }
                                        if !api_groups.is_empty() {
                                            rpo.insert(
                                                "apiGroups".to_string(),
                                                Value::Array(api_groups),
                                            );
                                        }
                                        if !resources.is_empty() {
                                            rpo.insert(
                                                "resources".to_string(),
                                                Value::Array(resources),
                                            );
                                        }
                                        if cluster_scope {
                                            rpo.insert(
                                                "clusterScope".to_string(),
                                                Value::Bool(true),
                                            );
                                        }
                                        if !namespaces.is_empty() {
                                            rpo.insert(
                                                "namespaces".to_string(),
                                                Value::Array(namespaces),
                                            );
                                        }
                                        res_rules.push(Value::Object(rpo));
                                    }
                                    (3, 2) => {
                                        let mut nrpr = PbReader::new(rr.read_bytes()?);
                                        let mut verbs = Vec::new();
                                        let mut urls = Vec::new();
                                        while !nrpr.is_eof() {
                                            let (nf, nwt) = nrpr.read_tag()?;
                                            match (nf, nwt) {
                                                (1, 2) => {
                                                    verbs.push(Value::String(nrpr.read_string()?))
                                                }
                                                (2, 2) => {
                                                    urls.push(Value::String(nrpr.read_string()?))
                                                }
                                                _ => nrpr.skip_field(nwt)?,
                                            }
                                        }
                                        let mut nrpo = Map::new();
                                        if !verbs.is_empty() {
                                            nrpo.insert("verbs".to_string(), Value::Array(verbs));
                                        }
                                        if !urls.is_empty() {
                                            nrpo.insert(
                                                "nonResourceURLs".to_string(),
                                                Value::Array(urls),
                                            );
                                        }
                                        non_res_rules.push(Value::Object(nrpo));
                                    }
                                    _ => rr.skip_field(rwt)?,
                                }
                            }
                            if !subjects.is_empty() {
                                rule.insert("subjects".to_string(), Value::Array(subjects));
                            }
                            if !res_rules.is_empty() {
                                rule.insert("resourceRules".to_string(), Value::Array(res_rules));
                            }
                            if !non_res_rules.is_empty() {
                                rule.insert(
                                    "nonResourceRules".to_string(),
                                    Value::Array(non_res_rules),
                                );
                            }
                            rules.push(Value::Object(rule));
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !rules.is_empty() {
                    spec.insert("rules".to_string(), Value::Array(rules));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    if sf == 1 && swt == 2 {
                        conditions.push(decode_workload_condition(sr.read_bytes()?)?);
                    } else {
                        sr.skip_field(swt)?;
                    }
                }
                if !conditions.is_empty() {
                    root.insert("status".to_string(), json!({ "conditions": conditions }));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_validating_admission_policy(
    raw: &[u8],
    root: &mut Map<String, Value>,
) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut validations = Vec::new();
                let mut audit_annotations = Vec::new();
                let mut match_conditions = Vec::new();
                let mut variables = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let mut pr = PbReader::new(sr.read_bytes()?);
                            let mut pk = Map::new();
                            while !pr.is_eof() {
                                let (pf, pwt) = pr.read_tag()?;
                                match (pf, pwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut pk, "apiVersion", pr.read_string()?)
                                    }
                                    (2, 2) => insert_non_empty(&mut pk, "kind", pr.read_string()?),
                                    _ => pr.skip_field(pwt)?,
                                }
                            }
                            if !pk.is_empty() {
                                spec.insert("paramKind".to_string(), Value::Object(pk));
                            }
                        }
                        (2, 2) => {
                            spec.insert(
                                "matchConstraints".to_string(),
                                decode_match_resources(sr.read_bytes()?)?,
                            );
                        }
                        (3, 2) => {
                            let mut vr = PbReader::new(sr.read_bytes()?);
                            let mut v = Map::new();
                            while !vr.is_eof() {
                                let (vf, vwt) = vr.read_tag()?;
                                match (vf, vwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut v, "expression", vr.read_string()?)
                                    }
                                    (2, 2) => {
                                        insert_non_empty(&mut v, "message", vr.read_string()?)
                                    }
                                    (3, 2) => insert_non_empty(&mut v, "reason", vr.read_string()?),
                                    (4, 2) => insert_non_empty(
                                        &mut v,
                                        "messageExpression",
                                        vr.read_string()?,
                                    ),
                                    _ => vr.skip_field(vwt)?,
                                }
                            }
                            validations.push(Value::Object(v));
                        }
                        (4, 2) => insert_non_empty(&mut spec, "failurePolicy", sr.read_string()?),
                        (5, 2) => {
                            let mut ar = PbReader::new(sr.read_bytes()?);
                            let mut a = Map::new();
                            while !ar.is_eof() {
                                let (af, awt) = ar.read_tag()?;
                                match (af, awt) {
                                    (1, 2) => insert_non_empty(&mut a, "key", ar.read_string()?),
                                    (2, 2) => insert_non_empty(
                                        &mut a,
                                        "valueExpression",
                                        ar.read_string()?,
                                    ),
                                    _ => ar.skip_field(awt)?,
                                }
                            }
                            audit_annotations.push(Value::Object(a));
                        }
                        (6, 2) => match_conditions.push(decode_match_condition(sr.read_bytes()?)?),
                        (7, 2) => {
                            let mut vr = PbReader::new(sr.read_bytes()?);
                            let mut v = Map::new();
                            while !vr.is_eof() {
                                let (vf, vwt) = vr.read_tag()?;
                                match (vf, vwt) {
                                    (1, 2) => insert_non_empty(&mut v, "name", vr.read_string()?),
                                    (2, 2) => {
                                        insert_non_empty(&mut v, "expression", vr.read_string()?)
                                    }
                                    _ => vr.skip_field(vwt)?,
                                }
                            }
                            variables.push(Value::Object(v));
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !validations.is_empty() {
                    spec.insert("validations".to_string(), Value::Array(validations));
                }
                if !audit_annotations.is_empty() {
                    spec.insert(
                        "auditAnnotations".to_string(),
                        Value::Array(audit_annotations),
                    );
                }
                if !match_conditions.is_empty() {
                    spec.insert(
                        "matchConditions".to_string(),
                        Value::Array(match_conditions),
                    );
                }
                if !variables.is_empty() {
                    spec.insert("variables".to_string(), Value::Array(variables));
                }
                root.insert("spec".to_string(), Value::Object(spec));
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 0) => {
                            status.insert(
                                "observedGeneration".to_string(),
                                json!(sr.read_varint()? as i64),
                            );
                        }
                        (2, 2) => {
                            let mut tr = PbReader::new(sr.read_bytes()?);
                            let mut warnings = Vec::new();
                            while !tr.is_eof() {
                                let (tf, twt) = tr.read_tag()?;
                                match (tf, twt) {
                                    (1, 2) => {
                                        let mut wr = PbReader::new(tr.read_bytes()?);
                                        let mut w = Map::new();
                                        while !wr.is_eof() {
                                            let (wf, wwt) = wr.read_tag()?;
                                            match (wf, wwt) {
                                                (1, 2) => insert_non_empty(
                                                    &mut w,
                                                    "fieldRef",
                                                    wr.read_string()?,
                                                ),
                                                (2, 2) => insert_non_empty(
                                                    &mut w,
                                                    "warning",
                                                    wr.read_string()?,
                                                ),
                                                _ => wr.skip_field(wwt)?,
                                            }
                                        }
                                        if !w.is_empty() {
                                            warnings.push(Value::Object(w));
                                        }
                                    }
                                    _ => tr.skip_field(twt)?,
                                }
                            }
                            let mut tc = Map::new();
                            if !warnings.is_empty() {
                                tc.insert("expressionWarnings".to_string(), Value::Array(warnings));
                            }
                            status.insert("typeChecking".to_string(), Value::Object(tc));
                        }
                        (3, 2) => {
                            let mut cr = PbReader::new(sr.read_bytes()?);
                            let mut cond = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut cond, "type", cr.read_string()?)
                                    }
                                    (2, 2) => {
                                        insert_non_empty(&mut cond, "status", cr.read_string()?)
                                    }
                                    (3, 0) => {
                                        cond.insert(
                                            "observedGeneration".to_string(),
                                            json!(cr.read_varint()? as i64),
                                        );
                                    }
                                    (4, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            cond.insert(
                                                "lastTransitionTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (5, 2) => {
                                        insert_non_empty(&mut cond, "reason", cr.read_string()?)
                                    }
                                    (6, 2) => {
                                        insert_non_empty(&mut cond, "message", cr.read_string()?)
                                    }
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            if !cond.is_empty() {
                                conditions.push(Value::Object(cond));
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_validating_admission_policy_binding(
    raw: &[u8],
    root: &mut Map<String, Value>,
) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut actions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut spec, "policyName", sr.read_string()?),
                        (2, 2) => {
                            let mut pr = PbReader::new(sr.read_bytes()?);
                            let mut pref = Map::new();
                            while !pr.is_eof() {
                                let (pf, pwt) = pr.read_tag()?;
                                match (pf, pwt) {
                                    (1, 2) => {
                                        insert_non_empty(&mut pref, "name", pr.read_string()?)
                                    }
                                    (2, 2) => {
                                        insert_non_empty(&mut pref, "namespace", pr.read_string()?)
                                    }
                                    (3, 2) => {
                                        pref.insert(
                                            "selector".to_string(),
                                            decode_label_selector(pr.read_bytes()?)?,
                                        );
                                    }
                                    (4, 2) => insert_non_empty(
                                        &mut pref,
                                        "parameterNotFoundAction",
                                        pr.read_string()?,
                                    ),
                                    _ => pr.skip_field(pwt)?,
                                }
                            }
                            if !pref.is_empty() {
                                spec.insert("paramRef".to_string(), Value::Object(pref));
                            }
                        }
                        (3, 2) => {
                            spec.insert(
                                "matchResources".to_string(),
                                decode_match_resources(sr.read_bytes()?)?,
                            );
                        }
                        (4, 2) => actions.push(Value::String(sr.read_string()?)),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !actions.is_empty() {
                    spec.insert("validationActions".to_string(), Value::Array(actions));
                }
                root.insert("spec".to_string(), Value::Object(spec));
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_csr(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut usages = Vec::new();
                let mut groups = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let bytes = sr.read_bytes()?;
                            spec.insert(
                                "request".to_string(),
                                Value::String(BASE64_STD.encode(bytes)),
                            );
                        }
                        (2, 2) => insert_non_empty(&mut spec, "username", sr.read_string()?),
                        (3, 2) => insert_non_empty(&mut spec, "uid", sr.read_string()?),
                        (4, 2) => groups.push(Value::String(sr.read_string()?)),
                        (5, 2) => usages.push(Value::String(sr.read_string()?)),
                        (7, 2) => insert_non_empty(&mut spec, "signerName", sr.read_string()?),
                        (8, 0) => {
                            spec.insert(
                                "expirationSeconds".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !usages.is_empty() {
                    spec.insert("usages".to_string(), Value::Array(usages));
                }
                if !groups.is_empty() {
                    spec.insert("groups".to_string(), Value::Array(groups));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let mut cr = PbReader::new(sr.read_bytes()?);
                            let mut c = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => insert_non_empty(&mut c, "type", cr.read_string()?),
                                    (2, 2) => insert_non_empty(&mut c, "reason", cr.read_string()?),
                                    (3, 2) => {
                                        insert_non_empty(&mut c, "message", cr.read_string()?)
                                    }
                                    (4, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            c.insert(
                                                "lastUpdateTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (5, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            c.insert(
                                                "lastTransitionTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (6, 2) => insert_non_empty(&mut c, "status", cr.read_string()?),
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            conditions.push(Value::Object(c));
                        }
                        (2, 2) => {
                            let bytes = sr.read_bytes()?;
                            status.insert(
                                "certificate".to_string(),
                                Value::String(BASE64_STD.encode(bytes)),
                            );
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_ingress(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (4, 2) => {
                            insert_non_empty(&mut spec, "ingressClassName", sr.read_string()?)
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    if sf == 1 && swt == 2 {
                        let mut lbr = PbReader::new(sr.read_bytes()?);
                        let mut ingress_list = Vec::new();
                        while !lbr.is_eof() {
                            let (lf, lwt) = lbr.read_tag()?;
                            if lf == 1 && lwt == 2 {
                                let mut ir = PbReader::new(lbr.read_bytes()?);
                                let mut item = Map::new();
                                let mut ports = Vec::new();
                                while !ir.is_eof() {
                                    let (inf, inwt) = ir.read_tag()?;
                                    match (inf, inwt) {
                                        (1, 2) => {
                                            insert_non_empty(&mut item, "ip", ir.read_string()?)
                                        }
                                        (2, 2) => insert_non_empty(
                                            &mut item,
                                            "hostname",
                                            ir.read_string()?,
                                        ),
                                        (3, 2) => {
                                            let mut pr = PbReader::new(ir.read_bytes()?);
                                            let mut p = Map::new();
                                            while !pr.is_eof() {
                                                let (pf, pwt) = pr.read_tag()?;
                                                match (pf, pwt) {
                                                    (1, 0) => {
                                                        p.insert(
                                                            "port".to_string(),
                                                            json!(pr.read_varint()? as i32),
                                                        );
                                                    }
                                                    (2, 2) => insert_non_empty(
                                                        &mut p,
                                                        "protocol",
                                                        pr.read_string()?,
                                                    ),
                                                    (3, 2) => insert_non_empty(
                                                        &mut p,
                                                        "error",
                                                        pr.read_string()?,
                                                    ),
                                                    _ => pr.skip_field(pwt)?,
                                                }
                                            }
                                            ports.push(Value::Object(p));
                                        }
                                        _ => ir.skip_field(inwt)?,
                                    }
                                }
                                if !ports.is_empty() {
                                    item.insert("ports".to_string(), Value::Array(ports));
                                }
                                ingress_list.push(Value::Object(item));
                            } else {
                                lbr.skip_field(lwt)?;
                            }
                        }
                        status.insert(
                            "loadBalancer".to_string(),
                            json!({ "ingress": ingress_list }),
                        );
                    } else {
                        sr.skip_field(swt)?;
                    }
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_runtime_class(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => insert_non_empty(root, "handler", r.read_string()?),
            (3, 2) => {
                let mut or = PbReader::new(r.read_bytes()?);
                let mut pod_fixed = Map::new();
                while !or.is_eof() {
                    let (of, owt) = or.read_tag()?;
                    if of == 1 && owt == 2 {
                        let (k, q) = read_map_string_quantity(or.read_bytes()?)?;
                        pod_fixed.insert(k, Value::String(q));
                    } else {
                        or.skip_field(owt)?;
                    }
                }
                if !pod_fixed.is_empty() {
                    root.insert(
                        "overhead".to_string(),
                        json!({ "podFixed": Value::Object(pod_fixed) }),
                    );
                }
            }
            (4, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut sched = Map::new();
                let mut node_sel = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    if sf == 1 && swt == 2 {
                        let (k, v) = read_map_string_string(sr.read_bytes()?)?;
                        node_sel.insert(k, Value::String(v));
                    } else {
                        sr.skip_field(swt)?;
                    }
                }
                if !node_sel.is_empty() {
                    sched.insert("nodeSelector".to_string(), Value::Object(node_sel));
                }
                if !sched.is_empty() {
                    root.insert("scheduling".to_string(), Value::Object(sched));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_cluster_trust_bundle(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut spec, "signerName", sr.read_string()?),
                        (2, 2) => insert_non_empty(&mut spec, "trustBundle", sr.read_string()?),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_persistent_volume(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut capacity = Map::new();
                let mut access_modes = Vec::new();
                let mut mount_options = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => {
                            let (k, q) = read_map_string_quantity(sr.read_bytes()?)?;
                            if !k.is_empty() {
                                capacity.insert(k, Value::String(q));
                            }
                        }
                        (3, 2) => access_modes.push(Value::String(sr.read_string()?)),
                        (4, 2) => {
                            spec.insert(
                                "claimRef".to_string(),
                                decode_object_ref(sr.read_bytes()?)?,
                            );
                        }
                        (5, 2) => insert_non_empty(
                            &mut spec,
                            "persistentVolumeReclaimPolicy",
                            sr.read_string()?,
                        ),
                        (6, 2) => {
                            insert_non_empty(&mut spec, "storageClassName", sr.read_string()?)
                        }
                        (7, 2) => mount_options.push(Value::String(sr.read_string()?)),
                        (8, 2) => insert_non_empty(&mut spec, "volumeMode", sr.read_string()?),
                        (10, 2) => insert_non_empty(
                            &mut spec,
                            "volumeAttributesClassName",
                            sr.read_string()?,
                        ),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !capacity.is_empty() {
                    spec.insert("capacity".to_string(), Value::Object(capacity));
                }
                if !access_modes.is_empty() {
                    spec.insert("accessModes".to_string(), Value::Array(access_modes));
                }
                if !mount_options.is_empty() {
                    spec.insert("mountOptions".to_string(), Value::Array(mount_options));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut status, "phase", sr.read_string()?),
                        (2, 2) => insert_non_empty(&mut status, "message", sr.read_string()?),
                        (3, 2) => insert_non_empty(&mut status, "reason", sr.read_string()?),
                        (4, 2) => {
                            if let Some(ts) = decode_time_rfc3339(sr.read_bytes()?)? {
                                status.insert(
                                    "lastPhaseTransitionTime".to_string(),
                                    Value::String(ts),
                                );
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_persistent_volume_claim(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut access_modes = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => access_modes.push(Value::String(sr.read_string()?)),
                        (2, 2) => {
                            let res = decode_resource_requirements(sr.read_bytes()?)?;
                            if !res.as_object().is_none_or(Map::is_empty) {
                                spec.insert("resources".to_string(), res);
                            }
                        }
                        (3, 2) => insert_non_empty(&mut spec, "volumeName", sr.read_string()?),
                        (4, 2) => {
                            spec.insert(
                                "selector".to_string(),
                                decode_label_selector(sr.read_bytes()?)?,
                            );
                        }
                        (5, 2) => {
                            insert_non_empty(&mut spec, "storageClassName", sr.read_string()?)
                        }
                        (6, 2) => insert_non_empty(&mut spec, "volumeMode", sr.read_string()?),
                        (9, 2) => insert_non_empty(
                            &mut spec,
                            "volumeAttributesClassName",
                            sr.read_string()?,
                        ),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !access_modes.is_empty() {
                    spec.insert("accessModes".to_string(), Value::Array(access_modes));
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut access_modes = Vec::new();
                let mut capacity = Map::new();
                let mut conditions = Vec::new();
                let mut allocated_resources = Map::new();
                let mut allocated_resource_statuses = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => insert_non_empty(&mut status, "phase", sr.read_string()?),
                        (2, 2) => access_modes.push(Value::String(sr.read_string()?)),
                        (3, 2) => {
                            let (k, q) = read_map_string_quantity(sr.read_bytes()?)?;
                            if !k.is_empty() {
                                capacity.insert(k, Value::String(q));
                            }
                        }
                        (4, 2) => {
                            let mut cr = PbReader::new(sr.read_bytes()?);
                            let mut cm = Map::new();
                            while !cr.is_eof() {
                                let (cf, cwt) = cr.read_tag()?;
                                match (cf, cwt) {
                                    (1, 2) => insert_non_empty(&mut cm, "type", cr.read_string()?),
                                    (2, 2) => {
                                        insert_non_empty(&mut cm, "status", cr.read_string()?)
                                    }
                                    (3, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            cm.insert(
                                                "lastProbeTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (4, 2) => {
                                        if let Some(ts) = decode_time_rfc3339(cr.read_bytes()?)? {
                                            cm.insert(
                                                "lastTransitionTime".to_string(),
                                                Value::String(ts),
                                            );
                                        }
                                    }
                                    (5, 2) => {
                                        insert_non_empty(&mut cm, "reason", cr.read_string()?)
                                    }
                                    (6, 2) => {
                                        insert_non_empty(&mut cm, "message", cr.read_string()?)
                                    }
                                    _ => cr.skip_field(cwt)?,
                                }
                            }
                            if !cm.is_empty() {
                                conditions.push(Value::Object(cm));
                            }
                        }
                        (5, 2) => {
                            let (k, q) = read_map_string_quantity(sr.read_bytes()?)?;
                            if !k.is_empty() {
                                allocated_resources.insert(k, Value::String(q));
                            }
                        }
                        (7, 2) => {
                            let (k, v) = read_map_string_string(sr.read_bytes()?)?;
                            if !k.is_empty() {
                                allocated_resource_statuses.insert(k, Value::String(v));
                            }
                        }
                        (8, 2) => insert_non_empty(
                            &mut status,
                            "currentVolumeAttributesClassName",
                            sr.read_string()?,
                        ),
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !access_modes.is_empty() {
                    status.insert("accessModes".to_string(), Value::Array(access_modes));
                }
                if !capacity.is_empty() {
                    status.insert("capacity".to_string(), Value::Object(capacity));
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !allocated_resources.is_empty() {
                    status.insert(
                        "allocatedResources".to_string(),
                        Value::Object(allocated_resources),
                    );
                }
                if !allocated_resource_statuses.is_empty() {
                    status.insert(
                        "allocatedResourceStatuses".to_string(),
                        Value::Object(allocated_resource_statuses),
                    );
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

fn decode_pod_certificate_request(raw: &[u8], root: &mut Map<String, Value>) -> Result<(), String> {
    let mut r = PbReader::new(raw);
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, 2) => {
                root.insert("metadata".to_string(), decode_object_meta(r.read_bytes()?)?);
            }
            (2, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut spec = Map::new();
                let mut user_ann = Map::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (2, 2) => insert_non_empty(&mut spec, "podName", sr.read_string()?),
                        (3, 2) => insert_non_empty(&mut spec, "podUID", sr.read_string()?),
                        (4, 2) => {
                            insert_non_empty(&mut spec, "serviceAccountName", sr.read_string()?)
                        }
                        (5, 2) => {
                            insert_non_empty(&mut spec, "serviceAccountUID", sr.read_string()?)
                        }
                        (6, 2) => insert_non_empty(&mut spec, "nodeName", sr.read_string()?),
                        (7, 2) => insert_non_empty(&mut spec, "nodeUID", sr.read_string()?),
                        (8, 0) => {
                            spec.insert(
                                "maxExpirationSeconds".to_string(),
                                json!(sr.read_varint()? as i32),
                            );
                        }
                        (1, 2) => insert_non_empty(&mut spec, "signerName", sr.read_string()?),
                        (9, 2) => {
                            spec.insert(
                                "pkixPublicKey".to_string(),
                                Value::String(BASE64_STD.encode(sr.read_bytes()?)),
                            );
                        }
                        (10, 2) => {
                            spec.insert(
                                "proofOfPossession".to_string(),
                                Value::String(BASE64_STD.encode(sr.read_bytes()?)),
                            );
                        }
                        (12, 2) => {
                            spec.insert(
                                "stubPKCS10Request".to_string(),
                                Value::String(BASE64_STD.encode(sr.read_bytes()?)),
                            );
                        }
                        (11, 2) => {
                            let (k, v) = read_map_string_string(sr.read_bytes()?)?;
                            user_ann.insert(k, Value::String(v));
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !user_ann.is_empty() {
                    spec.insert(
                        "unverifiedUserAnnotations".to_string(),
                        Value::Object(user_ann),
                    );
                }
                if !spec.is_empty() {
                    root.insert("spec".to_string(), Value::Object(spec));
                }
            }
            (3, 2) => {
                let mut sr = PbReader::new(r.read_bytes()?);
                let mut status = Map::new();
                let mut conditions = Vec::new();
                while !sr.is_eof() {
                    let (sf, swt) = sr.read_tag()?;
                    match (sf, swt) {
                        (1, 2) => conditions.push(decode_namespace_condition(sr.read_bytes()?)?),
                        (2, 2) => {
                            insert_non_empty(&mut status, "certificateChain", sr.read_string()?)
                        }
                        (4, 2) => {
                            if let Some(ts) = decode_time_rfc3339(sr.read_bytes()?)? {
                                status.insert("notBefore".to_string(), Value::String(ts));
                            }
                        }
                        (5, 2) => {
                            if let Some(ts) = decode_time_rfc3339(sr.read_bytes()?)? {
                                status.insert("beginRefreshAt".to_string(), Value::String(ts));
                            }
                        }
                        (6, 2) => {
                            if let Some(ts) = decode_time_rfc3339(sr.read_bytes()?)? {
                                status.insert("notAfter".to_string(), Value::String(ts));
                            }
                        }
                        _ => sr.skip_field(swt)?,
                    }
                }
                if !conditions.is_empty() {
                    status.insert("conditions".to_string(), Value::Array(conditions));
                }
                if !status.is_empty() {
                    root.insert("status".to_string(), Value::Object(status));
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_unknown(api_version: &str, kind: &str, raw: &[u8]) -> Vec<u8> {
        let mut tm = Vec::new();
        write_bytes_field(&mut tm, 1, api_version.as_bytes());
        write_bytes_field(&mut tm, 2, kind.as_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(K8S_PROTOBUF_MAGIC);
        write_bytes_field(&mut out, 1, &tm);
        write_bytes_field(&mut out, 2, raw);
        out
    }

    fn pb_object_meta(name: &str, namespace: &str) -> Vec<u8> {
        let mut md = Vec::new();
        if !name.is_empty() {
            write_bytes_field(&mut md, 1, name.as_bytes());
        }
        if !namespace.is_empty() {
            write_bytes_field(&mut md, 3, namespace.as_bytes());
        }
        md
    }

    #[test]
    fn decodes_pod_certificate_request_kubernetes_wire_numbers() {
        for api_version in ["certificates.k8s.io/v1", "certificates.k8s.io/v1beta1"] {
            let mut spec = Vec::new();
            let strings = [
                (1, "signerName", "e2e.example.com/signer"),
                (2, "podName", "server-pod"),
                (3, "podUID", "pod-uid"),
                (4, "serviceAccountName", "default"),
                (5, "serviceAccountUID", "sa-uid"),
                (6, "nodeName", "worker-1"),
                (7, "nodeUID", "node-uid"),
            ];
            for (field, _, value) in strings {
                write_bytes_field(&mut spec, field, value.as_bytes());
            }
            write_varint_field(&mut spec, 8, 86_400);
            let csr = [0x30, 0x81, 0xff, 0x00];
            write_bytes_field(&mut spec, 12, &csr);
            let mut annotation = Vec::new();
            write_bytes_field(&mut annotation, 1, b"spiffe/path-overriding");
            write_bytes_field(&mut annotation, 2, b"/custom-workload");
            write_bytes_field(&mut spec, 11, &annotation);

            let mut status = Vec::new();
            let mut condition = Vec::new();
            write_bytes_field(&mut condition, 1, b"Issued");
            write_bytes_field(&mut condition, 2, b"True");
            let mut transition = Vec::new();
            write_varint_field(&mut transition, 1, 86_400);
            write_bytes_field(&mut condition, 4, &transition);
            write_bytes_field(&mut condition, 5, b"Reason");
            write_bytes_field(&mut condition, 6, b"Issued");
            write_bytes_field(&mut status, 1, &condition);
            write_bytes_field(&mut status, 2, b"issued certificate chain");
            let times = [
                (4, "notBefore", 86_400, "1970-01-02T00:00:00Z"),
                (5, "beginRefreshAt", 172_800, "1970-01-03T00:00:00Z"),
                (6, "notAfter", 259_200, "1970-01-04T00:00:00Z"),
            ];
            for (field, _, seconds, _) in times {
                let mut time = Vec::new();
                write_varint_field(&mut time, 1, seconds);
                write_bytes_field(&mut status, field, &time);
            }

            let mut request = Vec::new();
            write_bytes_field(&mut request, 1, &pb_object_meta("pcr-server", "default"));
            write_bytes_field(&mut request, 2, &spec);
            write_bytes_field(&mut request, 3, &status);
            let decoded = decode_k8s_protobuf(
                &wrap_unknown(api_version, "PodCertificateRequest", &request),
                api_version,
                "PodCertificateRequest",
            )
            .unwrap();
            assert_eq!(decoded["metadata"]["name"], "pcr-server");
            for (_, name, value) in strings {
                assert_eq!(decoded["spec"][name], value, "{name}");
            }
            assert_eq!(decoded["spec"]["maxExpirationSeconds"], 86_400);
            assert_eq!(decoded["spec"]["stubPKCS10Request"], BASE64_STD.encode(csr));
            assert_eq!(
                decoded["spec"]["unverifiedUserAnnotations"]["spiffe/path-overriding"],
                "/custom-workload"
            );
            assert_eq!(decoded["status"]["conditions"][0]["type"], "Issued");
            assert_eq!(
                decoded["status"]["conditions"][0]["lastTransitionTime"],
                "1970-01-02T00:00:00Z"
            );
            assert_eq!(decoded["status"]["conditions"][0]["reason"], "Reason");
            assert_eq!(decoded["status"]["conditions"][0]["message"], "Issued");
            assert_eq!(
                decoded["status"]["certificateChain"],
                "issued certificate chain"
            );
            for (_, name, _, expected) in times {
                assert_eq!(decoded["status"][name], expected, "{name}");
            }
        }
    }

    #[test]
    fn decodes_exact_hydrophone_v0_8_0_captured_namespace_wire_bytes() {
        let captured = b"k8s\x00\n\x0f\n\x02v1\x12\tNamespace\x12#\n\x1b\n\x0bconformance\x12\x00\x1a\x00\"\x00*\x002\x008\x00B\x00\x12\x00\x1a\x02\n\x00\x1a\x00\"\x00";
        let val = decode_request_body(Some(K8S_PROTOBUF_CONTENT_TYPE), captured, "v1", "Namespace")
            .expect("must decode captured hydrophone Namespace protobuf");
        assert_eq!(
            val,
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": "conformance"
                }
            })
        );
    }

    #[test]
    fn decodes_pod_service_account_cluster_role_binding_configmap_secret_delete_options_and_status()
    {
        // Pod
        let mut container = Vec::new();
        write_bytes_field(&mut container, 1, b"conformance-container");
        write_bytes_field(&mut container, 2, b"registry.k8s.io/conformance:v1.38.0");
        write_bytes_field(&mut container, 3, b"/usr/local/bin/run_e2e.sh");
        let mut pod_spec = Vec::new();
        write_bytes_field(&mut pod_spec, 2, &container);
        write_bytes_field(&mut pod_spec, 3, b"Never");
        write_bytes_field(&mut pod_spec, 8, b"conformance-serviceaccount");
        let mut pod_raw = Vec::new();
        write_bytes_field(
            &mut pod_raw,
            1,
            &pb_object_meta("e2e-conformance-test", "conformance"),
        );
        write_bytes_field(&mut pod_raw, 2, &pod_spec);
        let pod_val =
            decode_k8s_protobuf(&wrap_unknown("v1", "Pod", &pod_raw), "v1", "Pod").unwrap();
        assert_eq!(pod_val["metadata"]["name"], "e2e-conformance-test");
        assert_eq!(pod_val["spec"]["restartPolicy"], "Never");
        assert_eq!(
            pod_val["spec"]["serviceAccountName"],
            "conformance-serviceaccount"
        );
        assert_eq!(
            pod_val["spec"]["containers"][0]["image"],
            "registry.k8s.io/conformance:v1.38.0"
        );

        // ServiceAccount
        let mut sa_raw = Vec::new();
        write_bytes_field(
            &mut sa_raw,
            1,
            &pb_object_meta("conformance-sa", "conformance"),
        );
        write_varint_field(&mut sa_raw, 4, 1);
        let sa_val = decode_k8s_protobuf(
            &wrap_unknown("v1", "ServiceAccount", &sa_raw),
            "v1",
            "ServiceAccount",
        )
        .unwrap();
        assert_eq!(sa_val["metadata"]["name"], "conformance-sa");
        assert_eq!(sa_val["automountServiceAccountToken"], true);

        // ClusterRoleBinding
        let mut subj = Vec::new();
        write_bytes_field(&mut subj, 1, b"ServiceAccount");
        write_bytes_field(&mut subj, 3, b"conformance-sa");
        write_bytes_field(&mut subj, 4, b"conformance");
        let mut role_ref = Vec::new();
        write_bytes_field(&mut role_ref, 1, b"rbac.authorization.k8s.io");
        write_bytes_field(&mut role_ref, 2, b"ClusterRole");
        write_bytes_field(&mut role_ref, 3, b"cluster-admin");
        let mut crb_raw = Vec::new();
        write_bytes_field(&mut crb_raw, 1, &pb_object_meta("conformance-crb", ""));
        write_bytes_field(&mut crb_raw, 2, &subj);
        write_bytes_field(&mut crb_raw, 3, &role_ref);
        let crb_val = decode_k8s_protobuf(
            &wrap_unknown(
                "rbac.authorization.k8s.io/v1",
                "ClusterRoleBinding",
                &crb_raw,
            ),
            "rbac.authorization.k8s.io/v1",
            "ClusterRoleBinding",
        )
        .unwrap();
        assert_eq!(crb_val["subjects"][0]["kind"], "ServiceAccount");
        assert_eq!(crb_val["roleRef"]["name"], "cluster-admin");

        // ConfigMap
        let mut kv = Vec::new();
        write_bytes_field(&mut kv, 1, b"mode");
        write_bytes_field(&mut kv, 2, b"fast");
        let mut cm_raw = Vec::new();
        write_bytes_field(&mut cm_raw, 1, &pb_object_meta("cfg", "default"));
        write_bytes_field(&mut cm_raw, 2, &kv);
        let cm_val =
            decode_k8s_protobuf(&wrap_unknown("v1", "ConfigMap", &cm_raw), "v1", "ConfigMap")
                .unwrap();
        assert_eq!(cm_val["data"]["mode"], "fast");

        // Secret (binary data base64-encoded)
        let mut skv = Vec::new();
        write_bytes_field(&mut skv, 1, b"token");
        write_bytes_field(&mut skv, 2, b"s3cr3t");
        let mut sec_raw = Vec::new();
        write_bytes_field(&mut sec_raw, 1, &pb_object_meta("sec", "default"));
        write_bytes_field(&mut sec_raw, 2, &skv);
        write_bytes_field(&mut sec_raw, 3, b"Opaque");
        let sec_val =
            decode_k8s_protobuf(&wrap_unknown("v1", "Secret", &sec_raw), "v1", "Secret").unwrap();
        assert_eq!(sec_val["type"], "Opaque");
        assert_eq!(sec_val["data"]["token"], BASE64_STD.encode(b"s3cr3t"));

        // Secret with non-UTF-8 binary data key
        let mut bkv = Vec::new();
        write_bytes_field(&mut bkv, 1, b"data-binary-1");
        write_bytes_field(&mut bkv, 2, &[0x00, 0x01, 0xff, 0xfe]);
        let mut bin_sec_raw = Vec::new();
        write_bytes_field(&mut bin_sec_raw, 1, &pb_object_meta("bin-sec", "default"));
        write_bytes_field(&mut bin_sec_raw, 2, &bkv);
        write_bytes_field(&mut bin_sec_raw, 3, b"Opaque");
        let bin_sec_val =
            decode_k8s_protobuf(&wrap_unknown("v1", "Secret", &bin_sec_raw), "v1", "Secret")
                .unwrap();
        assert_eq!(
            bin_sec_val["data"]["data-binary-1"],
            BASE64_STD.encode([0x00u8, 0x01, 0xff, 0xfe])
        );

        // DeleteOptions
        let mut del_raw = Vec::new();
        write_varint_field(&mut del_raw, 1, 0);
        write_bytes_field(&mut del_raw, 4, b"Background");
        let del_val = decode_k8s_protobuf(
            &wrap_unknown("meta.k8s.io/v1", "DeleteOptions", &del_raw),
            "meta.k8s.io/v1",
            "DeleteOptions",
        )
        .unwrap();
        assert_eq!(del_val["propagationPolicy"], "Background");
        assert_eq!(del_val["gracePeriodSeconds"], 0);

        // Status + JSON envelope roundtrip
        let status_json = br#"{"apiVersion":"v1","kind":"Status","status":"Success","code":200}"#;
        let env = encode_unknown_json_envelope("v1", "Status", status_json);
        let status_val = decode_k8s_protobuf(&env, "v1", "Status").unwrap();
        assert_eq!(status_val["status"], "Success");
        assert_eq!(status_val["code"], 200);
    }

    #[test]
    fn decodes_custom_resource_definition_with_openapi_schema() {
        // Build nested JSONSchemaProps for spec.bars[].name
        let mut name_schema = Vec::new();
        write_bytes_field(&mut name_schema, 4, b"Name of Bar.");
        write_bytes_field(&mut name_schema, 5, b"string");

        let mut name_prop_entry = Vec::new();
        write_bytes_field(&mut name_prop_entry, 1, b"name");
        write_bytes_field(&mut name_prop_entry, 2, &name_schema);

        let mut item_schema = Vec::new();
        write_bytes_field(&mut item_schema, 5, b"object");
        write_bytes_field(&mut item_schema, 23, b"name");
        write_bytes_field(&mut item_schema, 29, &name_prop_entry);

        let mut items_or_array = Vec::new();
        write_bytes_field(&mut items_or_array, 1, &item_schema);

        let mut bars_schema = Vec::new();
        write_bytes_field(&mut bars_schema, 4, b"List of Bars");
        write_bytes_field(&mut bars_schema, 5, b"array");
        write_bytes_field(&mut bars_schema, 24, &items_or_array);

        let mut bars_entry = Vec::new();
        write_bytes_field(&mut bars_entry, 1, b"bars");
        write_bytes_field(&mut bars_entry, 2, &bars_schema);

        let mut spec_schema = Vec::new();
        write_bytes_field(&mut spec_schema, 4, b"Specification of Foo");
        write_bytes_field(&mut spec_schema, 5, b"object");
        write_bytes_field(&mut spec_schema, 29, &bars_entry);

        let mut spec_entry = Vec::new();
        write_bytes_field(&mut spec_entry, 1, b"spec");
        write_bytes_field(&mut spec_entry, 2, &spec_schema);

        let mut root_schema = Vec::new();
        write_bytes_field(&mut root_schema, 4, b"Foo CRD for Testing");
        write_bytes_field(&mut root_schema, 5, b"object");
        write_bytes_field(&mut root_schema, 29, &spec_entry);

        let mut validation = Vec::new();
        write_bytes_field(&mut validation, 1, &root_schema);

        let mut v2 = Vec::new();
        write_bytes_field(&mut v2, 1, b"v2");
        write_varint_field(&mut v2, 2, 1);
        write_varint_field(&mut v2, 3, 1);
        write_bytes_field(&mut v2, 4, &validation);

        let mut v3 = Vec::new();
        write_bytes_field(&mut v3, 1, b"v3");
        write_varint_field(&mut v3, 2, 1);
        write_varint_field(&mut v3, 3, 0);
        write_bytes_field(&mut v3, 4, &validation);

        let mut names = Vec::new();
        write_bytes_field(&mut names, 1, b"foos");
        write_bytes_field(&mut names, 2, b"foo");
        write_bytes_field(&mut names, 4, b"Foo");
        write_bytes_field(&mut names, 5, b"FooList");

        let mut spec = Vec::new();
        write_bytes_field(&mut spec, 1, b"multi-ver.example.com");
        write_bytes_field(&mut spec, 3, &names);
        write_bytes_field(&mut spec, 4, b"Namespaced");
        write_bytes_field(&mut spec, 7, &v2);
        write_bytes_field(&mut spec, 7, &v3);

        let mut crd_raw = Vec::new();
        write_bytes_field(
            &mut crd_raw,
            1,
            &pb_object_meta("foos.multi-ver.example.com", ""),
        );
        write_bytes_field(&mut crd_raw, 2, &spec);

        let wire = wrap_unknown(
            "apiextensions.k8s.io/v1",
            "CustomResourceDefinition",
            &crd_raw,
        );
        let decoded =
            decode_k8s_protobuf(&wire, "apiextensions.k8s.io/v1", "CustomResourceDefinition")
                .unwrap();
        assert_eq!(decoded["metadata"]["name"], "foos.multi-ver.example.com");
        assert_eq!(decoded["spec"]["group"], "multi-ver.example.com");
        assert_eq!(decoded["spec"]["names"]["plural"], "foos");
        assert_eq!(decoded["spec"]["scope"], "Namespaced");
        assert_eq!(decoded["spec"]["versions"][0]["name"], "v2");
        assert_eq!(decoded["spec"]["versions"][1]["name"], "v3");
        let schema = &decoded["spec"]["versions"][0]["schema"]["openAPIV3Schema"];
        assert_eq!(schema["description"], "Foo CRD for Testing");
        assert_eq!(
            schema["properties"]["spec"]["properties"]["bars"]["items"]["required"][0],
            "name"
        );
    }

    #[test]
    fn decodes_replicaset_status_and_conditions() {
        let mut cond = Vec::new();
        write_bytes_field(&mut cond, 1, b"StatusUpdate");
        write_bytes_field(&mut cond, 2, b"True");
        write_bytes_field(&mut cond, 4, b"E2E");
        write_bytes_field(&mut cond, 5, b"Set from e2e test");

        let mut status = Vec::new();
        write_varint_field(&mut status, 1, 1);
        write_varint_field(&mut status, 2, 1);
        write_varint_field(&mut status, 3, 2);
        write_varint_field(&mut status, 4, 1);
        write_varint_field(&mut status, 5, 1);
        write_bytes_field(&mut status, 6, &cond);

        let mut rs_raw = Vec::new();
        write_bytes_field(&mut rs_raw, 1, &pb_object_meta("test-rs", "default"));
        write_bytes_field(&mut rs_raw, 3, &status);

        let wire = wrap_unknown("apps/v1", "ReplicaSet", &rs_raw);
        let decoded = decode_k8s_protobuf(&wire, "apps/v1", "ReplicaSet").unwrap();
        assert_eq!(decoded["status"]["replicas"], 1);
        assert_eq!(decoded["status"]["readyReplicas"], 1);
        assert_eq!(decoded["status"]["availableReplicas"], 1);
        assert_eq!(decoded["status"]["observedGeneration"], 2);
        assert_eq!(decoded["status"]["conditions"][0]["type"], "StatusUpdate");
        assert_eq!(decoded["status"]["conditions"][0]["status"], "True");
        assert_eq!(decoded["status"]["conditions"][0]["reason"], "E2E");
        assert_eq!(
            decoded["status"]["conditions"][0]["message"],
            "Set from e2e test"
        );
    }

    #[test]
    fn decode_pod_protobuf_update_with_start_time_and_projected_downward_api() {
        fn wf_varint(out: &mut Vec<u8>, field_num: u32, v: u64) {
            write_varint(out, u64::from(field_num) << 3);
            write_varint(out, v);
        }
        fn wrap_envelope(api_version: &str, kind: &str, raw: &[u8]) -> Vec<u8> {
            let mut tm = Vec::new();
            write_bytes_field(&mut tm, 1, api_version.as_bytes());
            write_bytes_field(&mut tm, 2, kind.as_bytes());
            let mut env = Vec::from(K8S_PROTOBUF_MAGIC);
            write_bytes_field(&mut env, 1, &tm);
            write_bytes_field(&mut env, 2, raw);
            env
        }

        // ObjectMeta with updated labels.
        let mut lbl_entry = Vec::new();
        write_bytes_field(&mut lbl_entry, 1, b"key1");
        write_bytes_field(&mut lbl_entry, 2, b"value1-updated");

        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"labelsupdate-pod");
        write_bytes_field(&mut meta, 3, b"default");
        write_bytes_field(&mut meta, 5, b"uid-1234");
        write_bytes_field(&mut meta, 6, b"42");
        write_bytes_field(&mut meta, 11, &lbl_entry);

        // Projected downwardAPI volume referencing metadata.labels.
        let mut field_ref = Vec::new();
        write_bytes_field(&mut field_ref, 1, b"v1");
        write_bytes_field(&mut field_ref, 2, b"metadata.labels");

        let mut dapi_file = Vec::new();
        write_bytes_field(&mut dapi_file, 1, b"labels");
        write_bytes_field(&mut dapi_file, 2, &field_ref);

        let mut dapi_proj = Vec::new();
        write_bytes_field(&mut dapi_proj, 1, &dapi_file);

        let mut vol_proj = Vec::new();
        write_bytes_field(&mut vol_proj, 2, &dapi_proj);

        let mut proj_src = Vec::new();
        write_bytes_field(&mut proj_src, 1, &vol_proj);

        let mut vol_src = Vec::new();
        write_bytes_field(&mut vol_src, 26, &proj_src);

        let mut vol = Vec::new();
        write_bytes_field(&mut vol, 1, b"podinfo");
        write_bytes_field(&mut vol, 2, &vol_src);

        let mut spec = Vec::new();
        write_bytes_field(&mut spec, 1, &vol);

        // PodStatus with startTime (field 7 = meta.v1.Time, non-UTF8 varint bytes at index 1).
        let mut start_time = Vec::new();
        wf_varint(&mut start_time, 1, 1_766_520_000);

        let mut cond = Vec::new();
        write_bytes_field(&mut cond, 1, b"Ready");
        write_bytes_field(&mut cond, 2, b"True");

        let mut status = Vec::new();
        write_bytes_field(&mut status, 1, b"Running");
        write_bytes_field(&mut status, 2, &cond);
        write_bytes_field(&mut status, 5, b"127.0.0.1");
        write_bytes_field(&mut status, 6, b"10.244.0.5");
        write_bytes_field(&mut status, 7, &start_time);

        let mut pod_raw = Vec::new();
        write_bytes_field(&mut pod_raw, 1, &meta);
        write_bytes_field(&mut pod_raw, 2, &spec);
        write_bytes_field(&mut pod_raw, 3, &status);

        let wire = wrap_envelope("v1", "Pod", &pod_raw);
        let decoded = decode_k8s_protobuf(&wire, "v1", "Pod")
            .expect("Pod protobuf update with startTime must decode without UTF-8 error");

        assert_eq!(decoded["metadata"]["name"], "labelsupdate-pod");
        assert_eq!(decoded["metadata"]["labels"]["key1"], "value1-updated");
        assert_eq!(
            decoded["spec"]["volumes"][0]["projected"]["sources"][0]["downwardAPI"]["items"][0]["fieldRef"]
                ["fieldPath"],
            "metadata.labels"
        );
        assert_eq!(decoded["status"]["phase"], "Running");
        assert_eq!(decoded["status"]["hostIP"], "127.0.0.1");
        assert_eq!(decoded["status"]["podIP"], "10.244.0.5");
        assert!(
            decoded["status"]["startTime"]
                .as_str()
                .is_some_and(|s| s.ends_with('Z')),
            "expected RFC3339 startTime, got {:?}",
            decoded["status"]["startTime"]
        );
        assert_eq!(decoded["status"]["conditions"][0]["type"], "Ready");
    }

    #[test]
    fn decode_mutating_webhook_configuration_protobuf_with_binary_ca_bundle() {
        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"e2e-mutating-webhook");

        let mut svc = Vec::new();
        write_bytes_field(&mut svc, 1, b"webhook-ns");
        write_bytes_field(&mut svc, 2, b"webhook-svc");
        write_bytes_field(&mut svc, 3, b"/mutate-pods");
        write_varint(&mut svc, 4 << 3);
        write_varint(&mut svc, 443);

        // Raw non-UTF8 DER/binary CA bundle bytes (must base64-encode, never read as UTF-8).
        let raw_ca: Vec<u8> = vec![0x30, 0x82, 0x01, 0x0a, 0xff, 0xfe, 0x00, 0x80, 0xab, 0xcd];

        // WebhookClientConfig: 1 = service, 2 = caBundle (bytes), 3 = url.
        let mut client_cfg = Vec::new();
        write_bytes_field(&mut client_cfg, 1, &svc);
        write_bytes_field(&mut client_cfg, 2, &raw_ca);

        let mut rule = Vec::new();
        write_bytes_field(&mut rule, 1, b"");
        write_bytes_field(&mut rule, 2, b"v1");
        write_bytes_field(&mut rule, 3, b"pods");
        write_bytes_field(&mut rule, 4, b"Namespaced");

        let mut rwo = Vec::new();
        write_bytes_field(&mut rwo, 1, b"CREATE");
        write_bytes_field(&mut rwo, 1, b"UPDATE");
        write_bytes_field(&mut rwo, 2, &rule);

        let mut lbl_entry = Vec::new();
        write_bytes_field(&mut lbl_entry, 1, b"app");
        write_bytes_field(&mut lbl_entry, 2, b"target");
        let mut obj_sel = Vec::new();
        write_bytes_field(&mut obj_sel, 1, &lbl_entry);

        let mut mc = Vec::new();
        write_bytes_field(&mut mc, 1, b"exclude-system");
        write_bytes_field(&mut mc, 2, b"object.metadata.namespace != 'kube-system'");

        // MutatingWebhook: 10 = reinvocationPolicy, 11 = objectSelector, 12 = matchConditions.
        let mut wh = Vec::new();
        write_bytes_field(&mut wh, 1, b"mutate.example.com");
        write_bytes_field(&mut wh, 2, &client_cfg);
        write_bytes_field(&mut wh, 3, &rwo);
        write_bytes_field(&mut wh, 4, b"Fail");
        write_bytes_field(&mut wh, 6, b"None");
        write_varint(&mut wh, 7 << 3);
        write_varint(&mut wh, 10);
        write_bytes_field(&mut wh, 8, b"v1");
        write_bytes_field(&mut wh, 9, b"Equivalent");
        write_bytes_field(&mut wh, 10, b"Never");
        write_bytes_field(&mut wh, 11, &obj_sel);
        write_bytes_field(&mut wh, 12, &mc);

        let mut cfg_raw = Vec::new();
        write_bytes_field(&mut cfg_raw, 1, &meta);
        write_bytes_field(&mut cfg_raw, 2, &wh);

        let wire = wrap_unknown(
            "admissionregistration.k8s.io/v1",
            "MutatingWebhookConfiguration",
            &cfg_raw,
        );
        let decoded = decode_k8s_protobuf(
            &wire,
            "admissionregistration.k8s.io/v1",
            "MutatingWebhookConfiguration",
        )
        .expect("MutatingWebhookConfiguration with binary caBundle must decode");

        assert_eq!(decoded["metadata"]["name"], "e2e-mutating-webhook");
        let w = &decoded["webhooks"][0];
        assert_eq!(w["name"], "mutate.example.com");
        assert_eq!(w["clientConfig"]["service"]["namespace"], "webhook-ns");
        assert_eq!(w["clientConfig"]["service"]["name"], "webhook-svc");
        assert_eq!(w["clientConfig"]["service"]["path"], "/mutate-pods");
        assert_eq!(w["clientConfig"]["service"]["port"], 443);
        assert_eq!(w["clientConfig"]["caBundle"], BASE64_STD.encode(&raw_ca));
        assert_eq!(w["rules"][0]["operations"][0], "CREATE");
        assert_eq!(w["rules"][0]["resources"][0], "pods");
        assert_eq!(w["rules"][0]["scope"], "Namespaced");
        assert_eq!(w["failurePolicy"], "Fail");
        assert_eq!(w["sideEffects"], "None");
        assert_eq!(w["timeoutSeconds"], 10);
        assert_eq!(w["admissionReviewVersions"][0], "v1");
        assert_eq!(w["matchPolicy"], "Equivalent");
        assert_eq!(w["reinvocationPolicy"], "Never");
        assert_eq!(w["objectSelector"]["matchLabels"]["app"], "target");
        assert_eq!(w["matchConditions"][0]["name"], "exclude-system");
    }

    #[test]
    fn decode_validating_webhook_configuration_protobuf_with_url_and_object_selector() {
        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"e2e-validating-webhook");

        let raw_ca = b"-----BEGIN CERTIFICATE-----\nMIIB\x80\xff\n-----END CERTIFICATE-----";
        let mut client_cfg = Vec::new();
        write_bytes_field(&mut client_cfg, 2, raw_ca);
        write_bytes_field(&mut client_cfg, 3, b"https://127.0.0.1:8443/validate");

        let mut lbl_entry = Vec::new();
        write_bytes_field(&mut lbl_entry, 1, b"env");
        write_bytes_field(&mut lbl_entry, 2, b"prod");
        let mut obj_sel = Vec::new();
        write_bytes_field(&mut obj_sel, 1, &lbl_entry);

        let mut mc = Vec::new();
        write_bytes_field(&mut mc, 1, b"only-create");
        write_bytes_field(&mut mc, 2, b"request.operation == 'CREATE'");

        // ValidatingWebhook: 10 = objectSelector, 11 = matchConditions.
        let mut wh = Vec::new();
        write_bytes_field(&mut wh, 1, b"validate.example.com");
        write_bytes_field(&mut wh, 2, &client_cfg);
        write_bytes_field(&mut wh, 4, b"Ignore");
        write_bytes_field(&mut wh, 6, b"None");
        write_bytes_field(&mut wh, 8, b"v1");
        write_bytes_field(&mut wh, 10, &obj_sel);
        write_bytes_field(&mut wh, 11, &mc);

        let mut cfg_raw = Vec::new();
        write_bytes_field(&mut cfg_raw, 1, &meta);
        write_bytes_field(&mut cfg_raw, 2, &wh);

        let wire = wrap_unknown(
            "admissionregistration.k8s.io/v1",
            "ValidatingWebhookConfiguration",
            &cfg_raw,
        );
        let decoded = decode_k8s_protobuf(
            &wire,
            "admissionregistration.k8s.io/v1",
            "ValidatingWebhookConfiguration",
        )
        .expect("ValidatingWebhookConfiguration must decode");

        assert_eq!(decoded["metadata"]["name"], "e2e-validating-webhook");
        let w = &decoded["webhooks"][0];
        assert_eq!(w["clientConfig"]["url"], "https://127.0.0.1:8443/validate");
        assert_eq!(w["clientConfig"]["caBundle"], BASE64_STD.encode(raw_ca));
        assert_eq!(w["objectSelector"]["matchLabels"]["env"], "prod");
        assert_eq!(w["matchConditions"][0]["name"], "only-create");
    }

    #[test]
    fn decodes_flowcontrol_vap_csr_lease_ingress_and_runtimeclass_protobuf() {
        // PriorityLevelConfiguration with spec.limited.nominalConcurrencyShares = 42
        let mut limited = Vec::new();
        write_varint_field(&mut limited, 5, 42);
        let mut plc_spec = Vec::new();
        write_bytes_field(&mut plc_spec, 1, b"Limited");
        write_bytes_field(&mut plc_spec, 2, &limited);
        let mut plc_raw = Vec::new();
        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"plc-1");
        write_bytes_field(&mut plc_raw, 1, &meta);
        write_bytes_field(&mut plc_raw, 2, &plc_spec);
        let plc_env = wrap_unknown(
            "flowcontrol.apiserver.k8s.io/v1",
            "PriorityLevelConfiguration",
            &plc_raw,
        );
        let plc = decode_k8s_protobuf(&plc_env, "", "").unwrap();
        assert_eq!(plc["spec"]["type"], "Limited");
        assert_eq!(plc["spec"]["limited"]["nominalConcurrencyShares"], 42);

        // FlowSchema with spec.matchingPrecedence = 9000
        let mut fs_spec = Vec::new();
        write_varint_field(&mut fs_spec, 2, 9000);
        let mut fs_raw = Vec::new();
        write_bytes_field(&mut fs_raw, 1, &meta);
        write_bytes_field(&mut fs_raw, 2, &fs_spec);
        let fs_env = wrap_unknown("flowcontrol.apiserver.k8s.io/v1", "FlowSchema", &fs_raw);
        let fs = decode_k8s_protobuf(&fs_env, "", "").unwrap();
        assert_eq!(fs["spec"]["matchingPrecedence"], 9000);

        // ValidatingAdmissionPolicyBinding with validationActions = ["Deny"]
        let mut vapb_spec = Vec::new();
        write_bytes_field(&mut vapb_spec, 1, b"my-policy");
        write_bytes_field(&mut vapb_spec, 4, b"Deny");
        let mut vapb_raw = Vec::new();
        write_bytes_field(&mut vapb_raw, 1, &meta);
        write_bytes_field(&mut vapb_raw, 2, &vapb_spec);
        let vapb_env = wrap_unknown(
            "admissionregistration.k8s.io/v1",
            "ValidatingAdmissionPolicyBinding",
            &vapb_raw,
        );
        let vapb = decode_k8s_protobuf(&vapb_env, "", "").unwrap();
        assert_eq!(vapb["spec"]["policyName"], "my-policy");
        assert_eq!(vapb["spec"]["validationActions"][0], "Deny");

        // Lease with pre-1970 MicroTime (0001-01-01T00:00:02.000000Z)
        let mut ts_msg = Vec::new();
        write_varint_field(&mut ts_msg, 1, (-62_135_596_798i64) as u64);
        let mut lease_spec = Vec::new();
        write_bytes_field(&mut lease_spec, 1, b"holder");
        write_varint_field(&mut lease_spec, 2, 30);
        write_bytes_field(&mut lease_spec, 3, &ts_msg);
        let mut lease_raw = Vec::new();
        write_bytes_field(&mut lease_raw, 1, &meta);
        write_bytes_field(&mut lease_raw, 2, &lease_spec);
        let lease_env = wrap_unknown("coordination.k8s.io/v1", "Lease", &lease_raw);
        let lease = decode_k8s_protobuf(&lease_env, "", "").unwrap();
        assert_eq!(lease["spec"]["acquireTime"], "0001-01-01T00:00:02.000000Z");

        // RuntimeClass with overhead.podFixed.cpu = "10m"
        let mut qty = Vec::new();
        write_bytes_field(&mut qty, 1, b"10m");
        let mut entry = Vec::new();
        write_bytes_field(&mut entry, 1, b"cpu");
        write_bytes_field(&mut entry, 2, &qty);
        let mut overhead = Vec::new();
        write_bytes_field(&mut overhead, 1, &entry);
        let mut rc_raw = Vec::new();
        write_bytes_field(&mut rc_raw, 1, &meta);
        write_bytes_field(&mut rc_raw, 2, b"crun");
        write_bytes_field(&mut rc_raw, 3, &overhead);
        let rc_env = wrap_unknown("node.k8s.io/v1", "RuntimeClass", &rc_raw);
        let rc = decode_k8s_protobuf(&rc_env, "", "").unwrap();
        assert_eq!(rc["handler"], "crun");
        assert_eq!(rc["overhead"]["podFixed"]["cpu"], "10m");
    }

    #[test]
    fn decode_batch_v1_job_protobuf_with_indexed_mode_and_success_policy() {
        let meta = pb_object_meta("indexed-sp-job", "default");

        let mut container = Vec::new();
        write_bytes_field(&mut container, 1, b"worker");
        write_bytes_field(&mut container, 2, b"registry.k8s.io/busybox:1.36");
        let mut pod_spec = Vec::new();
        write_bytes_field(&mut pod_spec, 2, &container);
        write_bytes_field(&mut pod_spec, 3, b"Never");
        let mut tpl = Vec::new();
        write_bytes_field(&mut tpl, 2, &pod_spec);

        let mut sp_rule = Vec::new();
        write_bytes_field(&mut sp_rule, 1, b"0,2-3");
        write_varint(&mut sp_rule, 2 << 3);
        write_varint(&mut sp_rule, 2);
        let mut sp = Vec::new();
        write_bytes_field(&mut sp, 1, &sp_rule);

        let mut spec = Vec::new();
        write_varint(&mut spec, 1 << 3);
        write_varint(&mut spec, 3); // parallelism = 3
        write_varint(&mut spec, 2 << 3);
        write_varint(&mut spec, 4); // completions = 4
        write_bytes_field(&mut spec, 6, &tpl);
        write_varint(&mut spec, 7 << 3);
        write_varint(&mut spec, 2); // backoffLimit = 2
        write_bytes_field(&mut spec, 9, b"Indexed");
        write_varint(&mut spec, 10 << 3);
        write_varint(&mut spec, 0); // suspend = false
        write_bytes_field(&mut spec, 16, &sp);

        let mut cond = Vec::new();
        write_bytes_field(&mut cond, 1, b"SuccessCriteriaMet");
        write_bytes_field(&mut cond, 2, b"True");
        write_bytes_field(&mut cond, 5, b"SuccessPolicy");

        let mut start_time = Vec::new();
        write_varint(&mut start_time, 1 << 3);
        write_varint(&mut start_time, 1_766_520_000);

        let mut status = Vec::new();
        write_bytes_field(&mut status, 1, &cond);
        write_bytes_field(&mut status, 2, &start_time);
        write_varint(&mut status, 4 << 3);
        write_varint(&mut status, 1); // active
        write_varint(&mut status, 5 << 3);
        write_varint(&mut status, 2); // succeeded
        write_bytes_field(&mut status, 7, b"0,2");
        write_varint(&mut status, 9 << 3);
        write_varint(&mut status, 1); // ready
        write_varint(&mut status, 11 << 3);
        write_varint(&mut status, 0); // terminating

        let mut job_raw = Vec::new();
        write_bytes_field(&mut job_raw, 1, &meta);
        write_bytes_field(&mut job_raw, 2, &spec);
        write_bytes_field(&mut job_raw, 3, &status);

        let wire = wrap_unknown("batch/v1", "Job", &job_raw);
        let decoded = decode_k8s_protobuf(&wire, "batch/v1", "Job")
            .expect("batch/v1 Job protobuf with successPolicy must decode");

        assert_eq!(decoded["metadata"]["name"], "indexed-sp-job");
        assert_eq!(decoded["spec"]["parallelism"], 3);
        assert_eq!(decoded["spec"]["completions"], 4);
        assert_eq!(decoded["spec"]["backoffLimit"], 2);
        assert_eq!(decoded["spec"]["completionMode"], "Indexed");
        assert_eq!(decoded["spec"]["suspend"], false);
        assert_eq!(
            decoded["spec"]["successPolicy"]["rules"][0]["succeededIndexes"],
            "0,2-3"
        );
        assert_eq!(
            decoded["spec"]["successPolicy"]["rules"][0]["succeededCount"],
            2
        );
        assert_eq!(
            decoded["spec"]["template"]["spec"]["containers"][0]["name"],
            "worker"
        );
        assert_eq!(decoded["status"]["active"], 1);
        assert_eq!(decoded["status"]["succeeded"], 2);
        assert_eq!(decoded["status"]["ready"], 1);
        assert_eq!(decoded["status"]["completedIndexes"], "0,2");
        assert_eq!(
            decoded["status"]["conditions"][0]["type"],
            "SuccessCriteriaMet"
        );
        assert_eq!(
            decoded["status"]["conditions"][0]["reason"],
            "SuccessPolicy"
        );
    }

    #[test]
    fn decode_subject_access_review_and_rules_review_protobuf() {
        let mut ra = Vec::new();
        write_bytes_field(&mut ra, 1, b"default");
        write_bytes_field(&mut ra, 2, b"get");
        write_bytes_field(&mut ra, 5, b"pods");
        write_bytes_field(&mut ra, 7, b"web-0");

        let mut spec = Vec::new();
        write_bytes_field(&mut spec, 1, &ra);
        write_bytes_field(&mut spec, 3, b"alice");
        write_bytes_field(&mut spec, 4, b"devs");

        let mut sar_raw = Vec::new();
        write_bytes_field(&mut sar_raw, 2, &spec);
        let wire = wrap_unknown("authorization.k8s.io/v1", "SubjectAccessReview", &sar_raw);
        let decoded =
            decode_k8s_protobuf(&wire, "authorization.k8s.io/v1", "SubjectAccessReview").unwrap();
        assert_eq!(decoded["spec"]["user"], "alice");
        assert_eq!(decoded["spec"]["groups"][0], "devs");
        assert_eq!(
            decoded["spec"]["resourceAttributes"]["namespace"],
            "default"
        );
        assert_eq!(decoded["spec"]["resourceAttributes"]["verb"], "get");
        assert_eq!(decoded["spec"]["resourceAttributes"]["resource"], "pods");
        assert_eq!(decoded["spec"]["resourceAttributes"]["name"], "web-0");

        let mut rr_spec = Vec::new();
        write_bytes_field(&mut rr_spec, 1, b"kube-system");
        let mut rr_raw = Vec::new();
        write_bytes_field(&mut rr_raw, 2, &rr_spec);
        let rr_wire = wrap_unknown("authorization.k8s.io/v1", "SelfSubjectRulesReview", &rr_raw);
        let rr_decoded = decode_k8s_protobuf(
            &rr_wire,
            "authorization.k8s.io/v1",
            "SelfSubjectRulesReview",
        )
        .unwrap();
        assert_eq!(rr_decoded["spec"]["namespace"], "kube-system");
    }

    #[test]
    fn decode_pod_security_context_env_from_resource_field_and_emptydir() {
        let mut sc = Vec::new();
        write_varint_field(&mut sc, 4, 1000); // runAsUser
        write_varint_field(&mut sc, 5, 1); // runAsNonRoot
        write_varint_field(&mut sc, 6, 1); // readOnlyRootFilesystem
        write_varint_field(&mut sc, 8, 2000); // runAsGroup

        let mut cm_local = Vec::new();
        write_bytes_field(&mut cm_local, 1, b"app-cfg");
        let mut cm_src = Vec::new();
        write_bytes_field(&mut cm_src, 1, &cm_local);
        let mut env_from = Vec::new();
        write_bytes_field(&mut env_from, 1, b"CFG_");
        write_bytes_field(&mut env_from, 2, &cm_src);

        let mut rfr = Vec::new();
        write_bytes_field(&mut rfr, 2, b"limits.cpu");
        let mut vf = Vec::new();
        write_bytes_field(&mut vf, 2, &rfr);
        let mut env_var = Vec::new();
        write_bytes_field(&mut env_var, 1, b"CPU_LIMIT");
        write_bytes_field(&mut env_var, 3, &vf);

        let mut container = Vec::new();
        write_bytes_field(&mut container, 1, b"app");
        write_bytes_field(&mut container, 2, b"busybox");
        write_bytes_field(&mut container, 7, &env_var);
        write_bytes_field(&mut container, 15, &sc);
        write_bytes_field(&mut container, 19, &env_from);

        let mut ed = Vec::new();
        write_bytes_field(&mut ed, 1, b"Memory");
        let mut vol_src = Vec::new();
        write_bytes_field(&mut vol_src, 2, &ed);
        let mut vol = Vec::new();
        write_bytes_field(&mut vol, 1, b"cache");
        write_bytes_field(&mut vol, 2, &vol_src);

        let mut pod_sc = Vec::new();
        write_varint_field(&mut pod_sc, 5, 3000); // fsGroup

        let mut pod_spec = Vec::new();
        write_bytes_field(&mut pod_spec, 1, &vol);
        write_bytes_field(&mut pod_spec, 2, &container);
        write_bytes_field(&mut pod_spec, 14, &pod_sc);

        let mut pod_raw = Vec::new();
        write_bytes_field(&mut pod_raw, 1, &pb_object_meta("sec-pod", "default"));
        write_bytes_field(&mut pod_raw, 2, &pod_spec);

        let wire = wrap_unknown("v1", "Pod", &pod_raw);
        let decoded = decode_k8s_protobuf(&wire, "v1", "Pod").unwrap();
        assert_eq!(decoded["spec"]["securityContext"]["fsGroup"], 3000);
        assert_eq!(
            decoded["spec"]["volumes"][0]["emptyDir"]["medium"],
            "Memory"
        );
        let c = &decoded["spec"]["containers"][0];
        assert_eq!(c["securityContext"]["runAsUser"], 1000);
        assert_eq!(c["securityContext"]["runAsGroup"], 2000);
        assert_eq!(c["securityContext"]["runAsNonRoot"], true);
        assert_eq!(c["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(c["envFrom"][0]["prefix"], "CFG_");
        assert_eq!(c["envFrom"][0]["configMapRef"]["name"], "app-cfg");
        assert_eq!(
            c["env"][0]["valueFrom"]["resourceFieldRef"]["resource"],
            "limits.cpu"
        );
    }

    #[test]
    fn decodes_pod_level_resources_field_40_and_pvc_pv_status_protobuf() {
        // 1. PodSpec.resources (field 40)
        let mut cpu_q = Vec::new();
        write_bytes_field(&mut cpu_q, 1, b"100m");
        let mut cpu_entry = Vec::new();
        write_bytes_field(&mut cpu_entry, 1, b"cpu");
        write_bytes_field(&mut cpu_entry, 2, &cpu_q);
        let mut res_req = Vec::new();
        write_bytes_field(&mut res_req, 1, &cpu_entry); // limits
        write_bytes_field(&mut res_req, 2, &cpu_entry); // requests
        let mut pod_spec = Vec::new();
        write_bytes_field(&mut pod_spec, 40, &res_req);
        let mut pod_raw = Vec::new();
        write_bytes_field(&mut pod_raw, 1, &pb_object_meta("plr-pod", "default"));
        write_bytes_field(&mut pod_raw, 2, &pod_spec);
        let pod_wire = wrap_unknown("v1", "Pod", &pod_raw);
        let pod_val = decode_k8s_protobuf(&pod_wire, "v1", "Pod").unwrap();
        assert_eq!(pod_val["spec"]["resources"]["limits"]["cpu"], "100m");
        assert_eq!(pod_val["spec"]["resources"]["requests"]["cpu"], "100m");

        // 2. PersistentVolumeClaim status.conditions
        let mut cond = Vec::new();
        write_bytes_field(&mut cond, 1, b"StatusUpdated");
        write_bytes_field(&mut cond, 2, b"True");
        write_bytes_field(&mut cond, 5, b"E2E updateStatus");
        write_bytes_field(&mut cond, 6, b"Set from e2e test");
        let mut pvc_status = Vec::new();
        write_bytes_field(&mut pvc_status, 1, b"Pending");
        write_bytes_field(&mut pvc_status, 4, &cond);
        let mut pvc_raw = Vec::new();
        write_bytes_field(&mut pvc_raw, 1, &pb_object_meta("pvc-1", "default"));
        write_bytes_field(&mut pvc_raw, 3, &pvc_status);
        let pvc_wire = wrap_unknown("v1", "PersistentVolumeClaim", &pvc_raw);
        let pvc_val = decode_k8s_protobuf(&pvc_wire, "v1", "PersistentVolumeClaim").unwrap();
        assert_eq!(pvc_val["status"]["phase"], "Pending");
        assert_eq!(pvc_val["status"]["conditions"][0]["type"], "StatusUpdated");
        assert_eq!(
            pvc_val["status"]["conditions"][0]["reason"],
            "E2E updateStatus"
        );

        // 3. PersistentVolume status
        let mut pv_status = Vec::new();
        write_bytes_field(&mut pv_status, 1, b"Available");
        write_bytes_field(&mut pv_status, 2, b"StatusPatched");
        write_bytes_field(&mut pv_status, 3, b"E2E patchStatus");
        let mut pv_raw = Vec::new();
        write_bytes_field(&mut pv_raw, 1, &pb_object_meta("pv-1", ""));
        write_bytes_field(&mut pv_raw, 3, &pv_status);
        let pv_wire = wrap_unknown("v1", "PersistentVolume", &pv_raw);
        let pv_val = decode_k8s_protobuf(&pv_wire, "v1", "PersistentVolume").unwrap();
        assert_eq!(pv_val["status"]["phase"], "Available");
        assert_eq!(pv_val["status"]["message"], "StatusPatched");
        assert_eq!(pv_val["status"]["reason"], "E2E patchStatus");
    }

    #[test]
    fn decodes_statefulset_pdb_rc_and_deployment_rolling_update_protobuf() {
        // StatefulSet: metadata(1), spec(2): replicas(1)=3, serviceName(5)="db"
        let mut sts_spec = Vec::new();
        write_varint_field(&mut sts_spec, 1, 3);
        write_bytes_field(&mut sts_spec, 5, b"db");
        let mut sts_raw = Vec::new();
        write_bytes_field(&mut sts_raw, 1, &pb_object_meta("db", "default"));
        write_bytes_field(&mut sts_raw, 2, &sts_spec);
        let sts = decode_k8s_protobuf(
            &wrap_unknown("apps/v1", "StatefulSet", &sts_raw),
            "apps/v1",
            "StatefulSet",
        )
        .unwrap();
        assert_eq!(sts["spec"]["replicas"], 3);
        assert_eq!(sts["spec"]["serviceName"], "db");

        // PodDisruptionBudget: metadata(1), spec(2): minAvailable(1)=IntOrString(intVal=2)
        let mut ios = Vec::new();
        write_varint_field(&mut ios, 1, 0);
        write_varint_field(&mut ios, 2, 2);
        let mut pdb_spec = Vec::new();
        write_bytes_field(&mut pdb_spec, 1, &ios);
        let mut pdb_raw = Vec::new();
        write_bytes_field(&mut pdb_raw, 1, &pb_object_meta("my-pdb", "default"));
        write_bytes_field(&mut pdb_raw, 2, &pdb_spec);
        let pdb = decode_k8s_protobuf(
            &wrap_unknown("policy/v1", "PodDisruptionBudget", &pdb_raw),
            "policy/v1",
            "PodDisruptionBudget",
        )
        .unwrap();
        assert_eq!(pdb["spec"]["minAvailable"], 2);

        // ReplicationController: metadata(1), spec(2): replicas(1)=2
        let mut rc_spec = Vec::new();
        write_varint_field(&mut rc_spec, 1, 2);
        let mut rc_raw = Vec::new();
        write_bytes_field(&mut rc_raw, 1, &pb_object_meta("my-rc", "default"));
        write_bytes_field(&mut rc_raw, 2, &rc_spec);
        let rc = decode_k8s_protobuf(
            &wrap_unknown("v1", "ReplicationController", &rc_raw),
            "v1",
            "ReplicationController",
        )
        .unwrap();
        assert_eq!(rc["spec"]["replicas"], 2);

        // Deployment with RollingUpdate maxSurge/maxUnavailable
        let mut max_unavail = Vec::new();
        write_varint_field(&mut max_unavail, 1, 1); // String
        write_bytes_field(&mut max_unavail, 3, b"25%");
        let mut ru = Vec::new();
        write_bytes_field(&mut ru, 1, &max_unavail);
        write_bytes_field(&mut ru, 2, &ios);
        let mut strat = Vec::new();
        write_bytes_field(&mut strat, 1, b"RollingUpdate");
        write_bytes_field(&mut strat, 2, &ru);
        let mut dep_spec = Vec::new();
        write_varint_field(&mut dep_spec, 1, 4);
        write_bytes_field(&mut dep_spec, 4, &strat);
        let mut dep_raw = Vec::new();
        write_bytes_field(&mut dep_raw, 1, &pb_object_meta("web", "default"));
        write_bytes_field(&mut dep_raw, 2, &dep_spec);
        let dep = decode_k8s_protobuf(
            &wrap_unknown("apps/v1", "Deployment", &dep_raw),
            "apps/v1",
            "Deployment",
        )
        .unwrap();
        assert_eq!(
            dep["spec"]["strategy"]["rollingUpdate"]["maxUnavailable"],
            "25%"
        );
        assert_eq!(dep["spec"]["strategy"]["rollingUpdate"]["maxSurge"], 2);
    }

    #[test]
    fn decodes_pod_probes_lifecycle_termination_and_ephemeral_containers_protobuf() {
        // ExecAction: command=["cat", "/tmp/health"]
        let mut exec = Vec::new();
        write_bytes_field(&mut exec, 1, b"cat");
        write_bytes_field(&mut exec, 1, b"/tmp/health");
        // ProbeHandler: exec(1)
        let mut ph = Vec::new();
        write_bytes_field(&mut ph, 1, &exec);
        // Probe: handler(1), periodSeconds(4)=5, failureThreshold(6)=2
        let mut probe = Vec::new();
        write_bytes_field(&mut probe, 1, &ph);
        write_varint_field(&mut probe, 4, 5);
        write_varint_field(&mut probe, 6, 2);

        // HTTPGetAction: path(1)="/echo", port(2)=IntOrString(8080)
        let mut port_ios = Vec::new();
        write_varint_field(&mut port_ios, 1, 0);
        write_varint_field(&mut port_ios, 2, 8080);
        let mut http_get = Vec::new();
        write_bytes_field(&mut http_get, 1, b"/echo");
        write_bytes_field(&mut http_get, 2, &port_ios);
        // LifecycleHandler: httpGet(2)
        let mut lh = Vec::new();
        write_bytes_field(&mut lh, 2, &http_get);
        // Lifecycle: postStart(1), preStop(2)
        let mut lc = Vec::new();
        write_bytes_field(&mut lc, 1, &lh);
        write_bytes_field(&mut lc, 2, &lh);

        // Container
        let mut cont = Vec::new();
        write_bytes_field(&mut cont, 1, b"app");
        write_bytes_field(&mut cont, 2, b"busybox");
        write_bytes_field(&mut cont, 10, &probe); // livenessProbe
        write_bytes_field(&mut cont, 11, &probe); // readinessProbe
        write_bytes_field(&mut cont, 12, &lc); // lifecycle
        write_bytes_field(&mut cont, 13, b"/tmp/term-msg"); // terminationMessagePath
        write_bytes_field(&mut cont, 20, b"FallbackToLogsOnError"); // terminationMessagePolicy
        write_bytes_field(&mut cont, 22, &probe); // startupProbe

        // EphemeralContainer: common(1)=Container, targetContainerName(2)="app"
        let mut ec_common = Vec::new();
        write_bytes_field(&mut ec_common, 1, b"dbg");
        write_bytes_field(&mut ec_common, 2, b"busybox");
        let mut ec = Vec::new();
        write_bytes_field(&mut ec, 1, &ec_common);
        write_bytes_field(&mut ec, 2, b"app");

        // PodSpec
        let mut spec = Vec::new();
        write_bytes_field(&mut spec, 2, &cont);
        write_bytes_field(&mut spec, 34, &ec);

        let mut pod_raw = Vec::new();
        write_bytes_field(&mut pod_raw, 1, &pb_object_meta("probe-pod", "default"));
        write_bytes_field(&mut pod_raw, 2, &spec);

        let pod = decode_k8s_protobuf(&wrap_unknown("v1", "Pod", &pod_raw), "v1", "Pod").unwrap();
        let c0 = &pod["spec"]["containers"][0];
        assert_eq!(
            c0["livenessProbe"]["exec"]["command"],
            json!(["cat", "/tmp/health"])
        );
        assert_eq!(c0["livenessProbe"]["periodSeconds"], 5);
        assert_eq!(c0["readinessProbe"]["failureThreshold"], 2);
        assert_eq!(c0["startupProbe"]["exec"]["command"][0], "cat");
        assert_eq!(c0["lifecycle"]["postStart"]["httpGet"]["path"], "/echo");
        assert_eq!(c0["lifecycle"]["preStop"]["httpGet"]["port"], 8080);
        assert_eq!(c0["terminationMessagePath"], "/tmp/term-msg");
        assert_eq!(c0["terminationMessagePolicy"], "FallbackToLogsOnError");
        assert_eq!(pod["spec"]["ephemeralContainers"][0]["name"], "dbg");
        assert_eq!(
            pod["spec"]["ephemeralContainers"][0]["targetContainerName"],
            "app"
        );
    }

    #[test]
    fn decode_probe_omits_zero_threshold_and_period_fields() {
        let mut http = Vec::new();
        write_bytes_field(&mut http, 1, b"/echo?msg=startup");
        let mut port = Vec::new();
        write_varint_field(&mut port, 1, 0);
        write_varint_field(&mut port, 2, 8080);
        write_bytes_field(&mut http, 2, &port);
        let mut handler = Vec::new();
        write_bytes_field(&mut handler, 2, &http);
        let mut probe = Vec::new();
        write_bytes_field(&mut probe, 1, &handler);
        // Proto2 wire-encoded zero defaults for unset int32 fields.
        write_varint_field(&mut probe, 2, 0); // initialDelaySeconds
        write_varint_field(&mut probe, 3, 0); // timeoutSeconds
        write_varint_field(&mut probe, 4, 0); // periodSeconds
        write_varint_field(&mut probe, 5, 0); // successThreshold
        write_varint_field(&mut probe, 6, 0); // failureThreshold

        let decoded = decode_probe(&probe).unwrap();
        assert_eq!(decoded["httpGet"]["path"], "/echo?msg=startup");
        assert_eq!(decoded["httpGet"]["port"], 8080);
        assert!(decoded.get("initialDelaySeconds").is_none());
        assert!(decoded.get("timeoutSeconds").is_none());
        assert!(decoded.get("periodSeconds").is_none());
        assert!(decoded.get("successThreshold").is_none());
        assert!(decoded.get("failureThreshold").is_none());
    }

    #[test]
    fn decodes_limit_range_and_events_v1_and_core_event_series_protobuf() {
        // LimitRange with spec.limits[0] { type: "Container", default: { cpu: "500m" }, defaultRequest: { memory: "128Mi" } }
        let mut qty_cpu = Vec::new();
        write_bytes_field(&mut qty_cpu, 1, b"500m");
        let mut map_cpu = Vec::new();
        write_bytes_field(&mut map_cpu, 1, b"cpu");
        write_bytes_field(&mut map_cpu, 2, &qty_cpu);

        let mut qty_mem = Vec::new();
        write_bytes_field(&mut qty_mem, 1, b"128Mi");
        let mut map_mem = Vec::new();
        write_bytes_field(&mut map_mem, 1, b"memory");
        write_bytes_field(&mut map_mem, 2, &qty_mem);

        let mut item = Vec::new();
        write_bytes_field(&mut item, 1, b"Container");
        write_bytes_field(&mut item, 4, &map_cpu);
        write_bytes_field(&mut item, 5, &map_mem);

        let mut lr_spec = Vec::new();
        write_bytes_field(&mut lr_spec, 1, &item);

        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"my-limits");

        let mut lr_raw = Vec::new();
        write_bytes_field(&mut lr_raw, 1, &meta);
        write_bytes_field(&mut lr_raw, 2, &lr_spec);

        let lr = decode_k8s_protobuf(
            &wrap_unknown("v1", "LimitRange", &lr_raw),
            "v1",
            "LimitRange",
        )
        .unwrap();
        assert_eq!(lr["metadata"]["name"], "my-limits");
        assert_eq!(lr["spec"]["limits"][0]["type"], "Container");
        assert_eq!(lr["spec"]["limits"][0]["default"]["cpu"], "500m");
        assert_eq!(lr["spec"]["limits"][0]["defaultRequest"]["memory"], "128Mi");

        // v1.Event with series { count: 100, lastObservedTime: 1505828956s }
        let mut mt = Vec::new();
        write_varint(&mut mt, 1 << 3);
        write_varint(&mut mt, 1505828956);
        let mut series = Vec::new();
        write_varint(&mut series, 1 << 3);
        write_varint(&mut series, 100);
        write_bytes_field(&mut series, 2, &mt);

        let mut ev_raw = Vec::new();
        write_bytes_field(&mut ev_raw, 1, &meta);
        write_bytes_field(&mut ev_raw, 3, b"Test");
        write_bytes_field(&mut ev_raw, 9, b"Normal");
        write_bytes_field(&mut ev_raw, 11, &series);

        let ev = decode_k8s_protobuf(&wrap_unknown("v1", "Event", &ev_raw), "v1", "Event").unwrap();
        assert_eq!(ev["series"]["count"], 100);
        assert!(
            ev["series"]["lastObservedTime"]
                .as_str()
                .unwrap()
                .starts_with("2017-09-19T13:49:16")
        );

        // events.k8s.io/v1.Event with regarding + note + reportingController
        let mut obj_ref = Vec::new();
        write_bytes_field(&mut obj_ref, 1, b"Pod");
        write_bytes_field(&mut obj_ref, 2, b"default");
        write_bytes_field(&mut obj_ref, 3, b"pod-1");
        let mut ev1_raw = Vec::new();
        write_bytes_field(&mut ev1_raw, 1, &meta);
        write_bytes_field(&mut ev1_raw, 4, b"my-controller");
        write_bytes_field(&mut ev1_raw, 7, b"Started");
        write_bytes_field(&mut ev1_raw, 8, &obj_ref);
        write_bytes_field(&mut ev1_raw, 10, b"Container started");
        write_bytes_field(&mut ev1_raw, 11, b"Normal");

        let ev1 = decode_k8s_protobuf(
            &wrap_unknown("events.k8s.io/v1", "Event", &ev1_raw),
            "events.k8s.io/v1",
            "Event",
        )
        .unwrap();
        assert_eq!(ev1["reportingController"], "my-controller");
        assert_eq!(ev1["regarding"]["name"], "pod-1");
        assert_eq!(ev1["note"], "Container started");
    }

    #[test]
    fn decodes_downward_api_volume_field_16_with_field_and_resource_refs_and_modes() {
        let mut fr = Vec::new();
        write_bytes_field(&mut fr, 1, b"v1");
        write_bytes_field(&mut fr, 2, b"metadata.name");
        let mut item1 = Vec::new();
        write_bytes_field(&mut item1, 1, b"podname");
        write_bytes_field(&mut item1, 2, &fr);
        write_varint(&mut item1, 4 << 3);
        write_varint(&mut item1, 0o400);

        let mut rfr = Vec::new();
        write_bytes_field(&mut rfr, 1, b"app");
        write_bytes_field(&mut rfr, 2, b"limits.cpu");
        let mut item2 = Vec::new();
        write_bytes_field(&mut item2, 1, b"cpu_limit");
        write_bytes_field(&mut item2, 3, &rfr);

        let mut dapi = Vec::new();
        write_bytes_field(&mut dapi, 1, &item1);
        write_bytes_field(&mut dapi, 1, &item2);
        write_varint(&mut dapi, 2 << 3);
        write_varint(&mut dapi, 0o444);

        let mut vsrc = Vec::new();
        write_bytes_field(&mut vsrc, 16, &dapi);

        let mut vol = Vec::new();
        write_bytes_field(&mut vol, 1, b"podinfo");
        write_bytes_field(&mut vol, 2, &vsrc);

        let mut spec = Vec::new();
        write_bytes_field(&mut spec, 1, &vol);

        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"dapi-pod");

        let mut pod_raw = Vec::new();
        write_bytes_field(&mut pod_raw, 1, &meta);
        write_bytes_field(&mut pod_raw, 2, &spec);

        let pod = decode_k8s_protobuf(&wrap_unknown("v1", "Pod", &pod_raw), "v1", "Pod").unwrap();
        let d = &pod["spec"]["volumes"][0]["downwardAPI"];
        assert_eq!(d["defaultMode"], 0o444);
        assert_eq!(d["items"][0]["path"], "podname");
        assert_eq!(d["items"][0]["fieldRef"]["fieldPath"], "metadata.name");
        assert_eq!(d["items"][0]["mode"], 0o400);
        assert_eq!(d["items"][1]["path"], "cpu_limit");
        assert_eq!(d["items"][1]["resourceFieldRef"]["containerName"], "app");
        assert_eq!(d["items"][1]["resourceFieldRef"]["resource"], "limits.cpu");
    }

    #[test]
    fn decodes_pod_host_aliases_protobuf() {
        let mut ha = Vec::new();
        write_bytes_field(&mut ha, 1, b"123.45.67.89");
        write_bytes_field(&mut ha, 2, b"foo");
        write_bytes_field(&mut ha, 2, b"bar");

        let mut spec = Vec::new();
        write_bytes_field(&mut spec, 23, &ha);

        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"ha-pod");

        let mut pod_raw = Vec::new();
        write_bytes_field(&mut pod_raw, 1, &meta);
        write_bytes_field(&mut pod_raw, 2, &spec);

        let pod = decode_k8s_protobuf(&wrap_unknown("v1", "Pod", &pod_raw), "v1", "Pod").unwrap();
        assert_eq!(pod["spec"]["hostAliases"][0]["ip"], "123.45.67.89");
        assert_eq!(
            pod["spec"]["hostAliases"][0]["hostnames"],
            json!(["foo", "bar"])
        );
    }

    #[test]
    fn decodes_cluster_trust_bundle_projection_path_and_optional() {
        // ClusterTrustBundleProjection: 1=name, 2=signerName, 4=path (bytes), 5=optional (varint)
        let mut ctb = Vec::new();
        write_bytes_field(&mut ctb, 1, b"bundle-a");
        write_bytes_field(&mut ctb, 4, b"trust-anchors.pem");
        write_varint(&mut ctb, 5 << 3);
        write_varint(&mut ctb, 1);

        let mut vp = Vec::new();
        write_bytes_field(&mut vp, 5, &ctb);

        let mut proj = Vec::new();
        write_bytes_field(&mut proj, 1, &vp);

        let mut vs = Vec::new();
        write_bytes_field(&mut vs, 26, &proj);

        let mut vol = Vec::new();
        write_bytes_field(&mut vol, 1, b"ctb-vol");
        write_bytes_field(&mut vol, 2, &vs);

        let mut pod_spec = Vec::new();
        write_bytes_field(&mut pod_spec, 1, &vol);

        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"pod-ctb");

        let mut pod_raw = Vec::new();
        write_bytes_field(&mut pod_raw, 1, &meta);
        write_bytes_field(&mut pod_raw, 2, &pod_spec);

        let mut tm = Vec::new();
        write_bytes_field(&mut tm, 1, b"v1");
        write_bytes_field(&mut tm, 2, b"Pod");
        let mut unk = Vec::new();
        write_bytes_field(&mut unk, 1, &tm);
        write_bytes_field(&mut unk, 2, &pod_raw);
        let mut body = b"k8s\x00".to_vec();
        body.extend_from_slice(&unk);

        let decoded = decode_k8s_protobuf(&body, "v1", "Pod").unwrap();
        let ctb_val =
            &decoded["spec"]["volumes"][0]["projected"]["sources"][0]["clusterTrustBundle"];
        assert_eq!(ctb_val["name"], "bundle-a");
        assert_eq!(ctb_val["path"], "trust-anchors.pem");
        assert_eq!(ctb_val["optional"], true);
    }

    #[test]
    fn decodes_csr_spec_and_approval_condition_wire_numbers() {
        // CertificateSigningRequestSpec: 1=request, 2=username, 3=uid, 4=groups, 5=usages, 7=signerName
        let mut spec = Vec::new();
        write_bytes_field(&mut spec, 1, b"CSR-BYTES");
        write_bytes_field(&mut spec, 2, b"system:admin");
        write_bytes_field(&mut spec, 3, b"uid-1");
        write_bytes_field(&mut spec, 4, b"system:masters");
        write_bytes_field(&mut spec, 5, b"client auth");
        write_bytes_field(&mut spec, 7, b"example.com/signer");

        // CertificateSigningRequestCondition: 1=type, 2=reason, 3=message, 6=status ("True")
        let mut cond = Vec::new();
        write_bytes_field(&mut cond, 1, b"Approved");
        write_bytes_field(&mut cond, 2, b"E2E");
        write_bytes_field(&mut cond, 3, b"Set from test");
        write_bytes_field(&mut cond, 6, b"True");

        let mut status = Vec::new();
        write_bytes_field(&mut status, 1, &cond);

        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"test-csr");

        let mut csr_raw = Vec::new();
        write_bytes_field(&mut csr_raw, 1, &meta);
        write_bytes_field(&mut csr_raw, 2, &spec);
        write_bytes_field(&mut csr_raw, 3, &status);

        let mut tm = Vec::new();
        write_bytes_field(&mut tm, 1, b"certificates.k8s.io/v1");
        write_bytes_field(&mut tm, 2, b"CertificateSigningRequest");
        let mut unk = Vec::new();
        write_bytes_field(&mut unk, 1, &tm);
        write_bytes_field(&mut unk, 2, &csr_raw);
        let mut body = b"k8s\x00".to_vec();
        body.extend_from_slice(&unk);

        let decoded =
            decode_k8s_protobuf(&body, "certificates.k8s.io/v1", "CertificateSigningRequest")
                .unwrap();
        assert_eq!(decoded["spec"]["username"], "system:admin");
        assert_eq!(decoded["spec"]["uid"], "uid-1");
        assert_eq!(decoded["spec"]["groups"][0], "system:masters");
        assert_eq!(decoded["spec"]["usages"][0], "client auth");
        assert_eq!(decoded["spec"]["signerName"], "example.com/signer");
        assert_eq!(decoded["status"]["conditions"][0]["type"], "Approved");
        assert_eq!(decoded["status"]["conditions"][0]["status"], "True");
    }
    #[test]
    fn decodes_service_status_load_balancer_and_conditions_protobuf() {
        let mut ing_raw = Vec::new();
        write_bytes_field(&mut ing_raw, 1, b"203.0.113.1");
        let mut lb_raw = Vec::new();
        write_bytes_field(&mut lb_raw, 1, &ing_raw);

        let mut cond_raw = Vec::new();
        write_bytes_field(&mut cond_raw, 1, b"StatusUpdate");
        write_bytes_field(&mut cond_raw, 2, b"True");
        write_bytes_field(&mut cond_raw, 5, b"E2E");
        write_bytes_field(&mut cond_raw, 6, b"Set from e2e test");

        let mut status_raw = Vec::new();
        write_bytes_field(&mut status_raw, 1, &lb_raw);
        write_bytes_field(&mut status_raw, 2, &cond_raw);

        let mut meta_raw = Vec::new();
        write_bytes_field(&mut meta_raw, 1, b"test-svc");
        write_bytes_field(&mut meta_raw, 3, b"default");

        let mut svc_raw = Vec::new();
        write_bytes_field(&mut svc_raw, 1, &meta_raw);
        write_bytes_field(&mut svc_raw, 3, &status_raw);

        let mut tm = Vec::new();
        write_bytes_field(&mut tm, 1, b"v1");
        write_bytes_field(&mut tm, 2, b"Service");
        let mut unk = Vec::new();
        write_bytes_field(&mut unk, 1, &tm);
        write_bytes_field(&mut unk, 2, &svc_raw);
        let mut env = b"k8s\0".to_vec();
        env.extend_from_slice(&unk);

        let v = decode_request_body(
            Some("application/vnd.kubernetes.protobuf"),
            &env,
            "v1",
            "Service",
        )
        .unwrap();
        assert_eq!(
            v["status"]["loadBalancer"]["ingress"][0]["ip"],
            "203.0.113.1"
        );
        assert_eq!(v["status"]["conditions"][0]["type"], "StatusUpdate");
        assert_eq!(v["status"]["conditions"][0]["status"], "True");
        assert_eq!(v["status"]["conditions"][0]["reason"], "E2E");
        assert_eq!(v["status"]["conditions"][0]["message"], "Set from e2e test");
    }

    #[test]
    fn decodes_statefulset_status_conditions_protobuf() {
        let mut cond_raw = Vec::new();
        write_bytes_field(&mut cond_raw, 1, b"StatusUpdate");
        write_bytes_field(&mut cond_raw, 2, b"True");
        write_bytes_field(&mut cond_raw, 4, b"E2E");
        write_bytes_field(&mut cond_raw, 5, b"Set from e2e test");

        let mut status_raw = Vec::new();
        write_varint_field(&mut status_raw, 2, 1);
        write_varint_field(&mut status_raw, 9, 2);
        write_bytes_field(&mut status_raw, 10, &cond_raw);
        write_varint_field(&mut status_raw, 11, 1);

        let mut meta_raw = Vec::new();
        write_bytes_field(&mut meta_raw, 1, b"ss");
        write_bytes_field(&mut meta_raw, 3, b"default");

        let mut sts_raw = Vec::new();
        write_bytes_field(&mut sts_raw, 1, &meta_raw);
        write_bytes_field(&mut sts_raw, 3, &status_raw);

        let mut tm = Vec::new();
        write_bytes_field(&mut tm, 1, b"apps/v1");
        write_bytes_field(&mut tm, 2, b"StatefulSet");
        let mut unk = Vec::new();
        write_bytes_field(&mut unk, 1, &tm);
        write_bytes_field(&mut unk, 2, &sts_raw);
        let mut env = b"k8s\0".to_vec();
        env.extend_from_slice(&unk);

        let v = decode_request_body(
            Some("application/vnd.kubernetes.protobuf"),
            &env,
            "apps/v1",
            "StatefulSet",
        )
        .unwrap();
        assert_eq!(v["status"]["replicas"], 1);
        assert_eq!(v["status"]["collisionCount"], 2);
        assert_eq!(v["status"]["availableReplicas"], 1);
        assert_eq!(v["status"]["conditions"][0]["type"], "StatusUpdate");
        assert_eq!(v["status"]["conditions"][0]["status"], "True");
        assert_eq!(v["status"]["conditions"][0]["reason"], "E2E");
        assert_eq!(v["status"]["conditions"][0]["message"], "Set from e2e test");
    }

    #[test]
    fn decodes_owner_reference_protobuf_wire_numbers() {
        // metav1.OwnerReference: 1=kind, 3=name, 4=uid, 5=apiVersion, 6=controller, 7=blockOwnerDeletion
        let mut or_raw = Vec::new();
        write_bytes_field(&mut or_raw, 1, b"ReplicaSet");
        write_bytes_field(&mut or_raw, 3, b"rs-demo");
        write_bytes_field(&mut or_raw, 4, b"uid-rs-1");
        write_bytes_field(&mut or_raw, 5, b"apps/v1");
        write_varint_field(&mut or_raw, 6, 1);
        write_varint_field(&mut or_raw, 7, 1);

        let mut meta_raw = Vec::new();
        write_bytes_field(&mut meta_raw, 1, b"pod-1");
        write_bytes_field(&mut meta_raw, 3, b"default");
        write_bytes_field(&mut meta_raw, 13, &or_raw);

        let mut pod_raw = Vec::new();
        write_bytes_field(&mut pod_raw, 1, &meta_raw);

        let mut tm = Vec::new();
        write_bytes_field(&mut tm, 1, b"v1");
        write_bytes_field(&mut tm, 2, b"Pod");
        let mut unk = Vec::new();
        write_bytes_field(&mut unk, 1, &tm);
        write_bytes_field(&mut unk, 2, &pod_raw);
        let mut env = b"k8s\0".to_vec();
        env.extend_from_slice(&unk);

        let v = decode_request_body(
            Some("application/vnd.kubernetes.protobuf"),
            &env,
            "v1",
            "Pod",
        )
        .unwrap();
        let oref = &v["metadata"]["ownerReferences"][0];
        assert_eq!(oref["apiVersion"], "apps/v1");
        assert_eq!(oref["kind"], "ReplicaSet");
        assert_eq!(oref["name"], "rs-demo");
        assert_eq!(oref["uid"], "uid-rs-1");
        assert_eq!(oref["controller"], true);
        assert_eq!(oref["blockOwnerDeletion"], true);
    }

    #[test]
    fn decodes_crd_conversion_webhook_and_selectable_fields() {
        let mut sf1 = Vec::new();
        write_bytes_field(&mut sf1, 1, b".hostPort");

        let mut ver = Vec::new();
        write_bytes_field(&mut ver, 1, b"v1");
        write_varint_field(&mut ver, 2, 1);
        write_varint_field(&mut ver, 3, 1);
        write_bytes_field(&mut ver, 9, &sf1);

        let mut svc = Vec::new();
        write_bytes_field(&mut svc, 1, b"crd-webhook-ns");
        write_bytes_field(&mut svc, 2, b"e2e-test-crd-conversion-webhook");
        write_bytes_field(&mut svc, 3, b"/crdconvert");
        write_varint_field(&mut svc, 4, 443);

        let mut cc = Vec::new();
        write_bytes_field(&mut cc, 2, &svc);
        write_bytes_field(&mut cc, 3, b"PEM-CERT-BYTES");

        let mut wh = Vec::new();
        write_bytes_field(&mut wh, 1, &cc);
        write_bytes_field(&mut wh, 2, b"v1");

        let mut conv = Vec::new();
        write_bytes_field(&mut conv, 1, b"Webhook");
        write_bytes_field(&mut conv, 2, &wh);

        let mut names = Vec::new();
        write_bytes_field(&mut names, 1, b"e2e-test-crds");
        write_bytes_field(&mut names, 4, b"E2eTestCrd");

        let mut spec = Vec::new();
        write_bytes_field(&mut spec, 1, b"stable.example.com");
        write_bytes_field(&mut spec, 3, &names);
        write_bytes_field(&mut spec, 4, b"Namespaced");
        write_bytes_field(&mut spec, 7, &ver);
        write_bytes_field(&mut spec, 9, &conv);

        let mut crd_raw = Vec::new();
        write_bytes_field(
            &mut crd_raw,
            1,
            &pb_object_meta("e2e-test-crds.stable.example.com", ""),
        );
        write_bytes_field(&mut crd_raw, 2, &spec);

        let val = decode_k8s_protobuf(
            &wrap_unknown(
                "apiextensions.k8s.io/v1",
                "CustomResourceDefinition",
                &crd_raw,
            ),
            "apiextensions.k8s.io/v1",
            "CustomResourceDefinition",
        )
        .unwrap();
        assert_eq!(val["spec"]["conversion"]["strategy"], "Webhook");
        assert_eq!(
            val["spec"]["conversion"]["webhook"]["clientConfig"]["service"]["name"],
            "e2e-test-crd-conversion-webhook"
        );
        assert_eq!(
            val["spec"]["conversion"]["webhook"]["clientConfig"]["service"]["path"],
            "/crdconvert"
        );
        assert_eq!(
            val["spec"]["conversion"]["webhook"]["clientConfig"]["service"]["port"],
            443
        );
        assert_eq!(
            val["spec"]["conversion"]["webhook"]["clientConfig"]["caBundle"],
            BASE64_STD.encode(b"PEM-CERT-BYTES")
        );
        assert_eq!(
            val["spec"]["conversion"]["webhook"]["conversionReviewVersions"],
            json!(["v1"])
        );
        assert_eq!(
            val["spec"]["versions"][0]["selectableFields"][0]["jsonPath"],
            ".hostPort"
        );
    }

    #[test]
    fn decodes_namespace_status_conditions_protobuf() {
        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"ns-status-test");

        let mut ts = Vec::new();
        write_varint_field(&mut ts, 1, 1_700_000_000);

        let mut cond = Vec::new();
        write_bytes_field(&mut cond, 1, b"StatusUpdate");
        write_bytes_field(&mut cond, 2, b"True");
        write_bytes_field(&mut cond, 4, &ts);
        write_bytes_field(&mut cond, 5, b"E2E");
        write_bytes_field(&mut cond, 6, b"Updated by test");

        let mut status = Vec::new();
        write_bytes_field(&mut status, 1, b"Active");
        write_bytes_field(&mut status, 2, &cond);

        let mut raw = Vec::new();
        write_bytes_field(&mut raw, 1, &meta);
        write_bytes_field(&mut raw, 3, &status);

        let env = wrap_unknown("v1", "Namespace", &raw);
        let val = decode_request_body(Some(K8S_PROTOBUF_CONTENT_TYPE), &env, "v1", "Namespace")
            .expect("decode Namespace with status.conditions");
        assert_eq!(val["status"]["phase"], "Active");
        let conds = val["status"]["conditions"]
            .as_array()
            .expect("conditions array");
        assert_eq!(conds.len(), 1);
        assert_eq!(conds[0]["type"], "StatusUpdate");
        assert_eq!(conds[0]["status"], "True");
        assert_eq!(conds[0]["reason"], "E2E");
        assert_eq!(conds[0]["message"], "Updated by test");
        assert!(
            conds[0]["lastTransitionTime"]
                .as_str()
                .unwrap()
                .starts_with("2023-11-14T")
        );
    }
    #[test]
    fn decode_restricted_pod_security_context_capabilities_and_seccomp() {
        let mut caps = Vec::new();
        write_bytes_field(&mut caps, 1, b"NET_BIND_SERVICE");
        write_bytes_field(&mut caps, 2, b"ALL");

        let mut seccomp = Vec::new();
        write_bytes_field(&mut seccomp, 1, b"RuntimeDefault");

        let mut apparmor = Vec::new();
        write_bytes_field(&mut apparmor, 1, b"RuntimeDefault");

        let mut selinux = Vec::new();
        write_bytes_field(&mut selinux, 4, b"s0:c123,c456");

        let mut csc = Vec::new();
        write_bytes_field(&mut csc, 1, &caps);
        write_varint_field(&mut csc, 5, 1); // runAsNonRoot
        write_varint_field(&mut csc, 7, 0); // allowPrivilegeEscalation = false
        write_bytes_field(&mut csc, 3, &selinux);
        write_bytes_field(&mut csc, 11, &seccomp);
        write_bytes_field(&mut csc, 12, &apparmor);

        let mut container = Vec::new();
        write_bytes_field(&mut container, 1, b"pause");
        write_bytes_field(&mut container, 2, b"registry.k8s.io/pause:3.10");
        write_bytes_field(&mut container, 15, &csc);

        let mut psc = Vec::new();
        write_varint_field(&mut psc, 3, 1); // runAsNonRoot
        write_bytes_field(&mut psc, 10, &seccomp);
        write_bytes_field(&mut psc, 11, &apparmor);

        let mut spec = Vec::new();
        write_bytes_field(&mut spec, 2, &container);
        write_bytes_field(&mut spec, 14, &psc);

        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"restricted-pod");
        write_bytes_field(&mut meta, 3, b"pods-test");

        let mut pod_raw = Vec::new();
        write_bytes_field(&mut pod_raw, 1, &meta);
        write_bytes_field(&mut pod_raw, 2, &spec);

        let wire = wrap_unknown("v1", "Pod", &pod_raw);
        let decoded = decode_k8s_protobuf(&wire, "v1", "Pod").unwrap();
        let c = &decoded["spec"]["containers"][0];
        assert_eq!(c["securityContext"]["capabilities"]["drop"], json!(["ALL"]));
        assert_eq!(
            c["securityContext"]["capabilities"]["add"],
            json!(["NET_BIND_SERVICE"])
        );
        assert_eq!(c["securityContext"]["allowPrivilegeEscalation"], false);
        assert_eq!(c["securityContext"]["runAsNonRoot"], true);
        assert_eq!(
            c["securityContext"]["seccompProfile"]["type"],
            "RuntimeDefault"
        );
        assert_eq!(
            c["securityContext"]["appArmorProfile"]["type"],
            "RuntimeDefault"
        );
        assert_eq!(
            c["securityContext"]["seLinuxOptions"]["level"],
            "s0:c123,c456"
        );
        assert_eq!(
            decoded["spec"]["securityContext"]["seccompProfile"]["type"],
            "RuntimeDefault"
        );
        assert_eq!(
            decoded["spec"]["securityContext"]["appArmorProfile"]["type"],
            "RuntimeDefault"
        );
    }

    #[test]
    fn decodes_priority_class_protobuf_including_negative_values() {
        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"high-priority");

        let mut body = Vec::new();
        write_bytes_field(&mut body, 1, &meta);
        write_varint_field(&mut body, 2, 1_000_000u64);
        write_varint_field(&mut body, 3, 1);
        write_bytes_field(&mut body, 4, b"High priority workloads");
        write_bytes_field(&mut body, 5, b"Never");

        let env = wrap_unknown("scheduling.k8s.io/v1", "PriorityClass", &body);
        let decoded = decode_k8s_protobuf(&env, "scheduling.k8s.io/v1", "PriorityClass").unwrap();
        assert_eq!(decoded["metadata"]["name"], "high-priority");
        assert_eq!(decoded["value"], 1_000_000);
        assert_eq!(decoded["globalDefault"], true);
        assert_eq!(decoded["description"], "High priority workloads");
        assert_eq!(decoded["preemptionPolicy"], "Never");

        // Negative int32 value
        let mut neg_body = Vec::new();
        write_bytes_field(&mut neg_body, 1, &meta);
        write_varint_field(&mut neg_body, 2, (-500i32 as i64) as u64);
        let neg_env = wrap_unknown("scheduling.k8s.io/v1", "PriorityClass", &neg_body);
        let neg_decoded =
            decode_k8s_protobuf(&neg_env, "scheduling.k8s.io/v1", "PriorityClass").unwrap();
        assert_eq!(neg_decoded["value"], -500);
    }

    #[test]
    fn decodes_node_status_capacity_allocatable_and_conditions() {
        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"worker-1");

        let mut q5 = Vec::new();
        write_bytes_field(&mut q5, 1, b"5");
        let mut cap_entry = Vec::new();
        write_bytes_field(&mut cap_entry, 1, b"example.com/foo");
        write_bytes_field(&mut cap_entry, 2, &q5);

        let mut cond = Vec::new();
        write_bytes_field(&mut cond, 1, b"Ready");
        write_bytes_field(&mut cond, 2, b"True");
        write_bytes_field(&mut cond, 5, b"KubeletReady");

        let mut status = Vec::new();
        write_bytes_field(&mut status, 1, &cap_entry);
        write_bytes_field(&mut status, 2, &cap_entry);
        write_bytes_field(&mut status, 4, &cond);

        let mut body = Vec::new();
        write_bytes_field(&mut body, 1, &meta);
        write_bytes_field(&mut body, 3, &status);

        let env = wrap_unknown("v1", "Node", &body);
        let decoded = decode_k8s_protobuf(&env, "v1", "Node").unwrap();
        assert_eq!(decoded["metadata"]["name"], "worker-1");
        assert_eq!(decoded["status"]["capacity"]["example.com/foo"], "5");
        assert_eq!(decoded["status"]["allocatable"]["example.com/foo"], "5");
        assert_eq!(decoded["status"]["conditions"][0]["type"], "Ready");
        assert_eq!(decoded["status"]["conditions"][0]["status"], "True");
    }

    #[test]
    fn decodes_daemonset_status_conditions_and_collision_count() {
        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, b"daemon-set");
        write_bytes_field(&mut meta, 3, b"daemonsets-1");

        let mut cond = Vec::new();
        write_bytes_field(&mut cond, 1, b"StatusUpdate");
        write_bytes_field(&mut cond, 2, b"True");
        write_bytes_field(&mut cond, 4, b"E2E");
        write_bytes_field(&mut cond, 5, b"Set from e2e test");

        let mut status = Vec::new();
        write_varint_field(&mut status, 3, 2); // desiredNumberScheduled
        write_varint_field(&mut status, 9, 1); // collisionCount
        write_bytes_field(&mut status, 10, &cond); // conditions

        let mut body = Vec::new();
        write_bytes_field(&mut body, 1, &meta);
        write_bytes_field(&mut body, 3, &status);

        let env = wrap_unknown("apps/v1", "DaemonSet", &body);
        let decoded = decode_k8s_protobuf(&env, "apps/v1", "DaemonSet").unwrap();
        assert_eq!(decoded["status"]["desiredNumberScheduled"], 2);
        assert_eq!(decoded["status"]["collisionCount"], 1);
        assert_eq!(decoded["status"]["conditions"][0]["type"], "StatusUpdate");
        assert_eq!(decoded["status"]["conditions"][0]["status"], "True");
        assert_eq!(decoded["status"]["conditions"][0]["reason"], "E2E");
        assert_eq!(
            decoded["status"]["conditions"][0]["message"],
            "Set from e2e test"
        );
    }

    #[test]
    fn decode_volume_image_volume_source() {
        let mut img_src = Vec::new();
        write_bytes_field(
            &mut img_src,
            1,
            b"registry.k8s.io/e2e-test-images/agnhost:2.68.0",
        );
        write_bytes_field(&mut img_src, 2, b"Always");
        let mut vol_src = Vec::new();
        write_bytes_field(&mut vol_src, 30, &img_src);
        let mut vol = Vec::new();
        write_bytes_field(&mut vol, 1, b"volume");
        write_bytes_field(&mut vol, 2, &vol_src);
        let decoded = decode_volume(&vol).unwrap();
        assert_eq!(decoded["name"], "volume");
        assert_eq!(
            decoded["image"]["reference"],
            "registry.k8s.io/e2e-test-images/agnhost:2.68.0"
        );
        assert_eq!(decoded["image"]["pullPolicy"], "Always");
    }
}
