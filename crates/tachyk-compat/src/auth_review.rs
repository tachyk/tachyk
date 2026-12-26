use aws_lc_rs::{hmac, rand as aws_rand};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tachyk_security::rbac::{RbacEngine, Verb};

const DEFAULT_ISSUER: &str = "https://kubernetes.default.svc.cluster.local";
const DEFAULT_EXPIRATION_SECS: i64 = 3600;
const MIN_EXPIRATION_SECS: i64 = 600;
const MAX_EXPIRATION_SECS: i64 = 4_294_967_296;

/// Signs compact ServiceAccount JWT tokens using HMAC-SHA256 via `aws-lc-rs`.
pub(crate) struct TokenSigner {
    key: hmac::Key,
    issuer: String,
}

impl TokenSigner {
    pub(crate) fn new_random() -> Self {
        let mut secret = [0u8; 32];
        if aws_rand::fill(&mut secret).is_err() {
            // Deterministic fallback only if OS CSPRNG fails.
            for (i, b) in secret.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31).wrapping_add(17);
            }
        }
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            issuer: DEFAULT_ISSUER.to_string(),
        }
    }

    pub(crate) fn sign_jwt(&self, payload: &Value) -> String {
        let header = json!({
            "alg": "HS256",
            "typ": "JWT",
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap_or_default());
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap_or_default());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let tag = hmac::sign(&self.key, signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(tag.as_ref());
        format!("{signing_input}.{sig_b64}")
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sign_sa_token(
        &self,
        namespace: &str,
        sa_name: &str,
        sa_uid: &str,
        pod_name: Option<&str>,
        pod_uid: Option<&str>,
        audience: Option<&str>,
        expiration_seconds: Option<i64>,
    ) -> String {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let ttl = expiration_seconds
            .unwrap_or(DEFAULT_EXPIRATION_SECS)
            .clamp(MIN_EXPIRATION_SECS, MAX_EXPIRATION_SECS);
        let exp_secs = now_secs.saturating_add(ttl);
        let aud = audience
            .filter(|a| !a.is_empty())
            .unwrap_or(&self.issuer)
            .to_string();
        let mut k8s_claim = json!({
            "namespace": namespace,
            "serviceaccount": {
                "name": sa_name,
                "uid": sa_uid,
            }
        });
        if let Some(pn) = pod_name
            && !pn.is_empty()
            && let Some(obj) = k8s_claim.as_object_mut()
        {
            obj.insert(
                "pod".to_string(),
                json!({
                    "name": pn,
                    "uid": pod_uid.unwrap_or(""),
                }),
            );
        }
        let payload = json!({
            "aud": [aud],
            "exp": exp_secs,
            "iat": now_secs,
            "iss": self.issuer,
            "kubernetes.io": k8s_claim,
            "nbf": now_secs,
            "sub": format!("system:serviceaccount:{namespace}:{sa_name}"),
        });
        self.sign_jwt(&payload)
    }

    pub(crate) fn verify_jwt(&self, token: &str) -> Result<Value, String> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err("invalid compact JWT structure".to_string());
        }
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|e| format!("invalid signature base64url: {e}"))?;
        hmac::verify(&self.key, signing_input.as_bytes(), &sig)
            .map_err(|_| "JWT signature verification failed".to_string())?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|e| format!("invalid payload base64url: {e}"))?;
        serde_json::from_slice(&payload_bytes).map_err(|e| format!("invalid JWT payload JSON: {e}"))
    }
}

/// Formats a Unix epoch timestamp in seconds as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_rfc3339_unix(secs: i64) -> String {
    let secs = secs.max(0) as u64;
    let days = (secs / 86_400) as i64;
    let time_of_day = secs % 86_400;
    let hour = time_of_day / 3600;
    let minute = (time_of_day % 3600) / 60;
    let second = time_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Handles `POST /api/v1/namespaces/{ns}/serviceaccounts/{name}/token` (`authentication.k8s.io/v1` `TokenRequest`).
pub(crate) fn build_token_request_response(
    signer: &TokenSigner,
    namespace: &str,
    sa_name: &str,
    sa_uid: &str,
    req_body: &Value,
) -> Result<Value, String> {
    let spec = req_body.get("spec").cloned().unwrap_or_else(|| json!({}));
    let expiration_seconds = match spec.get("expirationSeconds") {
        Some(v) if !v.is_null() => {
            let secs = v
                .as_i64()
                .ok_or_else(|| "spec.expirationSeconds must be an integer".to_string())?;
            if secs < MIN_EXPIRATION_SECS {
                return Err(format!(
                    "spec.expirationSeconds must be at least {MIN_EXPIRATION_SECS}"
                ));
            }
            secs.min(MAX_EXPIRATION_SECS)
        }
        _ => DEFAULT_EXPIRATION_SECS,
    };

    let audiences: Vec<String> = spec
        .get("audiences")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| vec![signer.issuer.clone()]);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let exp_secs = now_secs.saturating_add(expiration_seconds);
    let expiration_timestamp = format_rfc3339_unix(exp_secs);

    let mut k8s_claim = json!({
        "namespace": namespace,
        "serviceaccount": {
            "name": sa_name,
            "uid": sa_uid,
        }
    });
    if let Some(bound_ref) = spec.get("boundObjectRef").and_then(Value::as_object) {
        let kind = bound_ref.get("kind").and_then(Value::as_str).unwrap_or("");
        let ref_name = bound_ref.get("name").and_then(Value::as_str).unwrap_or("");
        let ref_uid = bound_ref.get("uid").and_then(Value::as_str).unwrap_or("");
        if kind.eq_ignore_ascii_case("Pod")
            && !ref_name.is_empty()
            && let Some(obj) = k8s_claim.as_object_mut()
        {
            obj.insert(
                "pod".to_string(),
                json!({ "name": ref_name, "uid": ref_uid }),
            );
        }
    }

    let payload = json!({
        "iss": signer.issuer,
        "sub": format!("system:serviceaccount:{namespace}:{sa_name}"),
        "aud": audiences,
        "iat": now_secs,
        "nbf": now_secs,
        "exp": exp_secs,
        "kubernetes.io": k8s_claim,
    });

    let token = signer.sign_jwt(&payload);
    let mut metadata = req_body
        .get("metadata")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if let Some(meta_obj) = metadata.as_object_mut() {
        meta_obj
            .entry("name".to_string())
            .or_insert_with(|| Value::String(sa_name.to_string()));
        meta_obj
            .entry("namespace".to_string())
            .or_insert_with(|| Value::String(namespace.to_string()));
        meta_obj.insert(
            "creationTimestamp".to_string(),
            Value::String(format_rfc3339_unix(now_secs)),
        );
    }

    let mut out_spec = spec;
    if let Some(spec_obj) = out_spec.as_object_mut() {
        spec_obj.insert("audiences".to_string(), json!(audiences));
        spec_obj.insert("expirationSeconds".to_string(), json!(expiration_seconds));
    }

    Ok(json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "metadata": metadata,
        "spec": out_spec,
        "status": {
            "token": token,
            "expirationTimestamp": expiration_timestamp,
        }
    }))
}

/// Handles `POST /apis/authentication.k8s.io/v1/tokenreviews` (`authentication.k8s.io/v1` `TokenReview`).
pub(crate) fn evaluate_token_review(
    signer: &TokenSigner,
    req_body: &Value,
) -> Result<Value, String> {
    let spec = req_body.get("spec").cloned().unwrap_or_else(|| json!({}));
    let token = spec
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let requested_audiences: Vec<String> = spec
        .get("audiences")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let metadata = req_body
        .get("metadata")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let unauthenticated = |err_msg: &str| {
        json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "metadata": metadata,
            "spec": spec,
            "status": {
                "authenticated": false,
                "user": {},
                "error": err_msg,
            }
        })
    };

    if token.is_empty() {
        return Ok(unauthenticated("token must not be empty"));
    }

    let claims = match signer.verify_jwt(token) {
        Ok(c) => c,
        Err(e) => return Ok(unauthenticated(&e)),
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    if let Some(exp) = claims.get("exp").and_then(Value::as_i64)
        && now_secs >= exp
    {
        return Ok(unauthenticated("token has expired"));
    }
    if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64)
        && now_secs < nbf
    {
        return Ok(unauthenticated("token is not yet valid"));
    }

    let token_audiences: Vec<String> = match claims.get("aud") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    };

    if !requested_audiences.is_empty()
        && !requested_audiences
            .iter()
            .any(|req_aud| token_audiences.iter().any(|t_aud| t_aud == req_aud))
    {
        return Ok(unauthenticated("token audience mismatch"));
    }

    let k8s_claim = claims.get("kubernetes.io");
    let ns = k8s_claim
        .and_then(|k| k.get("namespace"))
        .and_then(Value::as_str)
        .unwrap_or("default");
    let sa_name = k8s_claim
        .and_then(|k| k.get("serviceaccount"))
        .and_then(|sa| sa.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("default");
    let sa_uid = k8s_claim
        .and_then(|k| k.get("serviceaccount"))
        .and_then(|sa| sa.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let username = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("system:serviceaccount:{ns}:{sa_name}"));

    let mut extra = serde_json::Map::new();
    if let Some(pod) = k8s_claim.and_then(|k| k.get("pod")) {
        if let Some(pname) = pod.get("name").and_then(Value::as_str)
            && !pname.is_empty()
        {
            extra.insert(
                "authentication.kubernetes.io/pod-name".to_string(),
                json!([pname]),
            );
        }
        if let Some(puid) = pod.get("uid").and_then(Value::as_str)
            && !puid.is_empty()
        {
            extra.insert(
                "authentication.kubernetes.io/pod-uid".to_string(),
                json!([puid]),
            );
        }
    }

    let mut user = json!({
        "username": username,
        "uid": sa_uid,
        "groups": [
            "system:serviceaccounts",
            format!("system:serviceaccounts:{ns}"),
            "system:authenticated",
        ],
    });
    if !extra.is_empty()
        && let Some(uobj) = user.as_object_mut()
    {
        uobj.insert("extra".to_string(), Value::Object(extra));
    }

    Ok(json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenReview",
        "metadata": metadata,
        "spec": spec,
        "status": {
            "authenticated": true,
            "user": user,
            "audiences": token_audiences,
        }
    }))
}

fn map_review_verb(verb: &str) -> Option<Verb> {
    match verb.to_ascii_lowercase().as_str() {
        "get" => Some(Verb::Get),
        "list" => Some(Verb::List),
        "watch" => Some(Verb::Watch),
        "create" | "update" | "patch" => Some(Verb::Put),
        "delete" | "deletecollection" => Some(Verb::Delete),
        "*" => Some(Verb::All),
        _ => None,
    }
}

/// Evaluates `SubjectAccessReview`, `SelfSubjectAccessReview`, and `LocalSubjectAccessReview`
/// against `tachyk_security::rbac::RbacEngine`.
pub(crate) fn evaluate_subject_access_review(
    rbac: &Arc<RbacEngine>,
    caller_subject: &str,
    body: &Value,
    kind: &str,
    url_namespace: Option<&str>,
) -> Result<Value, String> {
    let spec = body
        .get("spec")
        .and_then(Value::as_object)
        .ok_or_else(|| "spec is required for access review".to_string())?;

    let is_self = kind == "SelfSubjectAccessReview";
    let subject = if is_self {
        caller_subject.to_string()
    } else {
        spec.get("user")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };

    let groups: Vec<String> = spec
        .get("groups")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut allowed = false;
    let reason;

    if let Some(ra) = spec.get("resourceAttributes").and_then(Value::as_object) {
        let req_ns = ra
            .get("namespace")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        if let Some(url_ns) = url_namespace
            && let Some(body_ns) = req_ns
            && body_ns != url_ns
        {
            return Err(format!(
                "spec.resourceAttributes.namespace ({body_ns}) must match request namespace ({url_ns})"
            ));
        }
        let effective_ns = url_namespace.or(req_ns);
        let verb_str = ra.get("verb").and_then(Value::as_str).unwrap_or("");
        let resource = ra.get("resource").and_then(Value::as_str).unwrap_or("*");
        let name = ra.get("name").and_then(Value::as_str).unwrap_or("");

        if let Some(verb) = map_review_verb(verb_str) {
            let rbac_key = match (effective_ns, name.is_empty()) {
                (Some(ns), false) => format!("{resource}/{ns}/{name}"),
                (Some(ns), true) => format!("{resource}/{ns}/"),
                (None, false) => format!("{resource}/{name}"),
                (None, true) => format!("{resource}/"),
            };

            if !subject.is_empty()
                && rbac.authorize_resource(&subject, verb, &rbac_key, effective_ns)
            {
                allowed = true;
                reason = format!("RBAC: allowed user \"{subject}\" to {verb_str} {resource}");
            } else if let Some(matched_group) = groups
                .iter()
                .find(|g| rbac.authorize_resource(g, verb, &rbac_key, effective_ns))
            {
                allowed = true;
                reason =
                    format!("RBAC: allowed group \"{matched_group}\" to {verb_str} {resource}");
            } else {
                reason = format!(
                    "RBAC: user \"{subject}\" is not allowed to {verb_str} resource \"{resource}\""
                );
            }
        } else {
            reason = format!("unsupported authorization verb \"{verb_str}\"");
        }
    } else if let Some(nra) = spec.get("nonResourceAttributes").and_then(Value::as_object) {
        let verb_str = nra.get("verb").and_then(Value::as_str).unwrap_or("get");
        let path = nra.get("path").and_then(Value::as_str).unwrap_or("/");
        let verb = map_review_verb(verb_str).unwrap_or(Verb::Get);
        if !subject.is_empty() && rbac.authorize_resource(&subject, verb, path, None) {
            allowed = true;
            reason = format!("RBAC: allowed user \"{subject}\" on non-resource path \"{path}\"");
        } else {
            reason = format!(
                "RBAC: user \"{subject}\" is not allowed to {verb_str} non-resource path \"{path}\""
            );
        }
    } else {
        reason = "neither resourceAttributes nor nonResourceAttributes specified".to_string();
    }

    let mut metadata = body.get("metadata").cloned().unwrap_or_else(|| json!({}));
    if let Some(url_ns) = url_namespace
        && let Some(m) = metadata.as_object_mut()
    {
        m.insert("namespace".to_string(), Value::String(url_ns.to_string()));
    }

    Ok(json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": kind,
        "metadata": metadata,
        "spec": body.get("spec").cloned().unwrap_or_else(|| json!({})),
        "status": {
            "allowed": allowed,
            "denied": !allowed,
            "reason": reason,
        }
    }))
}

/// Evaluates `SelfSubjectRulesReview` (`POST /apis/authorization.k8s.io/v1/selfsubjectrulesreviews`)
/// by probing the effective RBAC rules for `caller_subject` in the requested namespace.
pub(crate) fn evaluate_self_subject_rules_review(
    rbac: &Arc<RbacEngine>,
    caller_subject: &str,
    body: &Value,
) -> Result<Value, String> {
    let spec = body
        .get("spec")
        .and_then(Value::as_object)
        .ok_or_else(|| "spec is required for SelfSubjectRulesReview".to_string())?;
    let namespace = spec
        .get("namespace")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");

    let mut resource_rules = Vec::new();
    let mut non_resource_rules = Vec::new();

    if rbac.authorize_resource(
        caller_subject,
        Verb::Put,
        &format!("*/{namespace}/"),
        Some(namespace),
    ) && rbac.authorize_resource(
        caller_subject,
        Verb::Delete,
        &format!("*/{namespace}/"),
        Some(namespace),
    ) {
        resource_rules.push(json!({
            "verbs": ["*"],
            "apiGroups": ["*"],
            "resources": ["*"],
        }));
        non_resource_rules.push(json!({
            "verbs": ["*"],
            "nonResourceURLs": ["*"],
        }));
    } else {
        let probe_resources = [
            ("", "pods"),
            ("", "services"),
            ("", "configmaps"),
            ("", "secrets"),
            ("", "events"),
            ("apps", "deployments"),
            ("apps", "replicasets"),
        ];
        let probe_verbs = [
            ("get", Verb::Get),
            ("list", Verb::List),
            ("watch", Verb::Watch),
            ("create", Verb::Put),
            ("update", Verb::Put),
            ("patch", Verb::Put),
            ("delete", Verb::Delete),
        ];
        for (group, resource) in probe_resources {
            let key = format!("{resource}/{namespace}/");
            let allowed_verbs: Vec<&str> = probe_verbs
                .iter()
                .filter(|(_, v)| rbac.authorize_resource(caller_subject, *v, &key, Some(namespace)))
                .map(|(name, _)| *name)
                .collect();
            if !allowed_verbs.is_empty() {
                resource_rules.push(json!({
                    "verbs": allowed_verbs,
                    "apiGroups": [group],
                    "resources": [resource],
                }));
            }
        }
        if rbac.authorize_resource(caller_subject, Verb::Get, "/version", None) {
            non_resource_rules.push(json!({
                "verbs": ["get"],
                "nonResourceURLs": ["/version", "/healthz", "/api", "/apis"],
            }));
        }
    }

    Ok(json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SelfSubjectRulesReview",
        "metadata": body.get("metadata").cloned().unwrap_or_else(|| json!({})),
        "spec": { "namespace": namespace },
        "status": {
            "resourceRules": resource_rules,
            "nonResourceRules": non_resource_rules,
            "incomplete": false,
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_request_generates_verifiable_hs256_jwt() {
        let signer = TokenSigner::new_random();
        let req = json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": {
                "audiences": ["https://api.example.com"],
                "expirationSeconds": 1800,
                "boundObjectRef": {
                    "kind": "Pod",
                    "name": "web-0",
                    "uid": "pod-uid-1"
                }
            }
        });
        let resp = build_token_request_response(&signer, "team-a", "builder", "sa-uid-42", &req)
            .expect("token request");
        let token = resp["status"]["token"].as_str().expect("token");
        let claims = signer.verify_jwt(token).expect("valid HS256 JWT");
        assert_eq!(claims["sub"], "system:serviceaccount:team-a:builder");
        assert_eq!(claims["aud"], json!(["https://api.example.com"]));
        assert_eq!(claims["kubernetes.io"]["namespace"], "team-a");
        assert_eq!(claims["kubernetes.io"]["serviceaccount"]["name"], "builder");
        assert_eq!(
            claims["kubernetes.io"]["serviceaccount"]["uid"],
            "sa-uid-42"
        );
        assert_eq!(claims["kubernetes.io"]["pod"]["name"], "web-0");
        assert_eq!(
            claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
            1800
        );
    }

    #[test]
    fn subject_access_review_evaluates_rbac_engine() {
        let rbac = RbacEngine::with_default_roles();
        let allow_req = json!({
            "spec": {
                "user": "viewer",
                "resourceAttributes": {
                    "namespace": "default",
                    "verb": "get",
                    "resource": "pods"
                }
            }
        });
        let allow_res =
            evaluate_subject_access_review(&rbac, "admin", &allow_req, "SubjectAccessReview", None)
                .expect("review");
        assert_eq!(allow_res["status"]["allowed"], true);
        assert_eq!(allow_res["status"]["denied"], false);

        let deny_req = json!({
            "spec": {
                "user": "viewer",
                "resourceAttributes": {
                    "namespace": "default",
                    "verb": "create",
                    "resource": "pods"
                }
            }
        });
        let deny_res =
            evaluate_subject_access_review(&rbac, "admin", &deny_req, "SubjectAccessReview", None)
                .expect("review");
        assert_eq!(deny_res["status"]["allowed"], false);
        assert_eq!(deny_res["status"]["denied"], true);
    }

    #[test]
    fn token_review_validates_minted_sa_token_and_rejects_invalid_or_wrong_audience() {
        let signer = TokenSigner::new_random();
        let req = json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": {
                "audiences": ["custom-aud"],
                "expirationSeconds": 1200,
                "boundObjectRef": {
                    "kind": "Pod",
                    "name": "app-pod",
                    "uid": "pod-uid-42"
                }
            }
        });
        let issued =
            build_token_request_response(&signer, "ns-auth", "bot-sa", "sa-uid-99", &req).unwrap();
        let token = issued["status"]["token"].as_str().unwrap();

        let review_ok = evaluate_token_review(
            &signer,
            &json!({
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenReview",
                "spec": {
                    "token": token,
                    "audiences": ["custom-aud"]
                }
            }),
        )
        .unwrap();
        assert_eq!(review_ok["status"]["authenticated"], json!(true));
        assert_eq!(
            review_ok["status"]["user"]["username"],
            json!("system:serviceaccount:ns-auth:bot-sa")
        );
        assert_eq!(review_ok["status"]["user"]["uid"], json!("sa-uid-99"));
        assert_eq!(
            review_ok["status"]["user"]["extra"]["authentication.kubernetes.io/pod-name"],
            json!(["app-pod"])
        );
        assert_eq!(review_ok["status"]["audiences"], json!(["custom-aud"]));

        let review_wrong_aud = evaluate_token_review(
            &signer,
            &json!({
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenReview",
                "spec": {
                    "token": token,
                    "audiences": ["other-aud"]
                }
            }),
        )
        .unwrap();
        assert_eq!(review_wrong_aud["status"]["authenticated"], json!(false));

        let review_bad_sig = evaluate_token_review(
            &signer,
            &json!({
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenReview",
                "spec": { "token": "not.a.validjwt" }
            }),
        )
        .unwrap();
        assert_eq!(review_bad_sig["status"]["authenticated"], json!(false));
    }
}
