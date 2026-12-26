use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EnvError {
    #[error("unsupported fieldPath '{0}'")]
    UnsupportedFieldPath(String),
    #[error("unsupported resourceFieldRef '{0}'")]
    UnsupportedResourceField(String),
    #[error("invalid resource divisor '{0}'")]
    InvalidDivisor(String),
    #[error("missing required ConfigMap '{0}'")]
    MissingConfigMap(String),
    #[error("missing required key '{key}' in ConfigMap '{name}'")]
    MissingConfigMapKey { name: String, key: String },
    #[error("missing required Secret '{0}'")]
    MissingSecret(String),
    #[error("missing required key '{key}' in Secret '{name}'")]
    MissingSecretKey { name: String, key: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerResources {
    pub limits_cpu_millis: Option<u64>,
    pub limits_memory_bytes: Option<u64>,
    pub requests_cpu_millis: Option<u64>,
    pub requests_memory_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodDownwardContext {
    pub name: String,
    pub namespace: String,
    pub uid: String,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub node_name: String,
    pub service_account_name: String,
    pub pod_ip: String,
    pub host_ip: String,
    pub containers: BTreeMap<String, ContainerResources>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvFromSource {
    ConfigMapRef { name: String, optional: bool },
    SecretRef { name: String, optional: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvFromEntry {
    pub prefix: Option<String>,
    pub source: EnvFromSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvVarSource {
    FieldRef {
        field_path: String,
    },
    ResourceFieldRef {
        container_name: Option<String>,
        resource: String,
        divisor: Option<String>,
    },
    ConfigMapKeyRef {
        name: String,
        key: String,
        optional: bool,
    },
    SecretKeyRef {
        name: String,
        key: String,
        optional: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVarSpec {
    pub name: String,
    pub value: Option<String>,
    pub value_from: Option<EnvVarSource>,
}

#[derive(Debug, Clone, Default)]
pub struct EnvLookupData {
    pub configmaps: BTreeMap<String, BTreeMap<String, String>>,
    pub secrets: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
}

fn format_map_downward(map: &BTreeMap<String, String>) -> String {
    let mut lines = Vec::with_capacity(map.len());
    for (k, v) in map {
        let escaped = v
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        lines.push(format!("{k}=\"{escaped}\""));
    }
    lines.join("\n")
}

fn parse_bracket_key<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(prefix)?;
    let inner = rest.strip_prefix("['")?.strip_suffix("']")?;
    Some(inner)
}

/// Resolves a Kubernetes Downward API fieldRef path against Pod metadata and status.
pub fn resolve_field_ref(field_path: &str, ctx: &PodDownwardContext) -> Result<String, EnvError> {
    if let Some(key) = parse_bracket_key(field_path, "metadata.labels") {
        return Ok(ctx.labels.get(key).cloned().unwrap_or_default());
    }
    if let Some(key) = parse_bracket_key(field_path, "metadata.annotations") {
        return Ok(ctx.annotations.get(key).cloned().unwrap_or_default());
    }
    match field_path {
        "metadata.name" => Ok(ctx.name.clone()),
        "metadata.namespace" => Ok(ctx.namespace.clone()),
        "metadata.uid" => Ok(ctx.uid.clone()),
        "metadata.labels" => Ok(format_map_downward(&ctx.labels)),
        "metadata.annotations" => Ok(format_map_downward(&ctx.annotations)),
        "spec.nodeName" => Ok(ctx.node_name.clone()),
        "spec.serviceAccountName" => Ok(ctx.service_account_name.clone()),
        "status.podIP" => Ok(ctx.pod_ip.clone()),
        "status.hostIP" => Ok(ctx.host_ip.clone()),
        other => Err(EnvError::UnsupportedFieldPath(other.to_string())),
    }
}

fn parse_cpu_divisor_millis(divisor: Option<&str>) -> Result<u64, EnvError> {
    let raw = divisor.unwrap_or("1").trim();
    if raw.is_empty() || raw == "0" {
        return Ok(1000);
    }
    if let Some(m) = raw.strip_suffix('m') {
        let v: u64 = m
            .parse()
            .map_err(|_| EnvError::InvalidDivisor(raw.to_string()))?;
        return if v == 0 {
            Err(EnvError::InvalidDivisor(raw.to_string()))
        } else {
            Ok(v)
        };
    }
    let cores: u64 = raw
        .parse()
        .map_err(|_| EnvError::InvalidDivisor(raw.to_string()))?;
    if cores == 0 {
        return Err(EnvError::InvalidDivisor(raw.to_string()));
    }
    Ok(cores.saturating_mul(1000))
}

fn parse_memory_divisor_bytes(divisor: Option<&str>) -> Result<u64, EnvError> {
    let raw = divisor.unwrap_or("1").trim();
    if raw.is_empty() || raw == "0" {
        return Ok(1);
    }
    let suffixes: &[(&str, u64)] = &[
        ("Ki", 1024),
        ("Mi", 1024 * 1024),
        ("Gi", 1024 * 1024 * 1024),
        ("Ti", 1024u64.pow(4)),
        ("k", 1_000),
        ("M", 1_000_000),
        ("G", 1_000_000_000),
        ("T", 1_000_000_000_000),
    ];
    for (suf, mult) in suffixes {
        if let Some(num) = raw.strip_suffix(suf) {
            let v: u64 = num
                .parse()
                .map_err(|_| EnvError::InvalidDivisor(raw.to_string()))?;
            if v == 0 {
                return Err(EnvError::InvalidDivisor(raw.to_string()));
            }
            return Ok(v.saturating_mul(*mult));
        }
    }
    let v: u64 = raw
        .parse()
        .map_err(|_| EnvError::InvalidDivisor(raw.to_string()))?;
    if v == 0 {
        return Err(EnvError::InvalidDivisor(raw.to_string()));
    }
    Ok(v)
}

fn ceil_div(num: u64, den: u64) -> u64 {
    if den == 0 {
        return 0;
    }
    num.saturating_add(den - 1) / den
}

/// Resolves a Kubernetes resourceFieldRef against container resource requests and limits.
pub fn resolve_resource_field_ref(
    container_name: Option<&str>,
    resource: &str,
    divisor: Option<&str>,
    ctx: &PodDownwardContext,
) -> Result<String, EnvError> {
    let res = match container_name {
        Some(c) => ctx.containers.get(c),
        None => ctx.containers.values().next(),
    };
    let fallback = ContainerResources::default();
    let r = res.unwrap_or(&fallback);
    match resource {
        "limits.cpu" => {
            let d = parse_cpu_divisor_millis(divisor)?;
            let val = r.limits_cpu_millis.unwrap_or(0);
            Ok(ceil_div(val, d).to_string())
        }
        "requests.cpu" => {
            let d = parse_cpu_divisor_millis(divisor)?;
            let val = r.requests_cpu_millis.unwrap_or(0);
            Ok(ceil_div(val, d).to_string())
        }
        "limits.memory" => {
            let d = parse_memory_divisor_bytes(divisor)?;
            let val = r.limits_memory_bytes.unwrap_or(0);
            Ok(ceil_div(val, d).to_string())
        }
        "requests.memory" => {
            let d = parse_memory_divisor_bytes(divisor)?;
            let val = r.requests_memory_bytes.unwrap_or(0);
            Ok(ceil_div(val, d).to_string())
        }
        other => Err(EnvError::UnsupportedResourceField(other.to_string())),
    }
}

/// Expands Kubernetes $(VAR_NAME) references and $$(LITERAL) escapes.
/// Undefined variables remain unexpanded as $(VAR_NAME) per the Kubernetes spec.
pub fn expand_k8s_vars(input: &str, env: &BTreeMap<String, String>) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                out.push('$');
                i += 2;
                continue;
            }
            if i + 1 < bytes.len()
                && bytes[i + 1] == b'('
                && let Some(rel_end) = input[i + 2..].find(')')
            {
                let var_name = &input[i + 2..i + 2 + rel_end];
                if let Some(val) = env.get(var_name) {
                    out.push_str(val);
                } else {
                    out.push_str("$(");
                    out.push_str(var_name);
                    out.push(')');
                }
                i = i + 2 + rel_end + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Resolves container envFrom and env entries in dependency order with $(VAR) expansion.
pub fn resolve_container_env(
    env_from: &[EnvFromEntry],
    env_vars: &[EnvVarSpec],
    ctx: &PodDownwardContext,
    default_container: Option<&str>,
    lookup: &EnvLookupData,
) -> Result<BTreeMap<String, String>, EnvError> {
    let mut resolved = BTreeMap::new();

    for entry in env_from {
        let prefix = entry.prefix.as_deref().unwrap_or("");
        match &entry.source {
            EnvFromSource::ConfigMapRef { name, optional } => {
                if let Some(data) = lookup.configmaps.get(name) {
                    for (k, v) in data {
                        resolved.insert(format!("{prefix}{k}"), v.clone());
                    }
                } else if !*optional {
                    return Err(EnvError::MissingConfigMap(name.clone()));
                }
            }
            EnvFromSource::SecretRef { name, optional } => {
                if let Some(data) = lookup.secrets.get(name) {
                    for (k, v) in data {
                        let s = String::from_utf8_lossy(v).into_owned();
                        resolved.insert(format!("{prefix}{k}"), s);
                    }
                } else if !*optional {
                    return Err(EnvError::MissingSecret(name.clone()));
                }
            }
        }
    }

    for spec in env_vars {
        if let Some(raw_val) = &spec.value {
            let expanded = expand_k8s_vars(raw_val, &resolved);
            resolved.insert(spec.name.clone(), expanded);
            continue;
        }
        let Some(src) = &spec.value_from else {
            resolved.insert(spec.name.clone(), String::new());
            continue;
        };
        match src {
            EnvVarSource::FieldRef { field_path } => {
                let val = resolve_field_ref(field_path, ctx)?;
                resolved.insert(spec.name.clone(), val);
            }
            EnvVarSource::ResourceFieldRef {
                container_name,
                resource,
                divisor,
            } => {
                let cname = container_name.as_deref().or(default_container);
                let val = resolve_resource_field_ref(cname, resource, divisor.as_deref(), ctx)?;
                resolved.insert(spec.name.clone(), val);
            }
            EnvVarSource::ConfigMapKeyRef {
                name,
                key,
                optional,
            } => {
                if let Some(cm) = lookup.configmaps.get(name) {
                    if let Some(v) = cm.get(key) {
                        resolved.insert(spec.name.clone(), v.clone());
                    } else if !*optional {
                        return Err(EnvError::MissingConfigMapKey {
                            name: name.clone(),
                            key: key.clone(),
                        });
                    }
                } else if !*optional {
                    return Err(EnvError::MissingConfigMap(name.clone()));
                }
            }
            EnvVarSource::SecretKeyRef {
                name,
                key,
                optional,
            } => {
                if let Some(sec) = lookup.secrets.get(name) {
                    if let Some(v) = sec.get(key) {
                        resolved.insert(spec.name.clone(), String::from_utf8_lossy(v).into_owned());
                    } else if !*optional {
                        return Err(EnvError::MissingSecretKey {
                            name: name.clone(),
                            key: key.clone(),
                        });
                    }
                } else if !*optional {
                    return Err(EnvError::MissingSecret(name.clone()));
                }
            }
        }
    }

    Ok(resolved)
}

/// Expands $(VAR_NAME) and $$(LITERAL) across container command and args.
pub fn expand_command_and_args(
    command: &[String],
    args: &[String],
    env: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<String>) {
    let exp_cmd = command.iter().map(|c| expand_k8s_vars(c, env)).collect();
    let exp_args = args.iter().map(|a| expand_k8s_vars(a, env)).collect();
    (exp_cmd, exp_args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ctx() -> PodDownwardContext {
        let mut labels = BTreeMap::new();
        labels.insert("app".to_string(), "web".to_string());
        labels.insert("tier".to_string(), "frontend".to_string());
        let mut annotations = BTreeMap::new();
        annotations.insert("build".to_string(), "v1.38".to_string());
        let mut containers = BTreeMap::new();
        containers.insert(
            "app".to_string(),
            ContainerResources {
                limits_cpu_millis: Some(1500),
                limits_memory_bytes: Some(512 * 1024 * 1024),
                requests_cpu_millis: Some(250),
                requests_memory_bytes: Some(128 * 1024 * 1024),
            },
        );
        PodDownwardContext {
            name: "web-0".to_string(),
            namespace: "prod".to_string(),
            uid: "uid-123".to_string(),
            labels,
            annotations,
            node_name: "node-a".to_string(),
            service_account_name: "web-sa".to_string(),
            pod_ip: "10.244.0.15".to_string(),
            host_ip: "192.168.1.10".to_string(),
            containers,
        }
    }

    #[test]
    fn downward_field_and_resource_refs_resolve_correctly() {
        let ctx = sample_ctx();
        assert_eq!(resolve_field_ref("metadata.name", &ctx).unwrap(), "web-0");
        assert_eq!(
            resolve_field_ref("metadata.namespace", &ctx).unwrap(),
            "prod"
        );
        assert_eq!(resolve_field_ref("metadata.uid", &ctx).unwrap(), "uid-123");
        assert_eq!(
            resolve_field_ref("metadata.labels['app']", &ctx).unwrap(),
            "web"
        );
        assert_eq!(
            resolve_field_ref("metadata.annotations['build']", &ctx).unwrap(),
            "v1.38"
        );
        assert_eq!(
            resolve_field_ref("metadata.labels", &ctx).unwrap(),
            "app=\"web\"\ntier=\"frontend\""
        );
        assert_eq!(resolve_field_ref("spec.nodeName", &ctx).unwrap(), "node-a");
        assert_eq!(
            resolve_field_ref("spec.serviceAccountName", &ctx).unwrap(),
            "web-sa"
        );
        assert_eq!(
            resolve_field_ref("status.podIP", &ctx).unwrap(),
            "10.244.0.15"
        );
        assert_eq!(
            resolve_field_ref("status.hostIP", &ctx).unwrap(),
            "192.168.1.10"
        );

        assert_eq!(
            resolve_resource_field_ref(Some("app"), "limits.cpu", None, &ctx).unwrap(),
            "2"
        );
        assert_eq!(
            resolve_resource_field_ref(Some("app"), "limits.cpu", Some("1m"), &ctx).unwrap(),
            "1500"
        );
        assert_eq!(
            resolve_resource_field_ref(Some("app"), "limits.memory", Some("1Mi"), &ctx).unwrap(),
            "512"
        );
        assert_eq!(
            resolve_resource_field_ref(Some("app"), "requests.memory", Some("1Mi"), &ctx).unwrap(),
            "128"
        );
    }

    #[test]
    fn env_from_value_from_dependency_expansion_and_args() {
        let ctx = sample_ctx();
        let mut lookup = EnvLookupData::default();
        let mut cm = BTreeMap::new();
        cm.insert("HOST".to_string(), "db.internal".to_string());
        cm.insert("PORT".to_string(), "5432".to_string());
        lookup.configmaps.insert("db-cfg".to_string(), cm);
        let mut sec = BTreeMap::new();
        sec.insert("PASS".to_string(), b"topsecret".to_vec());
        lookup.secrets.insert("db-sec".to_string(), sec);

        let env_from = vec![
            EnvFromEntry {
                prefix: Some("DB_".to_string()),
                source: EnvFromSource::ConfigMapRef {
                    name: "db-cfg".to_string(),
                    optional: false,
                },
            },
            EnvFromEntry {
                prefix: None,
                source: EnvFromSource::SecretRef {
                    name: "missing-opt".to_string(),
                    optional: true,
                },
            },
        ];
        let env_vars = vec![
            EnvVarSpec {
                name: "POD_NAME".to_string(),
                value: None,
                value_from: Some(EnvVarSource::FieldRef {
                    field_path: "metadata.name".to_string(),
                }),
            },
            EnvVarSpec {
                name: "DB_PASS".to_string(),
                value: None,
                value_from: Some(EnvVarSource::SecretKeyRef {
                    name: "db-sec".to_string(),
                    key: "PASS".to_string(),
                    optional: false,
                }),
            },
            EnvVarSpec {
                name: "DSN".to_string(),
                value: Some(
                    "postgres://$(DB_HOST):$(DB_PORT)/$(POD_NAME)?esc=$$(LITERAL)&unk=$(MISSING)"
                        .to_string(),
                ),
                value_from: None,
            },
        ];

        let resolved =
            resolve_container_env(&env_from, &env_vars, &ctx, Some("app"), &lookup).unwrap();
        assert_eq!(resolved["DB_HOST"], "db.internal");
        assert_eq!(resolved["DB_PASS"], "topsecret");
        assert_eq!(
            resolved["DSN"],
            "postgres://db.internal:5432/web-0?esc=$(LITERAL)&unk=$(MISSING)"
        );

        let (cmd, args) = expand_command_and_args(
            &["/bin/app".to_string(), "--pod=$(POD_NAME)".to_string()],
            &["--dsn=$(DSN)".to_string(), "--raw=$$(POD_NAME)".to_string()],
            &resolved,
        );
        assert_eq!(cmd, vec!["/bin/app", "--pod=web-0"]);
        assert_eq!(
            args,
            vec![
                "--dsn=postgres://db.internal:5432/web-0?esc=$(LITERAL)&unk=$(MISSING)",
                "--raw=$(POD_NAME)"
            ]
        );
    }

    #[test]
    fn resolves_non_utf8_binary_secret_key_in_secret_key_ref_and_env_from() {
        let ctx = PodDownwardContext::default();
        let mut lookup = EnvLookupData::default();
        let binary: Vec<u8> = vec![0x00, 0x01, 0xff, 0xfe];
        let mut sec = BTreeMap::new();
        sec.insert("data-binary-1".to_string(), binary.clone());
        lookup.secrets.insert("bin-sec".to_string(), sec);

        let env_from = vec![EnvFromEntry {
            prefix: Some("FROM_".to_string()),
            source: EnvFromSource::SecretRef {
                name: "bin-sec".to_string(),
                optional: false,
            },
        }];
        let env_vars = vec![EnvVarSpec {
            name: "BIN_ENV".to_string(),
            value: None,
            value_from: Some(EnvVarSource::SecretKeyRef {
                name: "bin-sec".to_string(),
                key: "data-binary-1".to_string(),
                optional: false,
            }),
        }];

        let resolved =
            resolve_container_env(&env_from, &env_vars, &ctx, None, &lookup).unwrap();
        let expected = String::from_utf8_lossy(&binary).into_owned();
        assert_eq!(resolved["BIN_ENV"], expected);
        assert_eq!(resolved["FROM_data-binary-1"], expected);
    }
}
