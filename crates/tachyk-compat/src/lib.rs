pub mod admission;
mod api_machinery;
pub mod audit_stream;
mod auth_review;
pub mod autoscaler;
mod bootstrap;
pub use bootstrap::set_cluster_root_ca_pem;
pub mod cell;
mod controllers;
mod crd;
pub mod hpa;
pub mod http_shim;
pub mod k8s_listener_tls;
mod lifecycle;
pub mod metrics_api;
mod networking;
pub mod node_cidr;
pub mod node_remediation;
mod openapi;
mod openapi_protobuf;
pub mod openstack;
mod patch;
mod pod_bridge;
mod policy_resources;
mod protobuf;
mod resources;
mod spdy;
pub mod storage;
mod streaming;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use tachyk_net::{LbPolicy, Service};
use tachyk_scheduler::{
    Deployment, Pod, PodPhase, PodRuntimeSpec, PodTemplate, RestartPolicy, now_ns,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CompatError {
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_saphyr::Error),
    #[error("unsupported Kubernetes resource: apiVersion={0}, kind={1}")]
    UnsupportedKind(String, String),
    #[error("missing required field: {0}")]
    MissingField(&'static str),
    #[error("invalid quantity '{0}'")]
    InvalidQuantity(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum K8sResource {
    Pod(Box<Pod>),
    Service(Service),
    Deployment(Deployment),
}

impl K8sResource {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Pod(_) => "Pod",
            Self::Service(_) => "Service",
            Self::Deployment(_) => "Deployment",
        }
    }

    pub fn store_key(&self) -> String {
        match self {
            Self::Pod(p) => p.key(),
            Self::Service(s) => s.key(),
            Self::Deployment(d) => d.key(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Pod(p) => p.encode().to_vec(),
            Self::Service(s) => s.encode().to_vec(),
            Self::Deployment(d) => d.encode().to_vec(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawManifest {
    api_version: Option<String>,
    kind: Option<String>,
    metadata: Option<RawMetadata>,
    spec: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, Default)]
struct RawMetadata {
    name: Option<String>,
    namespace: Option<String>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RawPodSpec {
    #[serde(default)]
    containers: Vec<RawContainer>,
    restart_policy: Option<String>,
    #[serde(default)]
    node_selector: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Default)]
struct RawContainer {
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: Vec<RawEnvVar>,
    #[serde(default)]
    ports: Vec<RawContainerPort>,
    resources: Option<RawResources>,
}

#[derive(Debug, Deserialize)]
struct RawEnvVar {
    name: String,
    #[serde(default)]
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawContainerPort {
    container_port: u16,
}

#[derive(Debug, Deserialize, Default)]
struct RawResources {
    requests: Option<RawResourceQuantities>,
    limits: Option<RawResourceQuantities>,
}

#[derive(Debug, Deserialize, Default)]
struct RawResourceQuantities {
    cpu: Option<String>,
    memory: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RawServiceSpec {
    #[serde(rename = "clusterIP")]
    cluster_ip: Option<String>,
    #[serde(default)]
    selector: BTreeMap<String, String>,
    #[serde(default)]
    ports: Vec<RawServicePort>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawServicePort {
    port: u16,
    target_port: Option<u16>,
}

#[derive(Debug, Deserialize, Default)]
struct RawDeploymentSpec {
    replicas: Option<u32>,
    template: Option<RawPodTemplate>,
}

#[derive(Debug, Deserialize, Default)]
struct RawPodTemplate {
    spec: Option<RawPodSpec>,
}

/// Parses Kubernetes CPU quantities (e.g. `"100m"` -> 100, `"0.5"` -> 500, `"2"` -> 2000).
pub fn parse_cpu_millis(s: &str) -> Result<u64, CompatError> {
    let trimmed = s.trim();
    if let Some(m) = trimmed.strip_suffix('m') {
        m.parse::<u64>()
            .map_err(|_| CompatError::InvalidQuantity(s.to_string()))
    } else {
        let cores = trimmed
            .parse::<f64>()
            .map_err(|_| CompatError::InvalidQuantity(s.to_string()))?;
        if cores < 0.0 || !cores.is_finite() {
            return Err(CompatError::InvalidQuantity(s.to_string()));
        }
        Ok((cores * 1000.0).round() as u64)
    }
}

/// Parses Kubernetes memory quantities into MiB (e.g. `"128Mi"` -> 128, `"1Gi"` -> 1024, `"512M"` -> 488).
pub fn parse_mem_mib(s: &str) -> Result<u64, CompatError> {
    let trimmed = s.trim();
    if let Some(v) = trimmed.strip_suffix("Gi") {
        let n: f64 = v
            .parse()
            .map_err(|_| CompatError::InvalidQuantity(s.to_string()))?;
        Ok((n * 1024.0).round() as u64)
    } else if let Some(v) = trimmed.strip_suffix("Mi") {
        v.parse::<u64>()
            .map_err(|_| CompatError::InvalidQuantity(s.to_string()))
    } else if let Some(v) = trimmed.strip_suffix("Ki") {
        let n: u64 = v
            .parse()
            .map_err(|_| CompatError::InvalidQuantity(s.to_string()))?;
        Ok((n / 1024).max(1))
    } else if let Some(v) = trimmed.strip_suffix('G') {
        let n: f64 = v
            .parse()
            .map_err(|_| CompatError::InvalidQuantity(s.to_string()))?;
        Ok(((n * 1_000_000_000.0) / (1024.0 * 1024.0)).round() as u64)
    } else if let Some(v) = trimmed.strip_suffix('M') {
        let n: f64 = v
            .parse()
            .map_err(|_| CompatError::InvalidQuantity(s.to_string()))?;
        Ok(((n * 1_000_000.0) / (1024.0 * 1024.0)).round() as u64)
    } else {
        let bytes: u64 = trimmed
            .parse()
            .map_err(|_| CompatError::InvalidQuantity(s.to_string()))?;
        Ok((bytes / (1024 * 1024)).max(1))
    }
}

fn extract_extended_resources(containers: &[RawContainer]) -> BTreeMap<String, u64> {
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    for c in containers {
        let Some(res) = &c.resources else {
            continue;
        };
        let mut per_container: BTreeMap<String, u64> = BTreeMap::new();
        for q in [&res.requests, &res.limits].into_iter().flatten() {
            for (k, v) in &q.extra {
                if matches!(k.as_str(), "ephemeral-storage" | "pods") || k.starts_with("hugepages-")
                {
                    continue;
                }
                let qty = match v {
                    serde_json::Value::Number(n) => n.as_u64(),
                    serde_json::Value::String(s) => s.trim().parse::<u64>().ok(),
                    _ => None,
                };
                if let Some(n) = qty
                    && n > 0
                {
                    let slot = per_container.entry(k.clone()).or_insert(0);
                    *slot = (*slot).max(n);
                }
            }
        }
        for (k, qty) in per_container {
            *totals.entry(k).or_insert(0) =
                totals.get(&k).copied().unwrap_or(0).saturating_add(qty);
        }
    }
    totals
}

fn extract_resources(c: Option<&RawContainer>) -> Result<(u64, u64), CompatError> {
    let mut cpu = 100u64;
    let mut mem = 64u64;
    if let Some(container) = c
        && let Some(res) = &container.resources
    {
        let q = res.requests.as_ref().or(res.limits.as_ref());
        if let Some(q) = q {
            if let Some(c_str) = &q.cpu {
                cpu = parse_cpu_millis(c_str)?;
            }
            if let Some(m_str) = &q.memory {
                mem = parse_mem_mib(m_str)?;
            }
        }
    }
    Ok((cpu, mem))
}

fn yaml_value_error(err: serde_json::Error) -> CompatError {
    CompatError::Yaml(serde::de::Error::custom(err.to_string()))
}

/// Parses a single- or multi-document (`---`) Kubernetes YAML string into `tachyk` resources.
pub fn parse_k8s_yaml(yaml: &str) -> Result<Vec<K8sResource>, CompatError> {
    let mut out = Vec::new();
    let docs: Vec<serde_json::Value> = serde_saphyr::from_multiple(yaml)?;
    for val in docs {
        if val.is_null() {
            continue;
        }
        let raw: RawManifest = serde_json::from_value(val).map_err(yaml_value_error)?;
        let api_version = raw
            .api_version
            .ok_or(CompatError::MissingField("apiVersion"))?;
        let kind = raw.kind.ok_or(CompatError::MissingField("kind"))?;
        let meta = raw.metadata.ok_or(CompatError::MissingField("metadata"))?;
        let name = meta
            .name
            .ok_or(CompatError::MissingField("metadata.name"))?;
        let namespace = meta.namespace.unwrap_or_else(|| "default".to_string());

        match (api_version.as_str(), kind.as_str()) {
            ("v1", "Pod") => {
                let spec: RawPodSpec = match raw.spec {
                    Some(v) => serde_json::from_value(v).map_err(yaml_value_error)?,
                    None => RawPodSpec::default(),
                };
                let first = spec.containers.first();
                let (cpu_millis, mem_mib) = extract_resources(first)?;
                let extended_resources = extract_extended_resources(&spec.containers);
                let mut env = BTreeMap::new();
                let (command, args, pod_port) = if let Some(c) = first {
                    for e in &c.env {
                        env.insert(e.name.clone(), e.value.clone());
                    }
                    (
                        c.command.clone(),
                        c.args.clone(),
                        c.ports.first().map(|p| p.container_port),
                    )
                } else {
                    (Vec::new(), Vec::new(), None)
                };
                let restart_policy = match spec.restart_policy.as_deref() {
                    Some("Always") => RestartPolicy::Always,
                    Some("OnFailure") => RestartPolicy::OnFailure,
                    _ => RestartPolicy::Never,
                };
                out.push(K8sResource::Pod(Box::new(Pod {
                    namespace,
                    name,
                    cpu_millis,
                    mem_mib,
                    node_selector: spec.node_selector,
                    phase: PodPhase::Pending,
                    created_at_ns: now_ns(),
                    runtime_spec: PodRuntimeSpec {
                        command,
                        args,
                        env,
                        restart_policy,
                    },
                    labels: meta.labels,
                    pod_port,
                    extended_resources,
                    ..Pod::default()
                })));
            }
            ("v1", "Service") => {
                let spec: RawServiceSpec = match raw.spec {
                    Some(v) => serde_json::from_value(v).map_err(yaml_value_error)?,
                    None => RawServiceSpec::default(),
                };
                let cluster_ip = match spec.cluster_ip.as_deref() {
                    None | Some("") | Some("None") => Ipv4Addr::UNSPECIFIED,
                    Some(ip) => ip
                        .parse::<Ipv4Addr>()
                        .map_err(|_| CompatError::InvalidQuantity(ip.to_string()))?,
                };
                let (port, target_port) = spec
                    .ports
                    .first()
                    .map_or((80, 80), |p| (p.port, p.target_port.unwrap_or(p.port)));
                out.push(K8sResource::Service(Service {
                    namespace,
                    name,
                    cluster_ip,
                    port,
                    target_port,
                    selector: spec.selector,
                    lb_policy: LbPolicy::RoundRobin,
                }));
            }
            ("apps/v1", "Deployment") => {
                let spec: RawDeploymentSpec = match raw.spec {
                    Some(v) => serde_json::from_value(v).map_err(yaml_value_error)?,
                    None => RawDeploymentSpec::default(),
                };
                let pod_spec = spec.template.and_then(|t| t.spec).unwrap_or_default();
                let (cpu_millis, mem_mib) = extract_resources(pod_spec.containers.first())?;
                out.push(K8sResource::Deployment(Deployment {
                    namespace,
                    name,
                    desired_replicas: spec.replicas.unwrap_or(1),
                    template: PodTemplate {
                        cpu_millis,
                        mem_mib,
                        priority: 0,
                        node_selector: pod_spec.node_selector,
                        tolerations: Vec::new(),
                    },
                }));
            }
            _ => return Err(CompatError::UnsupportedKind(api_version, kind)),
        }
    }
    Ok(out)
}
