use clap::Subcommand;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Subcommand, Debug)]
pub enum TenantCmd {
    /// Atomically scaffold an isolated tenant Namespace with ResourceQuota, LimitRange,
    /// default-deny cross-namespace NetworkPolicy, and tenant RBAC Role + RoleBinding.
    Create {
        /// Tenant namespace name (DNS-1123 label, e.g. acme-prod).
        name: String,
        /// Hard CPU limit and request quota (e.g. 4, 2000m).
        #[arg(long)]
        cpu: String,
        /// Hard memory limit and request quota (e.g. 8Gi, 512Mi).
        #[arg(long)]
        memory: String,
        /// Hard maximum number of active Pods in the tenant namespace.
        #[arg(long)]
        pods: u64,
        /// Hard total PVC storage quota (e.g. 20Gi).
        #[arg(long, default_value = "10Gi")]
        storage: String,
        /// Hard maximum number of PersistentVolumeClaims.
        #[arg(long, default_value_t = 10)]
        pvcs: u64,
        /// Pod Security Standards enforcement profile: restricted | baseline | privileged.
        #[arg(long, default_value = "restricted")]
        pod_security: String,
        /// Default container CPU limit injected by LimitRange when omitted.
        #[arg(long, default_value = "500m")]
        default_cpu: String,
        /// Default container memory limit injected by LimitRange when omitted.
        #[arg(long, default_value = "256Mi")]
        default_memory: String,
        /// Default container CPU request injected by LimitRange when omitted.
        #[arg(long, default_value = "100m")]
        default_request_cpu: String,
        /// Default container memory request injected by LimitRange when omitted.
        #[arg(long, default_value = "128Mi")]
        default_request_memory: String,
        /// RBAC user subject bound to the tenant-admin Role (defaults to <name>-admin).
        #[arg(long)]
        subject: Option<String>,
        /// Kubernetes HTTP API base URL (e.g. http://127.0.0.1:6443).
        #[arg(long, env = "TACHYK_K8S_URL", default_value = "http://127.0.0.1:6443")]
        k8s_url: String,
        /// Deprecated and rejected by default: Bearer token for Kubernetes HTTP API authentication. Process arguments are readable by every local user; use --token-file or TACHYK_K8S_TOKEN.
        #[arg(long)]
        token: Option<String>,
        /// File holding the Bearer token for Kubernetes HTTP API authentication (mode 0600 or stricter).
        #[arg(long, value_name = "PATH")]
        token_file: Option<std::path::PathBuf>,
        /// Accept the deprecated --token argument, which exposes the token in /proc/<pid>/cmdline (prints a warning).
        #[arg(long)]
        allow_insecure_token_arg: bool,
        /// Accept a token file that is readable or writable by group or others.
        #[arg(long)]
        allow_insecure_token_file_permissions: bool,
        /// Print the generated tenant resource manifests as JSON without contacting the API server.
        #[arg(long)]
        dry_run: bool,
        /// Output result summary as JSON.
        #[arg(long)]
        json: bool,
    },
}

pub struct TenantSpec {
    pub name: String,
    pub cpu: String,
    pub memory: String,
    pub pods: u64,
    pub storage: String,
    pub pvcs: u64,
    pub pod_security: String,
    pub default_cpu: String,
    pub default_memory: String,
    pub default_request_cpu: String,
    pub default_request_memory: String,
    pub subject: String,
}

pub struct TenantResource {
    pub kind: &'static str,
    pub name: String,
    pub create_path: String,
    pub delete_path: String,
    pub manifest: Value,
}

fn validate_dns_label(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 63 {
        return Err(format!(
            "invalid tenant name \"{name}\": must be 1..=63 characters"
        ));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(format!(
            "invalid tenant name \"{name}\": must start with lowercase alphanumeric"
        ));
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return Err(format!(
            "invalid tenant name \"{name}\": must end with lowercase alphanumeric"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(format!(
            "invalid tenant name \"{name}\": only lowercase alphanumeric and '-' allowed"
        ));
    }
    Ok(())
}

pub fn build_tenant_resources(spec: &TenantSpec) -> Result<Vec<TenantResource>, String> {
    validate_dns_label(&spec.name)?;
    if !matches!(
        spec.pod_security.as_str(),
        "restricted" | "baseline" | "privileged"
    ) {
        return Err(format!(
            "invalid --pod-security \"{}\": expected restricted, baseline, or privileged",
            spec.pod_security
        ));
    }

    let ns = &spec.name;
    let quota_name = format!("{ns}-quota");
    let lr_name = format!("{ns}-limits");
    let np_name = "default-deny-cross-namespace".to_string();
    let role_name = format!("{ns}-tenant-admin");
    let rb_name = format!("{ns}-tenant-admin");

    let namespace_manifest = json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": ns,
            "labels": {
                "kubernetes.io/metadata.name": ns,
                "tachyk.dev/tenant": ns,
                "tachyk.dev/tenant-isolation": "strict",
                "pod-security.kubernetes.io/enforce": spec.pod_security,
                "pod-security.kubernetes.io/audit": spec.pod_security,
                "pod-security.kubernetes.io/warn": spec.pod_security
            }
        }
    });

    let quota_manifest = json!({
        "apiVersion": "v1",
        "kind": "ResourceQuota",
        "metadata": {
            "name": quota_name,
            "namespace": ns
        },
        "spec": {
            "hard": {
                "pods": spec.pods.to_string(),
                "requests.cpu": spec.cpu,
                "limits.cpu": spec.cpu,
                "requests.memory": spec.memory,
                "limits.memory": spec.memory,
                "persistentvolumeclaims": spec.pvcs.to_string(),
                "requests.storage": spec.storage,
                "count/services": (spec.pods.saturating_mul(2).max(10)).to_string(),
                "count/secrets": (spec.pods.saturating_mul(4).max(20)).to_string(),
                "count/configmaps": (spec.pods.saturating_mul(4).max(20)).to_string()
            }
        }
    });

    let limit_range_manifest = json!({
        "apiVersion": "v1",
        "kind": "LimitRange",
        "metadata": {
            "name": lr_name,
            "namespace": ns
        },
        "spec": {
            "limits": [
                {
                    "type": "Container",
                    "default": {
                        "cpu": spec.default_cpu,
                        "memory": spec.default_memory
                    },
                    "defaultRequest": {
                        "cpu": spec.default_request_cpu,
                        "memory": spec.default_request_memory
                    },
                    "min": {
                        "cpu": "10m",
                        "memory": "16Mi"
                    },
                    "max": {
                        "cpu": spec.cpu,
                        "memory": spec.memory
                    },
                    "maxLimitRequestRatio": {
                        "cpu": "10",
                        "memory": "10"
                    }
                },
                {
                    "type": "PersistentVolumeClaim",
                    "min": {
                        "storage": "64Mi"
                    },
                    "max": {
                        "storage": spec.storage
                    }
                }
            ]
        }
    });

    let network_policy_manifest = json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": np_name,
            "namespace": ns
        },
        "spec": {
            "podSelector": {},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {
                    "from": [
                        {
                            "podSelector": {}
                        }
                    ]
                }
            ],
            "egress": [
                {
                    "to": [
                        {
                            "podSelector": {}
                        }
                    ]
                },
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": "kube-system"
                                }
                            }
                        }
                    ],
                    "ports": [
                        { "protocol": "UDP", "port": 53 },
                        { "protocol": "TCP", "port": 53 }
                    ]
                }
            ]
        }
    });

    let role_manifest = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {
            "name": role_name,
            "namespace": ns
        },
        "rules": [
            {
                "apiGroups": ["", "apps", "batch", "autoscaling"],
                "resources": [
                    "pods",
                    "pods/log",
                    "pods/exec",
                    "services",
                    "endpoints",
                    "configmaps",
                    "secrets",
                    "persistentvolumeclaims",
                    "deployments",
                    "replicasets",
                    "statefulsets",
                    "jobs",
                    "cronjobs",
                    "horizontalpodautoscalers"
                ],
                "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]
            },
            {
                "apiGroups": [""],
                "resources": ["resourcequotas", "limitranges"],
                "verbs": ["get", "list", "watch"]
            }
        ]
    });

    let role_binding_manifest = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {
            "name": rb_name,
            "namespace": ns
        },
        "subjects": [
            {
                "kind": "User",
                "name": spec.subject,
                "apiGroup": "rbac.authorization.k8s.io"
            }
        ],
        "roleRef": {
            "kind": "Role",
            "name": role_name,
            "apiGroup": "rbac.authorization.k8s.io"
        }
    });

    Ok(vec![
        TenantResource {
            kind: "Namespace",
            name: ns.clone(),
            create_path: "/api/v1/namespaces".to_string(),
            delete_path: format!("/api/v1/namespaces/{ns}"),
            manifest: namespace_manifest,
        },
        TenantResource {
            kind: "ResourceQuota",
            name: quota_name.clone(),
            create_path: format!("/api/v1/namespaces/{ns}/resourcequotas"),
            delete_path: format!("/api/v1/namespaces/{ns}/resourcequotas/{quota_name}"),
            manifest: quota_manifest,
        },
        TenantResource {
            kind: "LimitRange",
            name: lr_name.clone(),
            create_path: format!("/api/v1/namespaces/{ns}/limitranges"),
            delete_path: format!("/api/v1/namespaces/{ns}/limitranges/{lr_name}"),
            manifest: limit_range_manifest,
        },
        TenantResource {
            kind: "NetworkPolicy",
            name: np_name.clone(),
            create_path: format!("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies"),
            delete_path: format!(
                "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{np_name}"
            ),
            manifest: network_policy_manifest,
        },
        TenantResource {
            kind: "Role",
            name: role_name.clone(),
            create_path: format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles"),
            delete_path: format!(
                "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles/{role_name}"
            ),
            manifest: role_manifest,
        },
        TenantResource {
            kind: "RoleBinding",
            name: rb_name.clone(),
            create_path: format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings"),
            delete_path: format!(
                "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings/{rb_name}"
            ),
            manifest: role_binding_manifest,
        },
    ])
}

fn parse_http_host_port(base_url: &str) -> Result<(String, String), String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        format!("unsupported --k8s-url \"{base_url}\" (expected http://host:port)")
    })?;
    let host_port = rest.split('/').next().unwrap_or(rest);
    if host_port.is_empty() {
        return Err(format!("empty host in --k8s-url \"{base_url}\""));
    }
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    Ok((host_port.to_string(), addr))
}

async fn send_k8s_http(
    base_url: &str,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let (host_hdr, addr) = parse_http_host_port(base_url)?;
    let mut stream = TcpStream::connect(&addr).await?;
    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(tok) = token
        && !tok.is_empty()
    {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if !payload.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(500);
    let body_text = text
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_string());
    Ok((status, body_text))
}

pub async fn run_tenant_cmd(cmd: TenantCmd) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        TenantCmd::Create {
            name,
            cpu,
            memory,
            pods,
            storage,
            pvcs,
            pod_security,
            default_cpu,
            default_memory,
            default_request_cpu,
            default_request_memory,
            subject,
            k8s_url,
            token,
            token_file,
            allow_insecure_token_arg,
            allow_insecure_token_file_permissions,
            dry_run,
            json: json_out,
        } => {
            let token = crate::secret_input::resolve_secret(&crate::secret_input::SecretSources {
                arg_flag: "--token",
                file_flag: "--token-file",
                env_var: "TACHYK_K8S_TOKEN",
                arg_values: token.as_slice(),
                file: token_file.as_deref(),
                allow_insecure_arg: allow_insecure_token_arg,
                allow_insecure_file_permissions: allow_insecure_token_file_permissions,
            })?;
            let subject_name = subject.unwrap_or_else(|| format!("{name}-admin"));
            let spec = TenantSpec {
                name: name.clone(),
                cpu,
                memory,
                pods,
                storage,
                pvcs,
                pod_security,
                default_cpu,
                default_memory,
                default_request_cpu,
                default_request_memory,
                subject: subject_name.clone(),
            };
            let resources = build_tenant_resources(&spec)?;

            if dry_run {
                let manifests: Vec<&Value> = resources.iter().map(|r| &r.manifest).collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "tenant": spec.name,
                        "dryRun": true,
                        "items": manifests,
                    }))?
                );
                return Ok(());
            }

            let mut created: Vec<&TenantResource> = Vec::new();
            for res in &resources {
                let body = serde_json::to_vec(&res.manifest)?;
                let (status, resp_body) = send_k8s_http(
                    &k8s_url,
                    token.as_deref(),
                    "POST",
                    &res.create_path,
                    Some(&body),
                )
                .await?;
                if status != 200 && status != 201 {
                    // Best-effort atomic rollback in reverse creation order.
                    for prev in created.iter().rev() {
                        let _ = send_k8s_http(
                            &k8s_url,
                            token.as_deref(),
                            "DELETE",
                            &prev.delete_path,
                            None,
                        )
                        .await;
                    }
                    return Err(format!(
                        "failed to create {} \"{}\": HTTP {status} {resp_body}",
                        res.kind, res.name
                    )
                    .into());
                }
                created.push(res);
            }

            if json_out {
                let summary: Vec<Value> = created
                    .iter()
                    .map(|r| json!({ "kind": r.kind, "name": r.name }))
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "tenant": spec.name,
                        "isolation": "strict",
                        "podSecurity": spec.pod_security,
                        "subject": subject_name,
                        "resources": summary,
                    }))?
                );
            } else {
                println!(
                    "Created isolated tenant \"{}\" (isolation=strict, pod-security={}, subject={}):",
                    spec.name, spec.pod_security, subject_name
                );
                for r in &created {
                    println!("  - {}/{}", r.kind, r.name);
                }
            }
            Ok(())
        }
    }
}
