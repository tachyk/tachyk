//! Cluster bootstrap resources, default ServiceAccount creation, and native
//! `tachyk-agent` Node projection into the Kubernetes HTTP shim store.

use crate::auth_review::TokenSigner;
use serde_json::{Map, Value, json};
use std::sync::{Arc, OnceLock};
use tachyk_scheduler::{NODES_PREFIX, Node, TaintEffect};
use tachyk_store::{Store, WatchEventKind};
use tokio::sync::oneshot;

const SYSTEM_NAMESPACES: &[&str] = &["default", "kube-system", "kube-public", "kube-node-lease"];
const KUBERNETES_SERVICE_CLUSTER_IP: &str = "10.96.0.1";

pub(crate) fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    epoch_secs_to_rfc3339(secs)
}

pub(crate) fn epoch_ms_to_rfc3339(ms: u64) -> String {
    epoch_secs_to_rfc3339(ms / 1000)
}

pub(crate) fn epoch_secs_to_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil-from-days algorithm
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
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub(crate) fn synthetic_uid(seed: &str) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for b in seed.as_bytes() {
        h1 ^= u64::from(*b);
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
        h2 = h2.wrapping_mul(0x0100_0000_01b3) ^ u64::from(*b);
    }
    format!(
        "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
        (h1 >> 32) as u32,
        ((h1 >> 16) & 0xffff) as u16,
        (h1 & 0x0fff) as u16,
        ((h2 >> 48) & 0x0fff) as u16,
        h2 & 0xffff_ffff_ffff
    )
}

fn put_if_missing_with(store: &Store, key: &str, mut obj: Value, local_only: bool) {
    if store.get(key.as_bytes()).is_some() {
        return;
    }
    let next_rv = store.current_revision() + 1;
    if let Some(md) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        md.insert(
            "resourceVersion".to_string(),
            Value::String(next_rv.to_string()),
        );
    }
    if let Ok(encoded) = serde_json::to_vec(&obj) {
        let _ = if local_only {
            store.put_local(key.as_bytes().to_vec(), encoded)
        } else {
            store.put(key.as_bytes().to_vec(), encoded)
        };
    }
}

fn put_if_missing(store: &Store, key: &str, obj: Value) {
    put_if_missing_with(store, key, obj, false);
}

fn put_if_missing_local(store: &Store, key: &str, obj: Value) {
    put_if_missing_with(store, key, obj, true);
}

fn ensure_default_service_account_with(store: &Store, namespace: &str, local_only: bool) {
    let key = format!("k8s/v1/serviceaccounts/{namespace}/default");
    if store.get(key.as_bytes()).is_some() {
        return;
    }
    let ts = now_rfc3339();
    let obj = json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {
            "name": "default",
            "namespace": namespace,
            "uid": synthetic_uid(&format!("sa:{namespace}:default")),
            "creationTimestamp": ts,
        }
    });
    put_if_missing_with(store, &key, obj, local_only);
}

/// Ensures the `default` `v1/ServiceAccount` exists in `namespace`. Idempotent.
pub(crate) fn ensure_default_service_account(store: &Store, namespace: &str) {
    ensure_default_service_account_with(store, namespace, false);
}

pub(crate) fn cluster_tls_bundle() -> &'static tachyk_security::ClusterTlsBundle {
    static TLS_BUNDLE: OnceLock<tachyk_security::ClusterTlsBundle> = OnceLock::new();
    TLS_BUNDLE.get_or_init(|| {
        tachyk_security::generate_cluster_tls_bundle(&[])
            .expect("failed to generate cluster TLS CA and leaf server certificate")
    })
}

static CONFIGURED_ROOT_CA_PEM: OnceLock<String> = OnceLock::new();

/// Sets the PEM-encoded cluster Root CA published in every namespace's
/// `kube-root-ca.crt` ConfigMap and mounted into pods at
/// `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`.
pub fn set_cluster_root_ca_pem(ca_pem: String) {
    let _ = CONFIGURED_ROOT_CA_PEM.set(ca_pem);
}

pub(crate) fn cluster_root_ca_pem() -> &'static str {
    if let Some(pem) = CONFIGURED_ROOT_CA_PEM.get() {
        return pem.as_str();
    }
    cluster_tls_bundle().ca_cert_pem.as_str()
}

pub(crate) fn front_proxy_ca_pem() -> &'static str {
    cluster_tls_bundle().ca_cert_pem.as_str()
}

pub(crate) fn front_proxy_client_credentials() -> (&'static str, &'static str) {
    let b = cluster_tls_bundle();
    (
        b.front_proxy_client_cert_pem.as_str(),
        b.front_proxy_client_key_pem.as_str(),
    )
}

/// Ensures the `kube-system/extension-apiserver-authentication` ConfigMap exists and matches
/// the active cluster client CA and front-proxy requestheader CA so aggregated API servers
/// can verify both direct client certificates and front-proxy mTLS headers.
pub(crate) fn ensure_extension_apiserver_auth_configmap(store: &Store) {
    let key = "k8s/v1/configmaps/kube-system/extension-apiserver-authentication";
    let client_ca_pem = cluster_root_ca_pem();
    let front_proxy_ca = front_proxy_ca_pem();
    let data = json!({
        "client-ca-file": client_ca_pem,
        "requestheader-client-ca-file": front_proxy_ca,
        "requestheader-allowed-names": r#"["front-proxy-client"]"#,
        "requestheader-username-headers": r#"["X-Remote-User"]"#,
        "requestheader-group-headers": r#"["X-Remote-Group"]"#,
        "requestheader-extra-headers-prefix": r#"["X-Remote-Extra-"]"#,
    });
    if let Some(existing) = store.get(key.as_bytes()) {
        if let Ok(mut obj) = serde_json::from_slice::<Value>(&existing.value) {
            let cur_client_ca = obj
                .get("data")
                .and_then(|d| d.get("client-ca-file"))
                .and_then(Value::as_str);
            let cur_fp_ca = obj
                .get("data")
                .and_then(|d| d.get("requestheader-client-ca-file"))
                .and_then(Value::as_str);
            if cur_client_ca == Some(client_ca_pem) && cur_fp_ca == Some(front_proxy_ca) {
                return;
            }
            if let Some(root) = obj.as_object_mut() {
                root.insert("data".to_string(), data);
                if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
                    md.insert(
                        "resourceVersion".to_string(),
                        Value::String((store.current_revision() + 1).to_string()),
                    );
                }
            }
            if let Ok(encoded) = serde_json::to_vec(&obj) {
                let _ = store.put(key.as_bytes().to_vec(), encoded);
            }
        }
        return;
    }
    let ts = now_rfc3339();
    let obj = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "extension-apiserver-authentication",
            "namespace": "kube-system",
            "uid": synthetic_uid("cm:kube-system:extension-apiserver-authentication"),
            "creationTimestamp": ts,
            "labels": {
                "kubernetes.io/metadata.name": "kube-system",
            }
        },
        "data": data
    });
    put_if_missing(store, key, obj);
}

pub(crate) fn cluster_tls_server_config() -> Arc<rustls::ServerConfig> {
    Arc::clone(&cluster_tls_bundle().server_config)
}

/// Ensures the `kube-root-ca.crt` `v1/ConfigMap` exists in `namespace` and matches
/// the active cluster Root CA certificate. Idempotent.
pub(crate) fn ensure_kube_root_ca_configmap(store: &Store, namespace: &str) {
    let key = format!("k8s/v1/configmaps/{namespace}/kube-root-ca.crt");
    let ca_pem = cluster_root_ca_pem();
    if let Some(existing) = store.get(key.as_bytes()) {
        if let Ok(mut obj) = serde_json::from_slice::<Value>(&existing.value) {
            let current = obj
                .get("data")
                .and_then(|d| d.get("ca.crt"))
                .and_then(Value::as_str);
            if current == Some(ca_pem) {
                return;
            }
            if let Some(root) = obj.as_object_mut() {
                root.insert("data".to_string(), json!({ "ca.crt": ca_pem }));
                if let Some(md) = root.get_mut("metadata").and_then(Value::as_object_mut) {
                    md.insert(
                        "resourceVersion".to_string(),
                        Value::String((store.current_revision() + 1).to_string()),
                    );
                }
            }
            if let Ok(encoded) = serde_json::to_vec(&obj) {
                let _ = store.put(key.into_bytes(), encoded);
            }
        }
        return;
    }
    let ts = now_rfc3339();
    let obj = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "kube-root-ca.crt",
            "namespace": namespace,
            "uid": synthetic_uid(&format!("cm:{namespace}:kube-root-ca.crt")),
            "creationTimestamp": ts,
            "labels": {
                "kubernetes.io/metadata.name": namespace,
            },
            "annotations": {
                "kubernetes.io/description": "Contains a CA bundle that can be used to verify the kube-apiserver when using internal endpoints such as the internal service IP or kubernetes.default.svc."
            }
        },
        "data": {
            "ca.crt": cluster_root_ca_pem(),
        }
    });
    put_if_missing(store, &key, obj);
}

/// Idempotently bootstraps system namespaces, their `default` ServiceAccounts, and
/// the `default/kubernetes` API server Service (+ Endpoints and EndpointSlice).
pub(crate) fn bootstrap_cluster_resources(store: &Store) {
    let ts = now_rfc3339();

    for &ns in SYSTEM_NAMESPACES {
        let ns_key = format!("k8s/v1/namespaces/_cluster/{ns}");
        let ns_obj = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns,
                "uid": synthetic_uid(&format!("ns:{ns}")),
                "creationTimestamp": ts,
                "labels": {
                    "kubernetes.io/metadata.name": ns,
                }
            },
            "spec": {
                "finalizers": ["kubernetes"]
            },
            "status": {
                "phase": "Active"
            }
        });
        put_if_missing_local(store, &ns_key, ns_obj);
        ensure_default_service_account_with(store, ns, true);
        ensure_kube_root_ca_configmap(store, ns);
    }
    ensure_extension_apiserver_auth_configmap(store);

    // Bootstrap built-in RBAC roles required by aggregated API servers (e.g. sample-apiserver).
    let ext_auth_role_key = "k8s/rbac.authorization.k8s.io/v1/roles/kube-system/extension-apiserver-authentication-reader";
    let ext_auth_role = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {
            "name": "extension-apiserver-authentication-reader",
            "namespace": "kube-system",
            "uid": synthetic_uid("role:kube-system:extension-apiserver-authentication-reader"),
            "creationTimestamp": ts,
        },
        "rules": [{
            "apiGroups": [""],
            "resources": ["configmaps"],
            "resourceNames": ["extension-apiserver-authentication"],
            "verbs": ["get", "list", "watch"]
        }]
    });
    put_if_missing_local(store, ext_auth_role_key, ext_auth_role);

    let auth_delegator_key =
        "k8s/rbac.authorization.k8s.io/v1/clusterroles/_cluster/system:auth-delegator";
    let auth_delegator_role = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {
            "name": "system:auth-delegator",
            "uid": synthetic_uid("clusterrole:system:auth-delegator"),
            "creationTimestamp": ts,
        },
        "rules": [
            {
                "apiGroups": ["authentication.k8s.io"],
                "resources": ["tokenreviews"],
                "verbs": ["create"]
            },
            {
                "apiGroups": ["authorization.k8s.io"],
                "resources": ["subjectaccessreviews"],
                "verbs": ["create"]
            }
        ]
    });
    put_if_missing_local(store, auth_delegator_key, auth_delegator_role);

    // Bootstrap built-in Kubernetes system PriorityClasses.
    for (pc_name, pc_value, pc_desc) in [
        (
            "system-cluster-critical",
            2_000_000_000i64,
            "Used for system critical pods that must run in the cluster, but can be moved to another node if necessary.",
        ),
        (
            "system-node-critical",
            2_000_001_000i64,
            "Used for system critical pods that must not be moved from their current node.",
        ),
    ] {
        let pc_key = format!("k8s/scheduling.k8s.io/v1/priorityclasses/_cluster/{pc_name}");
        let pc_obj = json!({
            "apiVersion": "scheduling.k8s.io/v1",
            "kind": "PriorityClass",
            "metadata": {
                "name": pc_name,
                "uid": synthetic_uid(&format!("pc:{pc_name}")),
                "creationTimestamp": ts,
            },
            "value": pc_value,
            "globalDefault": false,
            "preemptionPolicy": "PreemptLowerPriority",
            "description": pc_desc,
        });
        put_if_missing_local(store, &pc_key, pc_obj);
    }

    // Bootstrap default/kubernetes Service (10.96.0.1:443 -> 6443)
    let svc_key = "k8s/v1/services/default/kubernetes";
    let svc_obj = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "uid": synthetic_uid("svc:default:kubernetes"),
            "creationTimestamp": ts,
            "labels": {
                "component": "apiserver",
                "provider": "kubernetes"
            }
        },
        "spec": {
            "clusterIP": KUBERNETES_SERVICE_CLUSTER_IP,
            "clusterIPs": [KUBERNETES_SERVICE_CLUSTER_IP],
            "ipFamilies": ["IPv4"],
            "ipFamilyPolicy": "SingleStack",
            "internalTrafficPolicy": "Cluster",
            "sessionAffinity": "None",
            "type": "ClusterIP",
            "ports": [{
                "name": "https",
                "port": 443,
                "protocol": "TCP",
                "targetPort": 6443
            }]
        },
        "status": {
            "loadBalancer": {}
        }
    });
    put_if_missing_local(store, svc_key, svc_obj);

    let apiserver_ip = detect_local_node_ip();
    let ep_key = "k8s/v1/endpoints/default/kubernetes";
    let ep_obj = json!({
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "uid": synthetic_uid("ep:default:kubernetes"),
            "creationTimestamp": ts,
        },
        "subsets": [{
            "addresses": [{ "ip": apiserver_ip }],
            "ports": [{
                "name": "https",
                "port": 6443,
                "protocol": "TCP"
            }]
        }]
    });
    put_if_missing_local(store, ep_key, ep_obj);

    let eps_key = "k8s/discovery.k8s.io/v1/endpointslices/default/kubernetes";
    let eps_obj = json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": "kubernetes",
            "namespace": "default",
            "uid": synthetic_uid("eps:default:kubernetes"),
            "creationTimestamp": ts,
            "labels": {
                "kubernetes.io/service-name": "kubernetes"
            }
        },
        "addressType": "IPv4",
        "endpoints": [{
            "addresses": [apiserver_ip],
            "conditions": { "ready": true }
        }],
        "ports": [{
            "name": "https",
            "port": 6443,
            "protocol": "TCP"
        }]
    });
    put_if_missing_local(store, eps_key, eps_obj);

    // Bootstrap default networking.k8s.io/v1 ServiceCIDR ("kubernetes") and IPAddress for default/kubernetes
    let cidr_key = "k8s/networking.k8s.io/v1/servicecidrs/_cluster/kubernetes";
    let cidr_obj = json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "ServiceCIDR",
        "metadata": {
            "name": "kubernetes",
            "uid": synthetic_uid("servicecidr:kubernetes"),
            "creationTimestamp": ts,
        },
        "spec": {
            "cidrs": [crate::networking::DEFAULT_SERVICE_CIDR]
        },
        "status": {
            "conditions": [{
                "type": "Ready",
                "status": "True",
                "lastTransitionTime": ts,
                "reason": "Ready",
                "message": "Kubernetes default ServiceCIDR is ready"
            }]
        }
    });
    put_if_missing_local(store, cidr_key, cidr_obj);

    let ip_key =
        format!("k8s/networking.k8s.io/v1/ipaddresses/_cluster/{KUBERNETES_SERVICE_CLUSTER_IP}");
    let ip_obj = json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "IPAddress",
        "metadata": {
            "name": KUBERNETES_SERVICE_CLUSTER_IP,
            "uid": synthetic_uid(&format!("ipaddress:{KUBERNETES_SERVICE_CLUSTER_IP}")),
            "creationTimestamp": ts,
            "labels": {
                "kubernetes.io/service-name": "kubernetes",
                "kubernetes.io/service-namespace": "default"
            }
        },
        "spec": {
            "parentRef": {
                "group": "",
                "resource": "services",
                "namespace": "default",
                "name": "kubernetes"
            }
        }
    });
    put_if_missing_local(store, &ip_key, ip_obj);
}

fn format_cpu_quantity(millis: u64) -> String {
    if millis == 0 {
        "1".to_string()
    } else if millis.is_multiple_of(1000) {
        (millis / 1000).to_string()
    } else {
        format!("{millis}m")
    }
}

fn format_mem_quantity(mib: u64) -> String {
    let eff = if mib == 0 { 1024 } else { mib };
    format!("{}Ki", eff.saturating_mul(1024))
}

fn taint_effect_str(eff: TaintEffect) -> &'static str {
    match eff {
        TaintEffect::NoSchedule => "NoSchedule",
        TaintEffect::NoExecute => "NoExecute",
        TaintEffect::PreferNoSchedule => "PreferNoSchedule",
    }
}

/// Projects a native `tachyk-agent` binary `Node` into `k8s/v1/nodes/_cluster/<name>`.
/// Avoids redundant store writes on unchanged heartbeats.
/// Detects the preferred non-loopback IPv4 address for local Node/Pod advertisement.
pub(crate) fn detect_local_node_ip() -> String {
    if let Ok(ip) = std::env::var("TACHYK_NODE_IP") {
        let trimmed = ip.trim();
        if !trimmed.is_empty() && trimmed.parse::<std::net::IpAddr>().is_ok() {
            return trimmed.to_string();
        }
    }
    for target in ["8.8.8.8:80", "1.1.1.1:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
            && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
            && !local.ip().is_loopback()
            && !local.ip().is_unspecified()
        {
            return local.ip().to_string();
        }
    }
    "127.0.0.1".to_string()
}

pub(crate) fn project_native_node(
    store: &Store,
    node: &Node,
    token_signer: &TokenSigner,
    api_port: u16,
) {
    let key = format!("k8s/v1/nodes/_cluster/{}", node.name);
    let ready_str = if node.ready { "True" } else { "False" };
    let node_ip = node
        .labels
        .get("tachyk.io/node-ip")
        .filter(|ip| !ip.is_empty())
        .cloned()
        .unwrap_or_else(detect_local_node_ip);
    let cpu_cap = format_cpu_quantity(node.cpu_capacity_millis);
    let mem_cap = format_mem_quantity(node.mem_capacity_mib);
    let cpu_alloc = format_cpu_quantity(node.cpu_allocatable_millis);
    let mem_alloc = format_mem_quantity(node.mem_allocatable_mib);

    let incoming_provider_id = node
        .labels
        .get(tachyk_agent::cloud_metadata::INTERNAL_PROVIDER_ID_LABEL)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let incoming_external_ip = node
        .labels
        .get(tachyk_agent::cloud_metadata::INTERNAL_EXTERNAL_IP_LABEL)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut projected_labels = Map::new();
    for (k, v) in &node.labels {
        if matches!(
            k.as_str(),
            "tachyk.io/heartbeat-ms"
                | tachyk_agent::cloud_metadata::INTERNAL_PROVIDER_ID_LABEL
                | tachyk_agent::cloud_metadata::INTERNAL_EXTERNAL_IP_LABEL
        ) {
            continue;
        }
        projected_labels.insert(k.clone(), Value::String(v.clone()));
    }
    projected_labels
        .entry("kubernetes.io/hostname".to_string())
        .or_insert_with(|| Value::String(node.name.clone()));
    projected_labels
        .entry("kubernetes.io/os".to_string())
        .or_insert_with(|| Value::String("linux".to_string()));
    projected_labels
        .entry("kubernetes.io/arch".to_string())
        .or_insert_with(|| Value::String(std::env::consts::ARCH.to_string()));

    let existing: Option<Value> = store
        .get(key.as_bytes())
        .and_then(|e| serde_json::from_slice(&e.value).ok());

    let effective_provider_id = incoming_provider_id.or_else(|| {
        existing
            .as_ref()
            .and_then(|e| e.pointer("/spec/providerID"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    });
    let effective_external_ip = incoming_external_ip.or_else(|| {
        existing
            .as_ref()
            .and_then(|e| e.pointer("/status/addresses"))
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|a| a.get("type").and_then(Value::as_str) == Some("ExternalIP"))
                    .and_then(|a| a.get("address").and_then(Value::as_str))
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    });

    if let Some(ref ex) = existing {
        let same_ready = ex
            .get("status")
            .and_then(|s| s.get("conditions"))
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|c| c.get("type").and_then(Value::as_str) == Some("Ready"))
            })
            .and_then(|c| c.get("status"))
            .and_then(Value::as_str)
            == Some(ready_str);
        let same_cap = ex
            .get("status")
            .and_then(|s| s.get("capacity"))
            .and_then(|c| c.get("cpu"))
            .and_then(Value::as_str)
            == Some(cpu_cap.as_str())
            && ex
                .get("status")
                .and_then(|s| s.get("capacity"))
                .and_then(|c| c.get("memory"))
                .and_then(Value::as_str)
                == Some(mem_cap.as_str());
        let same_labels = ex
            .get("metadata")
            .and_then(|m| m.get("labels"))
            .and_then(Value::as_object)
            .is_some_and(|ex_lbls| {
                projected_labels
                    .iter()
                    .all(|(k, v)| ex_lbls.get(k) == Some(v))
            });
        let same_provider_id = ex.pointer("/spec/providerID").and_then(Value::as_str)
            == effective_provider_id.as_deref();
        let existing_ext_ip = ex
            .pointer("/status/addresses")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|a| a.get("type").and_then(Value::as_str) == Some("ExternalIP"))
                    .and_then(|a| a.get("address").and_then(Value::as_str))
            });
        let same_external_ip = existing_ext_ip == effective_external_ip.as_deref();
        if same_ready && same_cap && same_labels && same_provider_id && same_external_ip {
            return;
        }
    }

    let ts = now_rfc3339();
    let uid = existing
        .as_ref()
        .and_then(|e| e.get("metadata"))
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| synthetic_uid(&format!("node:{}", node.name)));
    let creation_ts = existing
        .as_ref()
        .and_then(|e| e.get("metadata"))
        .and_then(|m| m.get("creationTimestamp"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| ts.clone());
    let unschedulable = existing
        .as_ref()
        .and_then(|e| e.get("spec"))
        .and_then(|s| s.get("unschedulable"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // Preserve any user-added labels/annotations on an existing K8s Node.
    if let Some(ex_labels) = existing
        .as_ref()
        .and_then(|e| e.get("metadata"))
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
    {
        for (k, v) in ex_labels {
            projected_labels
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }
    }

    let mut metadata = Map::new();
    metadata.insert("name".to_string(), Value::String(node.name.clone()));
    metadata.insert("uid".to_string(), Value::String(uid));
    metadata.insert("creationTimestamp".to_string(), Value::String(creation_ts));
    metadata.insert(
        "resourceVersion".to_string(),
        Value::String((store.current_revision() + 1).to_string()),
    );
    metadata.insert("labels".to_string(), Value::Object(projected_labels));
    if let Some(ex_ann) = existing
        .as_ref()
        .and_then(|e| e.get("metadata"))
        .and_then(|m| m.get("annotations"))
        .cloned()
    {
        metadata.insert("annotations".to_string(), ex_ann);
    }

    let mut spec = Map::new();
    spec.insert("unschedulable".to_string(), Value::Bool(unschedulable));
    if let Some(pid) = &effective_provider_id {
        spec.insert("providerID".to_string(), Value::String(pid.clone()));
    }
    // Keep pod CIDRs assigned by the node CIDR allocator or set manually.
    for field in ["podCIDR", "podCIDRs"] {
        if let Some(v) = existing
            .as_ref()
            .and_then(|e| e.get("spec"))
            .and_then(|s| s.get(field))
            .filter(|v| !v.is_null())
        {
            spec.insert(field.to_string(), v.clone());
        }
    }
    if !node.taints.is_empty() {
        let taints: Vec<Value> = node
            .taints
            .iter()
            .map(|t| {
                json!({
                    "key": t.key,
                    "value": t.value,
                    "effect": taint_effect_str(t.effect),
                })
            })
            .collect();
        spec.insert("taints".to_string(), Value::Array(taints));
    }

    let mut capacity = Map::new();
    capacity.insert("cpu".to_string(), Value::String(cpu_cap));
    capacity.insert("memory".to_string(), Value::String(mem_cap));
    capacity.insert("pods".to_string(), Value::String("110".to_string()));

    let mut allocatable = Map::new();
    allocatable.insert("cpu".to_string(), Value::String(cpu_alloc));
    allocatable.insert("memory".to_string(), Value::String(mem_alloc));
    allocatable.insert("pods".to_string(), Value::String("110".to_string()));
    for (k, v) in &node.extended_allocatable {
        capacity.insert(k.clone(), Value::String(v.to_string()));
        allocatable.insert(k.clone(), Value::String(v.to_string()));
    }
    // Preserve custom/extended resources patched onto status.capacity / status.allocatable
    // (e.g. scheduler preemption tests adding example.com/* scalar resources).
    let is_std_node_res = |k: &str| {
        matches!(k, "cpu" | "memory" | "pods" | "ephemeral-storage") || k.starts_with("hugepages-")
    };
    if let Some(prev_cap) = existing
        .as_ref()
        .and_then(|e| e.get("status"))
        .and_then(|s| s.get("capacity"))
        .and_then(Value::as_object)
    {
        for (k, v) in prev_cap {
            if !is_std_node_res(k) && !node.extended_allocatable.contains_key(k) {
                capacity.insert(k.clone(), v.clone());
                allocatable.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
    }
    if let Some(prev_alloc) = existing
        .as_ref()
        .and_then(|e| e.get("status"))
        .and_then(|s| s.get("allocatable"))
        .and_then(Value::as_object)
    {
        for (k, v) in prev_alloc {
            if !is_std_node_res(k) && !node.extended_allocatable.contains_key(k) {
                allocatable.insert(k.clone(), v.clone());
            }
        }
    }

    let mut node_addresses = vec![json!({ "type": "InternalIP", "address": node_ip })];
    if let Some(ext_ip) = &effective_external_ip {
        node_addresses.push(json!({ "type": "ExternalIP", "address": ext_ip }));
    }
    node_addresses.push(json!({ "type": "Hostname", "address": node.name }));

    let obj = json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": Value::Object(metadata),
        "spec": Value::Object(spec),
        "status": {
            "capacity": Value::Object(capacity),
            "allocatable": Value::Object(allocatable),
            "conditions": [
                {
                    "type": "MemoryPressure",
                    "status": "False",
                    "reason": "KubeletHasSufficientMemory",
                    "message": "tachyk-agent has sufficient memory available",
                    "lastHeartbeatTime": ts,
                    "lastTransitionTime": ts,
                },
                {
                    "type": "DiskPressure",
                    "status": "False",
                    "reason": "KubeletHasNoDiskPressure",
                    "message": "tachyk-agent has no disk pressure",
                    "lastHeartbeatTime": ts,
                    "lastTransitionTime": ts,
                },
                {
                    "type": "PIDPressure",
                    "status": "False",
                    "reason": "KubeletHasSufficientPID",
                    "message": "tachyk-agent has sufficient PID available",
                    "lastHeartbeatTime": ts,
                    "lastTransitionTime": ts,
                },
                {
                    "type": "Ready",
                    "status": ready_str,
                    "reason": if node.ready { "KubeletReady" } else { "KubeletNotReady" },
                    "message": if node.ready {
                        "tachyk-agent is posting ready status"
                    } else {
                        "tachyk-agent is not ready"
                    },
                    "lastHeartbeatTime": ts,
                    "lastTransitionTime": ts,
                }
            ],
            "addresses": Value::Array(node_addresses),
            "nodeInfo": {
                "kubeletVersion": "v1.38.0-tachyk",
                "operatingSystem": "linux",
                "architecture": std::env::consts::ARCH,
                "containerRuntimeVersion": "tachyk-oci://crun",
                "osImage": "Linux",
                "kernelVersion": "6.8.0",
            }
        }
    });

    if let Ok(encoded) = serde_json::to_vec(&obj) {
        let _ = store.put(key.into_bytes(), encoded);
    }
    if obj.pointer("/spec/podCIDR").is_none() {
        crate::node_cidr::allocate_node_pod_cidrs(store, crate::node_cidr::active_config());
    }
    if node.ready {
        crate::pod_bridge::schedule_pending_pods(store, token_signer, api_port);
    }
}

/// Projects all currently registered native `nodes/` entries and spawns a background
/// watcher that projects subsequent `tachyk-agent` registrations and removals into
/// `k8s/v1/nodes/_cluster/<name>`.
pub(crate) fn spawn_native_node_projector(
    store: Arc<Store>,
    token_signer: Arc<TokenSigner>,
    api_port: u16,
) -> oneshot::Sender<()> {
    for entry in store.list_prefix(NODES_PREFIX) {
        if let Ok(node) = Node::decode(&entry.value) {
            project_native_node(&store, &node, &token_signer, api_port);
        }
    }

    let cidr_stop = crate::node_cidr::spawn_node_cidr_allocator(Arc::clone(&store));

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut watch = store.watch(NODES_PREFIX.to_vec());
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                res = watch.recv() => {
                    let Ok(ev) = res else {
                        continue;
                    };
                    match ev.kind {
                        WatchEventKind::Put => {
                            if let Some(raw) = ev.value
                                && let Ok(node) = Node::decode(&raw)
                            {
                                project_native_node(&store, &node, &token_signer, api_port);
                            }
                        }
                        WatchEventKind::Delete => {
                            if let Some(name_bytes) = ev.key.strip_prefix(NODES_PREFIX) {
                                let name = String::from_utf8_lossy(name_bytes);
                                let k8s_key = format!("k8s/v1/nodes/_cluster/{name}");
                                let _ = store.delete(k8s_key.as_bytes());
                            }
                        }
                    }
                }
            }
        }
        drop(cidr_stop);
    });
    stop_tx
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tachyk_scheduler::node_key;
    use tachyk_store::StoreConfig;

    #[test]
    fn bootstrap_creates_system_namespaces_default_sa_and_kubernetes_service() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        bootstrap_cluster_resources(&store);

        for ns in SYSTEM_NAMESPACES {
            let ns_entry = store.get(format!("k8s/v1/namespaces/_cluster/{ns}").as_bytes());
            assert!(ns_entry.is_some(), "missing system namespace {ns}");
            let sa_entry = store.get(format!("k8s/v1/serviceaccounts/{ns}/default").as_bytes());
            assert!(sa_entry.is_some(), "missing default ServiceAccount in {ns}");
            let ca_entry = store
                .get(format!("k8s/v1/configmaps/{ns}/kube-root-ca.crt").as_bytes())
                .unwrap_or_else(|| panic!("missing kube-root-ca.crt in {ns}"));
            let ca_cm: Value = serde_json::from_slice(&ca_entry.value).unwrap();
            let pem = ca_cm["data"]["ca.crt"].as_str().unwrap_or("");
            assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
            assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
        }

        let svc_entry = store
            .get(b"k8s/v1/services/default/kubernetes")
            .expect("missing default/kubernetes Service");
        let svc: Value = serde_json::from_slice(&svc_entry.value).unwrap();
        assert_eq!(svc["spec"]["clusterIP"], "10.96.0.1");
        assert_eq!(svc["spec"]["ports"][0]["port"], 443);

        assert!(store.get(b"k8s/v1/endpoints/default/kubernetes").is_some());
        assert!(
            store
                .get(b"k8s/discovery.k8s.io/v1/endpointslices/default/kubernetes")
                .is_some()
        );

        // Idempotent second call must not change revision.
        let rev_before = store.current_revision();
        bootstrap_cluster_resources(&store);
        assert_eq!(store.current_revision(), rev_before);
    }

    #[tokio::test]
    async fn native_node_projector_syncs_agent_node_and_dedups_heartbeats() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let stop = spawn_native_node_projector(
            Arc::clone(&store),
            Arc::new(TokenSigner::new_random()),
            6443,
        );

        let mut labels = BTreeMap::new();
        labels.insert(
            "kubernetes.io/hostname".to_string(),
            "tachyk-node-1".to_string(),
        );
        labels.insert("tachyk.io/heartbeat-ms".to_string(), "1000".to_string());
        let node = Node {
            name: "tachyk-node-1".to_string(),
            cpu_capacity_millis: 4000,
            mem_capacity_mib: 8192,
            cpu_allocatable_millis: 4000,
            mem_allocatable_mib: 8192,
            labels,
            taints: Vec::new(),
            ready: true,
            extended_allocatable: BTreeMap::new(),
        };
        store
            .put(node_key(&node.name).into_bytes(), node.encode().to_vec())
            .unwrap();

        let mut found = None;
        for _ in 0..40 {
            if let Some(e) = store.get(b"k8s/v1/nodes/_cluster/tachyk-node-1") {
                found = Some(e);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        let entry = found.expect("native node was not projected into k8s/v1/nodes");
        let k8s_node: Value = serde_json::from_slice(&entry.value).unwrap();
        assert_eq!(k8s_node["kind"], "Node");
        assert_eq!(k8s_node["metadata"]["name"], "tachyk-node-1");
        assert_eq!(k8s_node["spec"]["unschedulable"], false);
        assert_eq!(k8s_node["status"]["capacity"]["cpu"], "4");
        assert_eq!(
            k8s_node["status"]["nodeInfo"]["kubeletVersion"],
            "v1.38.0-tachyk"
        );
        let ready = k8s_node["status"]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["type"] == "Ready")
            .unwrap();
        assert_eq!(ready["status"], "True");

        // Heartbeat with only heartbeat-ms changed must not rewrite k8s node.
        let mod_rev_before = entry.mod_revision;
        let mut hb_node = node.clone();
        hb_node
            .labels
            .insert("tachyk.io/heartbeat-ms".to_string(), "2000".to_string());
        store
            .put(
                node_key(&hb_node.name).into_bytes(),
                hb_node.encode().to_vec(),
            )
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let entry_after = store.get(b"k8s/v1/nodes/_cluster/tachyk-node-1").unwrap();
        assert_eq!(entry_after.mod_revision, mod_rev_before);

        let _ = stop.send(());
    }

    #[tokio::test]
    async fn projected_nodes_get_pod_cidrs_and_keep_them_across_updates() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let signer = Arc::new(TokenSigner::new_random());
        let stop = spawn_native_node_projector(Arc::clone(&store), Arc::clone(&signer), 6443);

        let make = |name: &str, ready: bool| Node {
            name: name.to_string(),
            cpu_capacity_millis: 1000,
            mem_capacity_mib: 1024,
            cpu_allocatable_millis: 1000,
            mem_allocatable_mib: 1024,
            labels: BTreeMap::new(),
            taints: Vec::new(),
            ready,
            extended_allocatable: BTreeMap::new(),
        };
        for name in ["node-b", "node-a"] {
            let n = make(name, true);
            store
                .put(node_key(&n.name).into_bytes(), n.encode().to_vec())
                .unwrap();
        }
        // A node created through the Kubernetes API with a manual podCIDR.
        let manual = json!({
            "apiVersion": "v1", "kind": "Node",
            "metadata": {"name": "node-manual"},
            "spec": {"podCIDR": "10.244.0.0/24"},
        });
        store
            .put(
                b"k8s/v1/nodes/_cluster/node-manual".to_vec(),
                serde_json::to_vec(&manual).unwrap(),
            )
            .unwrap();

        let cidr_of = |name: &str| -> Option<String> {
            store
                .get(format!("k8s/v1/nodes/_cluster/{name}").as_bytes())
                .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                .and_then(|n| n["spec"]["podCIDR"].as_str().map(str::to_string))
        };
        let mut ok = false;
        for _ in 0..100 {
            if cidr_of("node-a").is_some() && cidr_of("node-b").is_some() {
                ok = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(ok, "projected nodes did not receive pod CIDRs");
        assert_eq!(cidr_of("node-manual").as_deref(), Some("10.244.0.0/24"));
        // Registration order decides which free subnet each node gets; both must
        // be distinct and must not overlap the manual 10.244.0.0/24.
        let a = cidr_of("node-a").unwrap();
        let b = cidr_of("node-b").unwrap();
        assert_ne!(a, b);
        for c in [&a, &b] {
            assert!(
                ["10.244.1.0/24", "10.244.2.0/24"].contains(&c.as_str()),
                "unexpected podCIDR {c}"
            );
        }
        let assigned_a = a.clone();

        // A readiness change rewrites the projected node but keeps its podCIDR.
        let n = make("node-a", false);
        store
            .put(node_key(&n.name).into_bytes(), n.encode().to_vec())
            .unwrap();
        let mut rewritten = false;
        for _ in 0..100 {
            let v: Value =
                serde_json::from_slice(&store.get(b"k8s/v1/nodes/_cluster/node-a").unwrap().value)
                    .unwrap();
            let ready = v["status"]["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["type"] == "Ready")
                .unwrap()["status"]
                .clone();
            if ready == "False" {
                rewritten = true;
                assert_eq!(v["spec"]["podCIDR"], assigned_a.as_str());
                assert_eq!(v["spec"]["podCIDRs"], json!([assigned_a]));
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(rewritten, "node status change was not projected");
        let _ = stop.send(());
    }

    #[test]
    fn bootstrap_seeds_system_priority_classes_and_preserves_custom_node_resources() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        bootstrap_cluster_resources(&store);

        let cluster_crit: Value = serde_json::from_slice(
            &store
                .get(b"k8s/scheduling.k8s.io/v1/priorityclasses/_cluster/system-cluster-critical")
                .expect("system-cluster-critical must be seeded")
                .value,
        )
        .unwrap();
        assert_eq!(cluster_crit["value"], 2_000_000_000);

        let node_crit: Value = serde_json::from_slice(
            &store
                .get(b"k8s/scheduling.k8s.io/v1/priorityclasses/_cluster/system-node-critical")
                .expect("system-node-critical must be seeded")
                .value,
        )
        .unwrap();
        assert_eq!(node_crit["value"], 2_000_001_000);

        // Existing K8s Node with a custom extended resource patched onto status.capacity
        let existing = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "n-ext" },
            "status": {
                "capacity": { "cpu": "4", "example.com/foo": "5" },
                "allocatable": { "cpu": "4" }
            }
        });
        store
            .put(
                b"k8s/v1/nodes/_cluster/n-ext".to_vec(),
                serde_json::to_vec(&existing).unwrap(),
            )
            .unwrap();

        let native = Node {
            name: "n-ext".to_string(),
            cpu_capacity_millis: 4000,
            mem_capacity_mib: 8192,
            cpu_allocatable_millis: 4000,
            mem_allocatable_mib: 8192,
            labels: BTreeMap::new(),
            taints: Vec::new(),
            ready: true,
            extended_allocatable: BTreeMap::new(),
        };
        let signer = TokenSigner::new_random();
        project_native_node(&store, &native, &signer, 6443);

        let projected: Value =
            serde_json::from_slice(&store.get(b"k8s/v1/nodes/_cluster/n-ext").unwrap().value)
                .unwrap();
        assert_eq!(projected["status"]["capacity"]["example.com/foo"], "5");
        assert_eq!(projected["status"]["allocatable"]["example.com/foo"], "5");
    }

    #[test]
    fn bootstrap_creates_aggregator_rbac_roles() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        bootstrap_cluster_resources(&store);
        let role = store
            .get(b"k8s/rbac.authorization.k8s.io/v1/roles/kube-system/extension-apiserver-authentication-reader")
            .expect("extension-apiserver-authentication-reader Role must be bootstrapped");
        let role_val: Value = serde_json::from_slice(&role.value).unwrap();
        assert_eq!(role_val["kind"], "Role");
        assert_eq!(role_val["metadata"]["namespace"], "kube-system");

        let cr = store
            .get(b"k8s/rbac.authorization.k8s.io/v1/clusterroles/_cluster/system:auth-delegator")
            .expect("system:auth-delegator ClusterRole must be bootstrapped");
        let cr_val: Value = serde_json::from_slice(&cr.value).unwrap();
        assert_eq!(cr_val["kind"], "ClusterRole");
    }

    #[test]
    fn extension_apiserver_auth_publishes_matching_front_proxy_ca() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();

        // Seed a stale ConfigMap whose requestheader-client-ca-file points to an unrelated CA.
        let unrelated_ca = tachyk_security::generate_root_ca_pem().unwrap();
        let key = "k8s/v1/configmaps/kube-system/extension-apiserver-authentication";
        let stale = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "extension-apiserver-authentication",
                "namespace": "kube-system",
                "resourceVersion": "1"
            },
            "data": {
                "client-ca-file": unrelated_ca,
                "requestheader-client-ca-file": unrelated_ca
            }
        });
        store
            .put(key.as_bytes().to_vec(), serde_json::to_vec(&stale).unwrap())
            .unwrap();

        ensure_extension_apiserver_auth_configmap(&store);

        let entry = store.get(key.as_bytes()).expect("configmap present");
        let cm: Value = serde_json::from_slice(&entry.value).unwrap();
        assert_eq!(
            cm["data"]["client-ca-file"].as_str(),
            Some(cluster_root_ca_pem())
        );
        let published_fp_ca = cm["data"]["requestheader-client-ca-file"]
            .as_str()
            .expect("requestheader-client-ca-file present");
        assert_eq!(published_fp_ca, front_proxy_ca_pem());
        assert_ne!(published_fp_ca, unrelated_ca);

        // Verify that the published front-proxy CA validates front_proxy_client_credentials().
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let (fp_cert_pem, _fp_key_pem) = front_proxy_client_credentials();
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(published_fp_ca.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();
        let leaf = CertificateDer::pem_slice_iter(fp_cert_pem.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        let verified = verifier.verify_client_cert(&leaf, &[], rustls::pki_types::UnixTime::now());
        assert!(
            verified.is_ok(),
            "front-proxy client cert must verify against requestheader-client-ca-file: {verified:?}"
        );
    }
}
