use serde_json::{Map, Value, json};
use tachyk_store::Store;

/// Parses a Kubernetes CPU quantity string into millicores (e.g. `"500m"` -> 500, `"2"` -> 2000).
pub(crate) fn parse_cpu_millicores(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(m) = s.strip_suffix('m') {
        return m.trim().parse::<u64>().ok();
    }
    if let Ok(whole) = s.parse::<u64>() {
        return Some(whole.saturating_mul(1000));
    }
    if let Ok(f) = s.parse::<f64>()
        && f >= 0.0
    {
        return Some((f * 1000.0).round() as u64);
    }
    None
}

/// Parses a Kubernetes memory quantity string into bytes (e.g. `"128Mi"`, `"1Gi"`, `"500M"`).
pub(crate) fn parse_memory_bytes(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let suffixes: &[(&str, u64)] = &[
        ("Ki", 1024),
        ("Mi", 1024 * 1024),
        ("Gi", 1024 * 1024 * 1024),
        ("Ti", 1024 * 1024 * 1024 * 1024),
        ("k", 1_000),
        ("K", 1_000),
        ("M", 1_000_000),
        ("G", 1_000_000_000),
        ("T", 1_000_000_000_000),
    ];
    for &(suf, mult) in suffixes {
        if let Some(num) = s.strip_suffix(suf) {
            if let Ok(v) = num.trim().parse::<u64>() {
                return Some(v.saturating_mul(mult));
            }
            if let Ok(f) = num.trim().parse::<f64>()
                && f >= 0.0
            {
                return Some((f * mult as f64).round() as u64);
            }
            return None;
        }
    }
    s.parse::<u64>().ok()
}

fn format_cpu_millicores(m: u64) -> String {
    if m == 0 {
        "0".to_string()
    } else if m.is_multiple_of(1000) {
        format!("{}", m / 1000)
    } else {
        format!("{m}m")
    }
}

fn format_memory_bytes(bytes: u64) -> String {
    const GI: u64 = 1024 * 1024 * 1024;
    const MI: u64 = 1024 * 1024;
    const KI: u64 = 1024;
    if bytes == 0 {
        "0".to_string()
    } else if bytes.is_multiple_of(GI) {
        format!("{}Gi", bytes / GI)
    } else if bytes.is_multiple_of(MI) {
        format!("{}Mi", bytes / MI)
    } else if bytes.is_multiple_of(KI) {
        format!("{}Ki", bytes / KI)
    } else {
        bytes.to_string()
    }
}

fn pod_resource_totals(pod: &Value) -> (u64, u64, u64, u64) {
    let mut req_cpu = 0u64;
    let mut req_mem = 0u64;
    let mut lim_cpu = 0u64;
    let mut lim_mem = 0u64;

    if let Some(containers) = pod
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
    {
        for c in containers {
            if let Some(req) = c.get("resources").and_then(|r| r.get("requests")) {
                if let Some(cpu) = req
                    .get("cpu")
                    .and_then(Value::as_str)
                    .and_then(parse_cpu_millicores)
                {
                    req_cpu = req_cpu.saturating_add(cpu);
                }
                if let Some(mem) = req
                    .get("memory")
                    .and_then(Value::as_str)
                    .and_then(parse_memory_bytes)
                {
                    req_mem = req_mem.saturating_add(mem);
                }
            }
            if let Some(lim) = c.get("resources").and_then(|r| r.get("limits")) {
                if let Some(cpu) = lim
                    .get("cpu")
                    .and_then(Value::as_str)
                    .and_then(parse_cpu_millicores)
                {
                    lim_cpu = lim_cpu.saturating_add(cpu);
                }
                if let Some(mem) = lim
                    .get("memory")
                    .and_then(Value::as_str)
                    .and_then(parse_memory_bytes)
                {
                    lim_mem = lim_mem.saturating_add(mem);
                }
            }
        }
    }
    (req_cpu, req_mem, lim_cpu, lim_mem)
}

#[derive(Default)]
struct NamespaceUsage {
    pods: u64,
    services: u64,
    services_nodeports: u64,
    services_loadbalancers: u64,
    configmaps: u64,
    secrets: u64,
    pvcs: u64,
    replicationcontrollers: u64,
    resourcequotas: u64,
    req_cpu: u64,
    req_mem: u64,
    lim_cpu: u64,
    lim_mem: u64,
    req_ephemeral_storage: u64,
    lim_ephemeral_storage: u64,
    req_storage: u64,
    pvc_by_storage_class: std::collections::BTreeMap<String, (u64, u64)>,
    extended_requests: std::collections::BTreeMap<String, u64>,
    extended_limits: std::collections::BTreeMap<String, u64>,
}

fn accumulate_pod_extra_resources(pod: &Value, usage: &mut NamespaceUsage) {
    let Some(containers) = pod
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)
    else {
        return;
    };
    for c in containers {
        let Some(res) = c.get("resources") else {
            continue;
        };
        if let Some(reqs) = res.get("requests").and_then(Value::as_object) {
            for (k, v) in reqs {
                let Some(s) = v.as_str() else { continue };
                if k == "ephemeral-storage" {
                    usage.req_ephemeral_storage = usage
                        .req_ephemeral_storage
                        .saturating_add(parse_memory_bytes(s).unwrap_or(0));
                } else if k.contains('/') {
                    let qty = s.trim().parse::<u64>().unwrap_or(0);
                    *usage.extended_requests.entry(k.clone()).or_insert(0) += qty;
                }
            }
        }
        if let Some(lims) = res.get("limits").and_then(Value::as_object) {
            for (k, v) in lims {
                let Some(s) = v.as_str() else { continue };
                if k == "ephemeral-storage" {
                    usage.lim_ephemeral_storage = usage
                        .lim_ephemeral_storage
                        .saturating_add(parse_memory_bytes(s).unwrap_or(0));
                } else if k.contains('/') {
                    let qty = s.trim().parse::<u64>().unwrap_or(0);
                    *usage.extended_limits.entry(k.clone()).or_insert(0) += qty;
                }
            }
        }
    }
}

fn service_quota_increments(svc: &Value) -> (u64, u64) {
    let spec = svc.get("spec");
    let svc_type = spec
        .and_then(|s| s.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("ClusterIP");
    let port_count = spec
        .and_then(|s| s.get("ports"))
        .and_then(Value::as_array)
        .map(|arr| arr.len() as u64)
        .unwrap_or(0)
        .max(1);
    match svc_type {
        "NodePort" => (port_count, 0),
        "LoadBalancer" => {
            let alloc_np = spec
                .and_then(|s| s.get("allocateLoadBalancerNodePorts"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let np = if alloc_np { port_count } else { 0 };
            (np, 1)
        }
        _ => (0, 0),
    }
}

fn pod_matches_quota_scope(pod: &Value, scope: &str) -> bool {
    let active_deadline = pod
        .get("spec")
        .and_then(|s| s.get("activeDeadlineSeconds"))
        .and_then(Value::as_i64);
    match scope {
        "Terminating" => active_deadline.is_some(),
        "NotTerminating" => active_deadline.is_none(),
        "BestEffort" => {
            let (rc, rm, lc, lm) = pod_resource_totals(pod);
            rc == 0 && rm == 0 && lc == 0 && lm == 0
        }
        "NotBestEffort" => {
            let (rc, rm, lc, lm) = pod_resource_totals(pod);
            rc > 0 || rm > 0 || lc > 0 || lm > 0
        }
        _ => true,
    }
}

fn pod_matches_quota_scopes(pod: &Value, quota: &Value) -> bool {
    let Some(spec) = quota.get("spec") else {
        return true;
    };
    if let Some(scopes) = spec.get("scopes").and_then(Value::as_array) {
        for s in scopes {
            if let Some(name) = s.as_str()
                && !pod_matches_quota_scope(pod, name)
            {
                return false;
            }
        }
    }
    if let Some(exprs) = spec
        .get("scopeSelector")
        .and_then(|ss| ss.get("matchExpressions"))
        .and_then(Value::as_array)
    {
        for expr in exprs {
            let scope_name = expr.get("scopeName").and_then(Value::as_str).unwrap_or("");
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            match op {
                "Exists" if !pod_matches_quota_scope(pod, scope_name) => return false,
                "DoesNotExist" if pod_matches_quota_scope(pod, scope_name) => return false,
                _ => {}
            }
        }
    }
    true
}

fn compute_namespace_usage(store: &Store, ns: &str, quota: Option<&Value>) -> NamespaceUsage {
    let mut usage = NamespaceUsage::default();

    let pods = store.list_prefix(format!("k8s/v1/pods/{ns}/").as_bytes());
    for entry in &pods {
        if let Ok(pod) = serde_json::from_slice::<Value>(&entry.value) {
            let phase = pod
                .get("status")
                .and_then(|s| s.get("phase"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(phase, "Succeeded" | "Failed") {
                continue;
            }
            if let Some(q) = quota
                && !pod_matches_quota_scopes(&pod, q)
            {
                continue;
            }
            usage.pods += 1;
            let (rc, rm, lc, lm) = pod_resource_totals(&pod);
            usage.req_cpu = usage.req_cpu.saturating_add(rc);
            usage.req_mem = usage.req_mem.saturating_add(rm);
            usage.lim_cpu = usage.lim_cpu.saturating_add(lc);
            usage.lim_mem = usage.lim_mem.saturating_add(lm);
            accumulate_pod_extra_resources(&pod, &mut usage);
        }
    }
    let svcs = store.list_prefix(format!("k8s/v1/services/{ns}/").as_bytes());
    usage.services = svcs.len() as u64;
    for entry in &svcs {
        if let Ok(svc) = serde_json::from_slice::<Value>(&entry.value) {
            let (np, lb) = service_quota_increments(&svc);
            usage.services_nodeports = usage.services_nodeports.saturating_add(np);
            usage.services_loadbalancers = usage.services_loadbalancers.saturating_add(lb);
        }
    }
    usage.configmaps = store
        .list_prefix(format!("k8s/v1/configmaps/{ns}/").as_bytes())
        .len() as u64;
    usage.secrets = store
        .list_prefix(format!("k8s/v1/secrets/{ns}/").as_bytes())
        .len() as u64;
    let pvc_entries = store.list_prefix(format!("k8s/v1/persistentvolumeclaims/{ns}/").as_bytes());
    usage.pvcs = pvc_entries.len() as u64;
    for entry in &pvc_entries {
        if let Ok(pvc) = serde_json::from_slice::<Value>(&entry.value) {
            let bytes = pvc
                .get("spec")
                .and_then(|s| s.get("resources"))
                .and_then(|r| r.get("requests"))
                .and_then(|r| r.get("storage"))
                .and_then(Value::as_str)
                .and_then(parse_memory_bytes)
                .unwrap_or(0);
            usage.req_storage = usage.req_storage.saturating_add(bytes);
            if let Some(sc) = pvc
                .get("spec")
                .and_then(|s| s.get("storageClassName"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let sc_entry = usage
                    .pvc_by_storage_class
                    .entry(sc.to_string())
                    .or_insert((0, 0));
                sc_entry.0 += 1;
                sc_entry.1 = sc_entry.1.saturating_add(bytes);
            }
        }
    }
    usage.replicationcontrollers = store
        .list_prefix(format!("k8s/v1/replicationcontrollers/{ns}/").as_bytes())
        .len() as u64;
    usage.resourcequotas = store
        .list_prefix(format!("k8s/v1/resourcequotas/{ns}/").as_bytes())
        .len() as u64;
    usage
}

fn quota_used_value_for_key(
    store: &Store,
    ns: &str,
    usage: &NamespaceUsage,
    key: &str,
) -> Option<(u64, String)> {
    match key {
        "pods" | "count/pods" => Some((usage.pods, usage.pods.to_string())),
        "services" | "count/services" => Some((usage.services, usage.services.to_string())),
        "services.nodeports" => Some((
            usage.services_nodeports,
            usage.services_nodeports.to_string(),
        )),
        "services.loadbalancers" => Some((
            usage.services_loadbalancers,
            usage.services_loadbalancers.to_string(),
        )),
        "configmaps" | "count/configmaps" => Some((usage.configmaps, usage.configmaps.to_string())),
        "secrets" | "count/secrets" => Some((usage.secrets, usage.secrets.to_string())),
        "persistentvolumeclaims" | "count/persistentvolumeclaims" => {
            Some((usage.pvcs, usage.pvcs.to_string()))
        }
        "replicationcontrollers" | "count/replicationcontrollers" => Some((
            usage.replicationcontrollers,
            usage.replicationcontrollers.to_string(),
        )),
        "resourcequotas" | "count/resourcequotas" => {
            Some((usage.resourcequotas, usage.resourcequotas.to_string()))
        }
        "requests.cpu" | "cpu" => Some((usage.req_cpu, format_cpu_millicores(usage.req_cpu))),
        "requests.memory" | "memory" => Some((usage.req_mem, format_memory_bytes(usage.req_mem))),
        "limits.cpu" => Some((usage.lim_cpu, format_cpu_millicores(usage.lim_cpu))),
        "limits.memory" => Some((usage.lim_mem, format_memory_bytes(usage.lim_mem))),
        "ephemeral-storage" | "requests.ephemeral-storage" => Some((
            usage.req_ephemeral_storage,
            format_memory_bytes(usage.req_ephemeral_storage),
        )),
        "limits.ephemeral-storage" => Some((
            usage.lim_ephemeral_storage,
            format_memory_bytes(usage.lim_ephemeral_storage),
        )),
        "requests.storage" => Some((usage.req_storage, format_memory_bytes(usage.req_storage))),
        other => {
            if let Some((sc, suffix)) = other.split_once(".storageclass.storage.k8s.io/") {
                let (cnt, bytes) = usage
                    .pvc_by_storage_class
                    .get(sc)
                    .copied()
                    .unwrap_or((0, 0));
                if suffix == "persistentvolumeclaims" {
                    return Some((cnt, cnt.to_string()));
                }
                if suffix == "requests.storage" {
                    return Some((bytes, format_memory_bytes(bytes)));
                }
            }
            if let Some(ext) = other.strip_prefix("requests.")
                && ext.contains('/')
            {
                let v = usage.extended_requests.get(ext).copied().unwrap_or(0);
                return Some((v, v.to_string()));
            }
            if let Some(ext) = other.strip_prefix("limits.")
                && ext.contains('/')
            {
                let v = usage.extended_limits.get(ext).copied().unwrap_or(0);
                return Some((v, v.to_string()));
            }
            if let Some(rest) = other.strip_prefix("count/") {
                let prefix = match rest.split_once('.') {
                    Some((plural, grp)) => format!("k8s/{grp}/v1/{plural}/{ns}/"),
                    None => format!("k8s/v1/{rest}/{ns}/"),
                };
                let count = store.list_prefix(prefix.as_bytes()).len() as u64;
                return Some((count, count.to_string()));
            }
            None
        }
    }
}

fn parse_hard_limit(key: &str, raw: &Value) -> Option<u64> {
    if let Some(n) = raw.as_u64() {
        return Some(n);
    }
    let s = raw.as_str()?;
    match key {
        "requests.cpu" | "cpu" | "limits.cpu" => parse_cpu_millicores(s),
        "requests.memory"
        | "memory"
        | "limits.memory"
        | "ephemeral-storage"
        | "requests.ephemeral-storage"
        | "limits.ephemeral-storage"
        | "requests.storage" => parse_memory_bytes(s),
        k if k.ends_with(".storageclass.storage.k8s.io/requests.storage") => parse_memory_bytes(s),
        _ => s.trim().parse::<u64>().ok(),
    }
}

/// Checks all `ResourceQuota` objects in `ns` before creating a new resource.
/// Returns `Err(reason)` (mapped to 403 Forbidden) if any hard limit would be exceeded.
pub(crate) fn check_resource_quota(
    store: &Store,
    ns: &str,
    group: &str,
    plural: &str,
    incoming: &Value,
) -> Result<(), String> {
    let quotas = store.list_prefix(format!("k8s/v1/resourcequotas/{ns}/").as_bytes());
    if quotas.is_empty() {
        return Ok(());
    }

    let count_key = if group == "v1" {
        format!("count/{plural}")
    } else {
        let api_group = group.split_once('/').map_or(group, |(g, _)| g);
        format!("count/{plural}.{api_group}")
    };

    for entry in &quotas {
        let Ok(quota) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let current = compute_namespace_usage(store, ns, Some(&quota));
        let mut projected = NamespaceUsage {
            pods: current.pods,
            services: current.services,
            services_nodeports: current.services_nodeports,
            services_loadbalancers: current.services_loadbalancers,
            configmaps: current.configmaps,
            secrets: current.secrets,
            pvcs: current.pvcs,
            replicationcontrollers: current.replicationcontrollers,
            resourcequotas: current.resourcequotas,
            req_cpu: current.req_cpu,
            req_mem: current.req_mem,
            lim_cpu: current.lim_cpu,
            lim_mem: current.lim_mem,
            req_ephemeral_storage: current.req_ephemeral_storage,
            lim_ephemeral_storage: current.lim_ephemeral_storage,
            req_storage: current.req_storage,
            pvc_by_storage_class: current.pvc_by_storage_class.clone(),
            extended_requests: current.extended_requests.clone(),
            extended_limits: current.extended_limits.clone(),
        };
        if group == "v1" {
            match plural {
                "pods" => {
                    if pod_matches_quota_scopes(incoming, &quota) {
                        projected.pods += 1;
                        let (rc, rm, lc, lm) = pod_resource_totals(incoming);
                        projected.req_cpu = projected.req_cpu.saturating_add(rc);
                        projected.req_mem = projected.req_mem.saturating_add(rm);
                        projected.lim_cpu = projected.lim_cpu.saturating_add(lc);
                        projected.lim_mem = projected.lim_mem.saturating_add(lm);
                        accumulate_pod_extra_resources(incoming, &mut projected);
                    }
                }
                "services" => {
                    projected.services += 1;
                    let (np, lb) = service_quota_increments(incoming);
                    projected.services_nodeports = projected.services_nodeports.saturating_add(np);
                    projected.services_loadbalancers =
                        projected.services_loadbalancers.saturating_add(lb);
                }
                "configmaps" => projected.configmaps += 1,
                "secrets" => projected.secrets += 1,
                "persistentvolumeclaims" => projected.pvcs += 1,
                "replicationcontrollers" => projected.replicationcontrollers += 1,
                "resourcequotas" => projected.resourcequotas += 1,
                _ => {}
            }
        }
        let quota_name = quota
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("quota");
        let Some(hard) = quota
            .get("spec")
            .and_then(|s| s.get("hard"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        for (k, hard_val) in hard {
            let Some(limit) = parse_hard_limit(k, hard_val) else {
                continue;
            };
            let (cur_num, proj_num, used_str) = if k == &count_key && group != "v1" {
                let Some((c, _)) = quota_used_value_for_key(store, ns, &current, k) else {
                    continue;
                };
                let p = c.saturating_add(1);
                (c, p, p.to_string())
            } else {
                let Some((c, _)) = quota_used_value_for_key(store, ns, &current, k) else {
                    continue;
                };
                let Some((p, p_str)) = quota_used_value_for_key(store, ns, &projected, k) else {
                    continue;
                };
                (c, p, p_str)
            };
            // Only reject if this request actually increases consumption of resource k past limit.
            if proj_num > cur_num && proj_num > limit {
                let req_delta = proj_num - cur_num;
                let hard_str = hard_val
                    .as_str()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| hard_val.to_string());
                return Err(format!(
                    "exceeded quota: {quota_name}, requested: {k}={req_delta}, used: {k}={cur_num}, limited: {k}={hard_str} (would reach {used_str})"
                ));
            }
        }
    }
    Ok(())
}

/// Reconciles `status.hard` and `status.used` on all `ResourceQuota` objects in `ns`.
pub(crate) fn reconcile_resource_quotas(store: &Store, ns: &str) {
    let quotas = store.list_prefix(format!("k8s/v1/resourcequotas/{ns}/").as_bytes());
    if quotas.is_empty() {
        return;
    }
    for entry in quotas {
        let Ok(mut quota) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let usage = compute_namespace_usage(store, ns, Some(&quota));
        let Some(hard) = quota
            .get("spec")
            .and_then(|s| s.get("hard"))
            .and_then(Value::as_object)
            .cloned()
        else {
            continue;
        };
        let mut used = Map::new();
        for k in hard.keys() {
            if let Some((_, used_str)) = quota_used_value_for_key(store, ns, &usage, k) {
                used.insert(k.clone(), Value::String(used_str));
            }
        }
        let new_status = json!({
            "hard": Value::Object(hard),
            "used": Value::Object(used),
        });
        if quota.get("status") != Some(&new_status) {
            if let Some(root) = quota.as_object_mut() {
                root.insert("status".to_string(), new_status);
            }
            if let Ok(encoded) = serde_json::to_vec(&quota) {
                let _ = store.put(entry.key, encoded);
            }
        }
    }
}

/// Applies `LimitRange` defaults (`default`, `defaultRequest`) to Pod containers and validates
/// `min`/`max` bounds. Returns `Err(reason)` (403 Forbidden) on violation.
pub(crate) fn apply_and_validate_limit_ranges(
    store: &Store,
    ns: &str,
    pod: &mut Value,
) -> Result<(), String> {
    let entries = store.list_prefix(format!("k8s/v1/limitranges/{ns}/").as_bytes());
    if entries.is_empty() {
        return Ok(());
    }

    let mut limit_items = Vec::new();
    for entry in &entries {
        if let Ok(lr) = serde_json::from_slice::<Value>(&entry.value)
            && let Some(arr) = lr
                .get("spec")
                .and_then(|s| s.get("limits"))
                .and_then(Value::as_array)
        {
            for item in arr {
                let item_type = item
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("Container");
                if item_type == "Container" {
                    limit_items.push(item.clone());
                }
            }
        }
    }
    if limit_items.is_empty() {
        return Ok(());
    }

    let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) else {
        return Ok(());
    };

    for field in ["containers", "initContainers"] {
        let Some(containers) = spec.get_mut(field).and_then(Value::as_array_mut) else {
            continue;
        };
        for container in containers {
            let cname = container
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("container")
                .to_string();
            let Some(c_obj) = container.as_object_mut() else {
                continue;
            };
            let res_val = c_obj
                .entry("resources".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            let Some(res_map) = res_val.as_object_mut() else {
                continue;
            };

            // Kubernetes Pod defaulting: if a container explicitly specifies limits[k] without
            // requests[k], default requests[k] = limits[k] before applying LimitRange defaults.
            if let Some(explicit_limits) = res_map.get("limits").and_then(Value::as_object).cloned()
                && !explicit_limits.is_empty()
            {
                let req_map = res_map
                    .entry("requests".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(rmap) = req_map.as_object_mut() {
                    for (k, v) in explicit_limits {
                        rmap.entry(k).or_insert(v);
                    }
                }
            }

            for item in &limit_items {
                // Apply default limits
                if let Some(defaults) = item.get("default").and_then(Value::as_object) {
                    let lim_map = res_map
                        .entry("limits".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(lmap) = lim_map.as_object_mut() {
                        for (k, v) in defaults {
                            lmap.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                }
                // Apply default requests
                if let Some(def_req) = item.get("defaultRequest").and_then(Value::as_object) {
                    let req_map = res_map
                        .entry("requests".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(rmap) = req_map.as_object_mut() {
                        for (k, v) in def_req {
                            rmap.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                }
                // If LimitRange default set limits[k] without a corresponding defaultRequest[k],
                // Kubernetes defaults requests[k] = limits[k].
                if let Some(defaults) = item.get("default").and_then(Value::as_object) {
                    let req_map = res_map
                        .entry("requests".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(rmap) = req_map.as_object_mut() {
                        for (k, v) in defaults {
                            rmap.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                }

                // Validate min / max bounds against both requests and limits
                for &(bound_kind, is_min) in &[("min", true), ("max", false)] {
                    let Some(bounds) = item.get(bound_kind).and_then(Value::as_object) else {
                        continue;
                    };
                    for (res_name, bound_val) in bounds {
                        let Some(bound_str) = bound_val.as_str() else {
                            continue;
                        };
                        let bound_num = match res_name.as_str() {
                            "cpu" => parse_cpu_millicores(bound_str),
                            "memory" | "ephemeral-storage" => parse_memory_bytes(bound_str),
                            _ => bound_str.parse::<u64>().ok(),
                        };
                        let Some(b_num) = bound_num else {
                            continue;
                        };

                        for section in ["requests", "limits"] {
                            if let Some(val_str) = res_map
                                .get(section)
                                .and_then(|s| s.get(res_name))
                                .and_then(Value::as_str)
                            {
                                let actual_num = match res_name.as_str() {
                                    "cpu" => parse_cpu_millicores(val_str),
                                    "memory" | "ephemeral-storage" => parse_memory_bytes(val_str),
                                    _ => val_str.parse::<u64>().ok(),
                                };
                                if let Some(a_num) = actual_num {
                                    if is_min && a_num < b_num {
                                        return Err(format!(
                                            "minimum {res_name} usage per Container is {bound_str}, but {section} for container \"{cname}\" is {val_str}"
                                        ));
                                    }
                                    if !is_min && a_num > b_num {
                                        return Err(format!(
                                            "maximum {res_name} usage per Container is {bound_str}, but {section} for container \"{cname}\" is {val_str}"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// Resolves `spec.priorityClassName` -> `spec.priority` on Pod creation (or applies the
/// `globalDefault: true` `PriorityClass` when unset).
pub(crate) fn resolve_pod_priority(store: &Store, pod: &mut Value) -> Result<(), String> {
    let pc_name = pod
        .get("spec")
        .and_then(|s| s.get("priorityClassName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(name) = pc_name {
        let key = format!("k8s/scheduling.k8s.io/v1/priorityclasses/_cluster/{name}");
        let Some(entry) = store.get(key.as_bytes()) else {
            return Err(format!("no PriorityClass with name \"{name}\" was found"));
        };
        let pc: Value = serde_json::from_slice(&entry.value).unwrap_or_else(|_| json!({}));
        let value = pc.get("value").and_then(Value::as_i64).unwrap_or(0);
        let preemption = pc
            .get("preemptionPolicy")
            .and_then(Value::as_str)
            .unwrap_or("PreemptLowerPriority")
            .to_string();
        if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
            spec.insert("priority".to_string(), json!(value));
            spec.entry("preemptionPolicy".to_string())
                .or_insert_with(|| Value::String(preemption));
        }
        return Ok(());
    }

    // Check for a globalDefault PriorityClass.
    let all_pcs = store.list_prefix(b"k8s/scheduling.k8s.io/v1/priorityclasses/");
    for entry in all_pcs {
        if let Ok(pc) = serde_json::from_slice::<Value>(&entry.value)
            && pc.get("globalDefault").and_then(Value::as_bool) == Some(true)
        {
            let name = pc
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let value = pc.get("value").and_then(Value::as_i64).unwrap_or(0);
            let preemption = pc
                .get("preemptionPolicy")
                .and_then(Value::as_str)
                .unwrap_or("PreemptLowerPriority")
                .to_string();
            if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
                spec.insert("priorityClassName".to_string(), Value::String(name));
                spec.insert("priority".to_string(), json!(value));
                spec.entry("preemptionPolicy".to_string())
                    .or_insert_with(|| Value::String(preemption));
            }
            break;
        }
    }
    Ok(())
}

fn pod_matches_pdb_selector(pod: &Value, selector: &Value) -> bool {
    let labels = pod
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object);

    if let Some(match_labels) = selector.get("matchLabels").and_then(Value::as_object) {
        let Some(pod_labels) = labels else {
            return match_labels.is_empty();
        };
        for (k, v) in match_labels {
            if pod_labels.get(k).and_then(Value::as_str) != v.as_str() {
                return false;
            }
        }
    }
    if let Some(exprs) = selector.get("matchExpressions").and_then(Value::as_array) {
        for expr in exprs {
            let key = expr.get("key").and_then(Value::as_str).unwrap_or("");
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            let values: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let actual = labels.and_then(|m| m.get(key)).and_then(Value::as_str);
            let ok = match op {
                "In" => actual.is_some_and(|v| values.contains(&v)),
                "NotIn" => actual.is_none_or(|v| !values.contains(&v)),
                "Exists" => actual.is_some(),
                "DoesNotExist" => actual.is_none(),
                _ => true,
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

fn is_pod_active_for_pdb(pod: &Value) -> bool {
    if pod
        .get("metadata")
        .and_then(|m| m.get("deletionTimestamp"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return false;
    }
    let phase = pod
        .get("status")
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        .unwrap_or("");
    !matches!(phase, "Succeeded" | "Failed")
}

fn is_pod_healthy_for_pdb(pod: &Value) -> bool {
    if !is_pod_active_for_pdb(pod) {
        return false;
    }
    if let Some(conds) = pod
        .get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
    {
        for c in conds {
            if c.get("type").and_then(Value::as_str) == Some("Ready") {
                return c.get("status").and_then(Value::as_str) == Some("True");
            }
        }
    }
    let phase = pod
        .get("status")
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        .unwrap_or("");
    phase.is_empty() || phase == "Running"
}

fn parse_int_or_percent(val: &Value, total: u64, round_up: bool) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if let Some(pct_str) = trimmed.strip_suffix('%')
            && let Ok(pct) = pct_str.trim().parse::<u64>()
        {
            let num = total.saturating_mul(pct);
            return Some(if round_up {
                num.div_ceil(100)
            } else {
                num / 100
            });
        }
        if let Ok(n) = trimmed.parse::<u64>() {
            return Some(n);
        }
    }
    None
}

fn compute_pdb_status(pdb: &Value, pods: &[Value]) -> Value {
    let selector = pdb
        .get("spec")
        .and_then(|s| s.get("selector"))
        .unwrap_or(&Value::Null);

    let mut expected_pods = 0u64;
    let mut current_healthy = 0u64;
    for pod in pods {
        if !is_pod_active_for_pdb(pod) {
            continue;
        }
        if pod_matches_pdb_selector(pod, selector) {
            expected_pods += 1;
            if is_pod_healthy_for_pdb(pod) {
                current_healthy += 1;
            }
        }
    }

    let spec = pdb.get("spec").unwrap_or(&Value::Null);
    let desired_healthy = if let Some(min_av) = spec.get("minAvailable").filter(|v| !v.is_null()) {
        parse_int_or_percent(min_av, expected_pods, true).unwrap_or(0)
    } else if let Some(max_unav) = spec.get("maxUnavailable").filter(|v| !v.is_null()) {
        let max_u = parse_int_or_percent(max_unav, expected_pods, false).unwrap_or(0);
        expected_pods.saturating_sub(max_u)
    } else {
        0
    };

    let disruptions_allowed = current_healthy.saturating_sub(desired_healthy);
    let observed_gen = pdb
        .get("metadata")
        .and_then(|m| m.get("generation"))
        .and_then(Value::as_i64)
        .unwrap_or(1);

    let mut status = Map::new();
    status.insert("observedGeneration".to_string(), json!(observed_gen));
    status.insert("currentHealthy".to_string(), json!(current_healthy));
    status.insert("desiredHealthy".to_string(), json!(desired_healthy));
    status.insert("expectedPods".to_string(), json!(expected_pods));
    status.insert("disruptionsAllowed".to_string(), json!(disruptions_allowed));
    if let Some(dp) = pdb
        .get("status")
        .and_then(|s| s.get("disruptedPods"))
        .and_then(Value::as_object)
        && !dp.is_empty()
    {
        status.insert("disruptedPods".to_string(), Value::Object(dp.clone()));
    }
    let mut conds: Vec<Value> = pdb
        .get("status")
        .and_then(|s| s.get("conditions"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let (da_status, da_reason) = if disruptions_allowed > 0 {
        ("True", "SufficientPods")
    } else if expected_pods == 0 {
        ("False", "NoPods")
    } else {
        ("False", "InsufficientPods")
    };
    let da_cond = json!({
        "type": "DisruptionAllowed",
        "status": da_status,
        "observedGeneration": observed_gen,
        "reason": da_reason,
        "message": "",
        "lastTransitionTime": crate::http_shim::rfc3339_now()
    });
    if let Some(existing) = conds
        .iter_mut()
        .find(|c| c.get("type").and_then(Value::as_str) == Some("DisruptionAllowed"))
    {
        if let Some(lt) = existing.get("lastTransitionTime").cloned()
            && let Some(m) = da_cond.clone().as_object().cloned()
        {
            let mut updated = m;
            updated.insert("lastTransitionTime".to_string(), lt);
            *existing = Value::Object(updated);
        } else {
            *existing = da_cond;
        }
    } else {
        conds.push(da_cond);
    }
    status.insert("conditions".to_string(), Value::Array(conds));
    Value::Object(status)
}

/// Records an evicted pod in `status.disruptedPods` on all matching PDBs in `ns`.
pub(crate) fn record_pod_disruption(
    store: &Store,
    ns: &str,
    pod: &Value,
    pod_name: &str,
    ts: &str,
) {
    let pdbs = store.list_prefix(format!("k8s/policy/v1/poddisruptionbudgets/{ns}/").as_bytes());
    for entry in pdbs {
        let Ok(mut pdb) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let selector = pdb
            .get("spec")
            .and_then(|s| s.get("selector"))
            .unwrap_or(&Value::Null);
        if !pod_matches_pdb_selector(pod, selector) {
            continue;
        }
        if let Some(root) = pdb.as_object_mut() {
            let st = root
                .entry("status".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(stm) = st.as_object_mut() {
                let dp = stm
                    .entry("disruptedPods".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(dpm) = dp.as_object_mut() {
                    dpm.insert(pod_name.to_string(), Value::String(ts.to_string()));
                }
            }
        }
        if let Ok(encoded) = serde_json::to_vec(&pdb) {
            let _ = store.put(entry.key, encoded);
        }
    }
}

/// Reconciles `status` on all `PodDisruptionBudget` objects in `ns`.
pub(crate) fn reconcile_pdbs_in_namespace(store: &Store, ns: &str) {
    let pdbs = store.list_prefix(format!("k8s/policy/v1/poddisruptionbudgets/{ns}/").as_bytes());
    if pdbs.is_empty() {
        return;
    }
    let pods: Vec<Value> = store
        .list_prefix(format!("k8s/v1/pods/{ns}/").as_bytes())
        .into_iter()
        .filter_map(|e| serde_json::from_slice::<Value>(&e.value).ok())
        .collect();

    for entry in pdbs {
        let Ok(mut pdb) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let new_status = compute_pdb_status(&pdb, &pods);
        if pdb.get("status") != Some(&new_status) {
            if let Some(root) = pdb.as_object_mut() {
                root.insert("status".to_string(), new_status);
            }
            if let Ok(encoded) = serde_json::to_vec(&pdb) {
                let _ = store.put(entry.key, encoded);
            }
        }
    }
}

/// Checks whether evicting `pod` in `ns` is allowed by all matching `PodDisruptionBudget`s.
/// Returns `Err(reason)` (mapped to 429 Too Many Requests) when `disruptionsAllowed == 0`.
pub(crate) fn check_pod_eviction_allowed(
    store: &Store,
    ns: &str,
    pod: &Value,
) -> Result<(), String> {
    let pdbs = store.list_prefix(format!("k8s/policy/v1/poddisruptionbudgets/{ns}/").as_bytes());
    if pdbs.is_empty() {
        return Ok(());
    }
    let pods: Vec<Value> = store
        .list_prefix(format!("k8s/v1/pods/{ns}/").as_bytes())
        .into_iter()
        .filter_map(|e| serde_json::from_slice::<Value>(&e.value).ok())
        .collect();

    for entry in &pdbs {
        let Ok(pdb) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let selector = pdb
            .get("spec")
            .and_then(|s| s.get("selector"))
            .unwrap_or(&Value::Null);
        if !pod_matches_pdb_selector(pod, selector) {
            continue;
        }
        let status = compute_pdb_status(&pdb, &pods);
        let allowed = status
            .get("disruptionsAllowed")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if allowed == 0 {
            let pdb_name = pdb
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("pdb");
            return Err(format!(
                "Cannot evict pod as it would violate the pod's disruption budget \"{pdb_name}\"."
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantity_parsers_handle_k8s_units() {
        assert_eq!(parse_cpu_millicores("500m"), Some(500));
        assert_eq!(parse_cpu_millicores("2"), Some(2000));
        assert_eq!(parse_cpu_millicores("0.5"), Some(500));
        assert_eq!(parse_memory_bytes("128Mi"), Some(128 * 1024 * 1024));
        assert_eq!(parse_memory_bytes("1Gi"), Some(1024 * 1024 * 1024));
    }

    #[test]
    fn resource_quota_enforces_loadbalancer_nodeport_consumption() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let ns = "rq-svc";

        let quota = json!({
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": { "name": "test-quota", "namespace": ns },
            "spec": {
                "hard": {
                    "services": "5",
                    "services.nodeports": "1",
                    "services.loadbalancers": "1"
                }
            }
        });
        store
            .put(
                format!("k8s/v1/resourcequotas/{ns}/test-quota").into_bytes(),
                serde_json::to_vec(&quota).unwrap(),
            )
            .unwrap();

        // 1. ClusterIP service succeeds
        let cluster_ip = json!({
            "metadata": { "name": "svc-cip", "namespace": ns },
            "spec": { "type": "ClusterIP", "ports": [{ "port": 80 }] }
        });
        assert!(check_resource_quota(&store, ns, "v1", "services", &cluster_ip).is_ok());
        store
            .put(
                format!("k8s/v1/services/{ns}/svc-cip").into_bytes(),
                serde_json::to_vec(&cluster_ip).unwrap(),
            )
            .unwrap();

        // 2. NodePort service succeeds (uses 1/1 services.nodeports)
        let node_port = json!({
            "metadata": { "name": "svc-np", "namespace": ns },
            "spec": { "type": "NodePort", "ports": [{ "port": 80 }] }
        });
        assert!(check_resource_quota(&store, ns, "v1", "services", &node_port).is_ok());
        store
            .put(
                format!("k8s/v1/services/{ns}/svc-np").into_bytes(),
                serde_json::to_vec(&node_port).unwrap(),
            )
            .unwrap();

        // 3. LoadBalancer service with NodePort (default allocateLoadBalancerNodePorts=true) MUST be rejected
        let lb_with_np = json!({
            "metadata": { "name": "svc-lb-np", "namespace": ns },
            "spec": {
                "type": "LoadBalancer",
                "allocateLoadBalancerNodePorts": true,
                "ports": [{ "port": 80 }]
            }
        });
        let err = check_resource_quota(&store, ns, "v1", "services", &lb_with_np)
            .expect_err("LoadBalancer with NodePort must exceed services.nodeports quota");
        assert!(err.contains("exceeded quota: test-quota"));
        assert!(err.contains("services.nodeports"));

        // 4. LoadBalancer service with allocateLoadBalancerNodePorts=false succeeds (uses 1/1 services.loadbalancers)
        let lb_no_np = json!({
            "metadata": { "name": "svc-lb-no-np", "namespace": ns },
            "spec": {
                "type": "LoadBalancer",
                "allocateLoadBalancerNodePorts": false,
                "ports": [{ "port": 80 }]
            }
        });
        assert!(check_resource_quota(&store, ns, "v1", "services", &lb_no_np).is_ok());
    }

    #[test]
    fn resource_quota_tracks_ephemeral_storage_extended_and_replicaset_counts() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let ns = "rq-ext";
        let quota = json!({
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": { "name": "q1", "namespace": ns },
            "spec": {
                "hard": {
                    "count/replicasets.apps": "5",
                    "ephemeral-storage": "50Gi",
                    "requests.storage": "10Gi",
                    "gold.storageclass.storage.k8s.io/persistentvolumeclaims": "10",
                    "gold.storageclass.storage.k8s.io/requests.storage": "10Gi",
                    "requests.example.com/dongle": "3"
                }
            }
        });
        store
            .put(
                format!("k8s/v1/resourcequotas/{ns}/q1").into_bytes(),
                serde_json::to_vec(&quota).unwrap(),
            )
            .unwrap();
        let rs = json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": { "name": "rs1", "namespace": ns }
        });
        store
            .put(
                format!("k8s/apps/v1/replicasets/{ns}/rs1").into_bytes(),
                serde_json::to_vec(&rs).unwrap(),
            )
            .unwrap();
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p1", "namespace": ns },
            "spec": {
                "containers": [{
                    "name": "c",
                    "image": "busybox",
                    "resources": {
                        "requests": {
                            "ephemeral-storage": "1Gi",
                            "example.com/dongle": "2"
                        }
                    }
                }]
            }
        });
        store
            .put(
                format!("k8s/v1/pods/{ns}/p1").into_bytes(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
        reconcile_resource_quotas(&store, ns);
        let updated: Value = serde_json::from_slice(
            &store
                .get(format!("k8s/v1/resourcequotas/{ns}/q1").as_bytes())
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(updated["status"]["used"]["count/replicasets.apps"], "1");
        assert_eq!(
            updated["status"]["used"]["requests.example.com/dongle"],
            "2"
        );
        assert_eq!(
            updated["status"]["used"]["gold.storageclass.storage.k8s.io/persistentvolumeclaims"],
            "0"
        );
        assert_eq!(updated["status"]["used"]["requests.storage"], "0");
        assert_ne!(updated["status"]["used"]["ephemeral-storage"], "0");
    }

    #[test]
    fn resource_quota_terminating_scope_excludes_non_terminating_pods() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let ns = "rq-term";
        let quota = json!({
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": { "name": "quota-terminating", "namespace": ns },
            "spec": {
                "scopes": ["Terminating"],
                "hard": { "pods": "5", "requests.cpu": "1" }
            }
        });
        store
            .put(
                format!("k8s/v1/resourcequotas/{ns}/quota-terminating").into_bytes(),
                serde_json::to_vec(&quota).unwrap(),
            )
            .unwrap();
        let non_term_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p1", "namespace": ns },
            "spec": {
                "containers": [{
                    "name": "c",
                    "image": "busybox",
                    "resources": { "requests": { "cpu": "500m" } }
                }]
            }
        });
        store
            .put(
                format!("k8s/v1/pods/{ns}/p1").into_bytes(),
                serde_json::to_vec(&non_term_pod).unwrap(),
            )
            .unwrap();
        reconcile_resource_quotas(&store, ns);
        let stored: Value = serde_json::from_slice(
            &store
                .get(format!("k8s/v1/resourcequotas/{ns}/quota-terminating").as_bytes())
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(stored["status"]["used"]["pods"], "0");
        assert_eq!(stored["status"]["used"]["requests.cpu"], "0");
    }

    #[test]
    fn resource_quota_enforces_extended_resources_and_ephemeral_storage() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let quota = json!({
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": { "name": "ext-quota", "namespace": "qns" },
            "spec": {
                "hard": {
                    "pods": "4",
                    "requests.cpu": "2",
                    "requests.memory": "1Gi",
                    "requests.ephemeral-storage": "50Gi",
                    "requests.example.com/dongle": "3"
                }
            }
        });
        store
            .put(
                b"k8s/v1/resourcequotas/qns/ext-quota".to_vec(),
                serde_json::to_vec(&quota).unwrap(),
            )
            .unwrap();
        let pod1 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p1", "namespace": "qns" },
            "spec": {
                "containers": [{
                    "name": "c",
                    "image": "busybox",
                    "resources": {
                        "requests": {
                            "cpu": "500m",
                            "memory": "100Mi",
                            "ephemeral-storage": "20Gi",
                            "example.com/dongle": "2"
                        },
                        "limits": {
                            "example.com/dongle": "2"
                        }
                    }
                }]
            }
        });
        assert!(check_resource_quota(&store, "qns", "v1", "pods", &pod1).is_ok());
        store
            .put(
                b"k8s/v1/pods/qns/p1".to_vec(),
                serde_json::to_vec(&pod1).unwrap(),
            )
            .unwrap();
        let pod2 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p2", "namespace": "qns" },
            "spec": {
                "containers": [{
                    "name": "c",
                    "image": "busybox",
                    "resources": {
                        "requests": {
                            "cpu": "500m",
                            "memory": "100Mi",
                            "ephemeral-storage": "20Gi",
                            "example.com/dongle": "2"
                        },
                        "limits": {
                            "example.com/dongle": "2"
                        }
                    }
                }]
            }
        });
        let err = check_resource_quota(&store, "qns", "v1", "pods", &pod2).unwrap_err();
        assert!(
            err.contains("requests.example.com/dongle"),
            "expected extended resource quota error"
        );
    }
}
