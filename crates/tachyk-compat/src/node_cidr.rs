//! Per-node `spec.podCIDR` / `spec.podCIDRs` allocation for Kubernetes `Node` objects.
//!
//! Each node owns one subnet carved out of the cluster pod CIDR (default
//! `10.244.0.0/16`, split into `/24` blocks). Allocation runs off the API request
//! path in the native node projector and a background `Node` watcher, so reads and
//! writes on the hot path are untouched. Existing `spec.podCIDR` values, including
//! manually configured ones, are never rewritten.

use serde_json::{Value, json};

use std::net::Ipv4Addr;
use std::sync::{Arc, OnceLock};
use tachyk_store::{Store, WatchError};
use tokio::sync::oneshot;

/// Store prefix holding Kubernetes `Node` objects.
pub(crate) const K8S_NODES_PREFIX: &[u8] = b"k8s/v1/nodes/";
/// Default cluster-wide pod CIDR.
pub const DEFAULT_CLUSTER_CIDR: &str = "10.244.0.0/16";
/// Default prefix length of each per-node pod CIDR.
pub const DEFAULT_NODE_CIDR_MASK: u8 = 24;
/// Environment variable overriding the cluster pod CIDR.
pub const CLUSTER_CIDR_ENV: &str = "TACHYK_CLUSTER_CIDR";
/// Environment variable overriding the per-node mask size.
pub const NODE_CIDR_MASK_ENV: &str = "TACHYK_NODE_CIDR_MASK_SIZE";

/// Cluster pod CIDR settings used to carve per-node subnets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCidrConfig {
    network: u32,
    cluster_prefix: u8,
    node_mask: u8,
}

impl Default for NodeCidrConfig {
    fn default() -> Self {
        Self::new(DEFAULT_CLUSTER_CIDR, DEFAULT_NODE_CIDR_MASK)
            .expect("default cluster CIDR settings are valid")
    }
}

impl NodeCidrConfig {
    /// Validates an IPv4 cluster CIDR and a node mask between the cluster prefix and `/30`.
    pub fn new(cluster_cidr: &str, node_mask: u8) -> Result<Self, String> {
        let (network, cluster_prefix) = parse_ipv4_cidr(cluster_cidr)
            .ok_or_else(|| format!("invalid cluster CIDR '{cluster_cidr}'"))?;
        if cluster_prefix > 30 {
            return Err(format!(
                "cluster CIDR '{cluster_cidr}' is too small to hold node subnets"
            ));
        }
        if node_mask < cluster_prefix || node_mask > 30 {
            return Err(format!(
                "node mask size /{node_mask} must be between /{cluster_prefix} and /30"
            ));
        }
        if node_mask - cluster_prefix > 20 {
            return Err(format!(
                "node mask size /{node_mask} splits '{cluster_cidr}' into too many subnets"
            ));
        }
        Ok(Self {
            network,
            cluster_prefix,
            node_mask,
        })
    }

    /// Reads settings from `TACHYK_CLUSTER_CIDR` and `TACHYK_NODE_CIDR_MASK_SIZE`,
    /// falling back to the defaults for unset values.
    pub fn from_env() -> Result<Self, String> {
        let cidr = std::env::var(CLUSTER_CIDR_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_CLUSTER_CIDR.to_string());
        let mask = match std::env::var(NODE_CIDR_MASK_ENV) {
            Ok(v) if !v.trim().is_empty() => v
                .trim()
                .trim_start_matches('/')
                .parse::<u8>()
                .map_err(|_| format!("invalid {NODE_CIDR_MASK_ENV} '{v}'"))?,
            _ => DEFAULT_NODE_CIDR_MASK,
        };
        Self::new(&cidr, mask)
    }

    fn subnet_count(&self) -> u32 {
        1u32 << (self.node_mask - self.cluster_prefix)
    }

    fn subnet_size(&self) -> u64 {
        1u64 << (32 - self.node_mask)
    }

    fn subnet(&self, index: u32) -> (u32, u32) {
        let start = self.network as u64 + index as u64 * self.subnet_size();
        let start = start as u32;
        (start, (start as u64 + self.subnet_size() - 1) as u32)
    }
}

static CONFIG: OnceLock<NodeCidrConfig> = OnceLock::new();

/// Sets the process-wide node CIDR configuration before the Kubernetes shim starts.
/// Later calls are ignored.
pub fn configure_node_cidrs(cfg: NodeCidrConfig) {
    let _ = CONFIG.set(cfg);
}

pub(crate) fn active_config() -> &'static NodeCidrConfig {
    CONFIG.get_or_init(|| match NodeCidrConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("node-cidr: {err}; using defaults");
            NodeCidrConfig::default()
        }
    })
}

fn parse_ipv4_cidr(cidr: &str) -> Option<(u32, u8)> {
    let (ip, prefix) = cidr.trim().split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    Some((u32::from(ip) & mask, prefix))
}

fn cidr_range(cidr: &str) -> Option<(u32, u32)> {
    let (network, prefix) = parse_ipv4_cidr(cidr)?;
    let size = 1u64 << (32 - prefix);
    Some((network, (network as u64 + size - 1) as u32))
}

fn overlaps(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn is_ipv4_cidr(v: &Value) -> Option<&str> {
    v.as_str().filter(|c| parse_ipv4_cidr(c).is_some())
}

/// Returns the node's configured IPv4 pod CIDR, if any (`spec.podCIDR`, else the
/// first IPv4 entry of `spec.podCIDRs`).
fn node_pod_cidr(node: &Value) -> Option<String> {
    node.pointer("/spec/podCIDR")
        .and_then(is_ipv4_cidr)
        .or_else(|| {
            node.pointer("/spec/podCIDRs")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().find_map(is_ipv4_cidr))
        })
        .map(str::to_string)
}

fn node_name(node: &Value, key: &[u8]) -> String {
    node.pointer("/metadata/name")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| String::from_utf8_lossy(key).into_owned())
}

/// Allocates pod CIDRs for every stored `Node` that has none and completes a
/// missing `spec.podCIDR` or `spec.podCIDRs` from the other. Nodes are processed
/// in name order, and each unassigned node receives the lowest subnet that does
/// not overlap any CIDR already held by another node. Returns the number of
/// node objects updated.
pub fn allocate_node_pod_cidrs(store: &Store, cfg: &NodeCidrConfig) -> usize {
    let mut nodes: Vec<(String, Vec<u8>, Value)> = Vec::new();
    for entry in store.list_prefix(K8S_NODES_PREFIX) {
        let Ok(node) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        if !node.is_object() {
            continue;
        }
        let name = node_name(&node, &entry.key);
        nodes.push((name, entry.key.to_vec(), node));
    }
    nodes.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut used: Vec<(u32, u32)> = nodes
        .iter()
        .filter_map(|(_, _, n)| node_pod_cidr(n))
        .filter_map(|c| cidr_range(&c))
        .collect();

    let mut updated = 0;
    for (_, key, mut node) in nodes {
        let existing = node_pod_cidr(&node);
        let cidr = match existing {
            Some(c) => c,
            None => {
                if node
                    .pointer("/metadata/deletionTimestamp")
                    .is_some_and(|v| !v.is_null())
                {
                    continue;
                }
                let free = (0..cfg.subnet_count())
                    .map(|i| cfg.subnet(i))
                    .find(|cand| !used.iter().any(|u| overlaps(*cand, *u)));
                let Some((start, _)) = free else {
                    eprintln!(
                        "node-cidr: cluster pod CIDR exhausted; node '{}' has no podCIDR",
                        node_name(&node, &key)
                    );
                    continue;
                };
                used.push(
                    cfg.subnet(((start as u64 - cfg.network as u64) / cfg.subnet_size()) as u32),
                );
                format!("{}/{}", Ipv4Addr::from(start), cfg.node_mask)
            }
        };

        let Some(spec) = node
            .as_object_mut()
            .map(|o| o.entry("spec").or_insert_with(|| json!({})))
            .and_then(Value::as_object_mut)
        else {
            continue;
        };
        let mut changed = false;
        if spec
            .get("podCIDR")
            .and_then(Value::as_str)
            .is_none_or(|c| c.trim().is_empty())
        {
            spec.insert("podCIDR".to_string(), Value::String(cidr.clone()));
            changed = true;
        }
        let cidrs_has_v4 = spec
            .get("podCIDRs")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|v| is_ipv4_cidr(v).is_some()));
        if !cidrs_has_v4 {
            let primary = spec
                .get("podCIDR")
                .and_then(Value::as_str)
                .unwrap_or(&cidr)
                .to_string();
            match spec.get_mut("podCIDRs").and_then(Value::as_array_mut) {
                Some(arr) => arr.insert(0, Value::String(primary)),
                None => {
                    spec.insert("podCIDRs".to_string(), json!([primary]));
                }
            }
            changed = true;
        }
        if changed {
            // Re-read before writing and merge only the CIDR fields, so a
            // concurrent status or label update is not rolled back. A node
            // deleted in the meantime is not resurrected.
            let Some(current) = store.get(&key) else {
                continue;
            };
            let Ok(mut latest) = serde_json::from_slice::<Value>(&current.value) else {
                continue;
            };
            let Some(latest_spec) = latest
                .as_object_mut()
                .map(|o| o.entry("spec").or_insert_with(|| json!({})))
                .and_then(Value::as_object_mut)
            else {
                continue;
            };
            for field in ["podCIDR", "podCIDRs"] {
                if let Some(v) = spec.get(field) {
                    latest_spec.insert(field.to_string(), v.clone());
                }
            }
            if let Ok(bytes) = serde_json::to_vec(&latest)
                && store.put(key, bytes).is_ok()
            {
                updated += 1;
            }
        }
    }
    updated
}

/// Spawns a background watcher that assigns pod CIDRs to `Node` objects written
/// through the Kubernetes API without one. Runs off the request path.
pub(crate) fn spawn_node_cidr_allocator(store: Arc<Store>) -> oneshot::Sender<()> {
    let cfg = active_config();
    allocate_node_pod_cidrs(&store, cfg);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut watch = store.watch(K8S_NODES_PREFIX.to_vec());
    tokio::spawn(async move {
        loop {
            let ev = tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                res = watch.recv() => res,
            };
            match ev {
                Ok(_) | Err(WatchError::Lagged(_)) => {
                    allocate_node_pod_cidrs(&store, cfg);
                }
                Err(WatchError::Closed) => break,
            }
        }
    });
    stop_tx
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tachyk_store::StoreConfig;

    /// Collects `spec.podCIDR`/`spec.podCIDRs` of stored nodes keyed by name (test helper).
    fn node_cidrs_snapshot(store: &Store) -> BTreeMap<String, (Option<String>, Value)> {
        store
            .list_prefix(K8S_NODES_PREFIX)
            .iter()
            .filter_map(|e| {
                let n: Value = serde_json::from_slice(&e.value).ok()?;
                Some((
                    node_name(&n, &e.key),
                    (
                        n.pointer("/spec/podCIDR")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        n.pointer("/spec/podCIDRs").cloned().unwrap_or(Value::Null),
                    ),
                ))
            })
            .collect()
    }

    fn put_node(store: &Store, name: &str, spec: Value) {
        let obj = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {"name": name},
            "spec": spec,
        });
        store
            .put(
                format!("k8s/v1/nodes/_cluster/{name}").into_bytes(),
                serde_json::to_vec(&obj).unwrap(),
            )
            .unwrap();
    }

    fn open() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        (dir, store)
    }

    #[test]
    fn allocates_lowest_free_subnets_in_name_order() {
        let (_d, store) = open();
        for n in ["node-c", "node-a", "node-b"] {
            put_node(&store, n, json!({}));
        }
        let cfg = NodeCidrConfig::default();
        assert_eq!(allocate_node_pod_cidrs(&store, &cfg), 3);
        let snap = node_cidrs_snapshot(&store);
        assert_eq!(snap["node-a"].0.as_deref(), Some("10.244.0.0/24"));
        assert_eq!(snap["node-b"].0.as_deref(), Some("10.244.1.0/24"));
        assert_eq!(snap["node-c"].0.as_deref(), Some("10.244.2.0/24"));
        assert_eq!(snap["node-b"].1, json!(["10.244.1.0/24"]));
        // Idempotent: a second pass writes nothing.
        assert_eq!(allocate_node_pod_cidrs(&store, &cfg), 0);
    }

    #[test]
    fn preserves_manual_pod_cidr_and_avoids_overlap() {
        let (_d, store) = open();
        put_node(&store, "node-a", json!({}));
        // Manual /23 covers 10.244.2.0/24 and 10.244.3.0/24.
        put_node(&store, "node-b", json!({"podCIDR": "10.244.2.0/23"}));
        put_node(&store, "node-c", json!({"podCIDRs": ["10.244.0.0/24"]}));
        let cfg = NodeCidrConfig::default();
        allocate_node_pod_cidrs(&store, &cfg);
        let snap = node_cidrs_snapshot(&store);
        assert_eq!(snap["node-b"].0.as_deref(), Some("10.244.2.0/23"));
        assert_eq!(snap["node-b"].1, json!(["10.244.2.0/23"]));
        assert_eq!(snap["node-c"].0.as_deref(), Some("10.244.0.0/24"));
        assert_eq!(snap["node-c"].1, json!(["10.244.0.0/24"]));
        assert_eq!(snap["node-a"].0.as_deref(), Some("10.244.1.0/24"));
    }

    #[test]
    fn custom_cluster_cidr_and_mask() {
        let (_d, store) = open();
        put_node(&store, "a", json!({}));
        put_node(&store, "b", json!({}));
        let cfg = NodeCidrConfig::new("10.10.0.0/16", 25).unwrap();
        allocate_node_pod_cidrs(&store, &cfg);
        let snap = node_cidrs_snapshot(&store);
        assert_eq!(snap["a"].0.as_deref(), Some("10.10.0.0/25"));
        assert_eq!(snap["b"].0.as_deref(), Some("10.10.0.128/25"));
        assert!(NodeCidrConfig::new("10.10.0.0/16", 12).is_err());
        assert!(NodeCidrConfig::new("nope", 24).is_err());
    }

    #[test]
    fn exhaustion_leaves_node_unassigned() {
        let (_d, store) = open();
        let cfg = NodeCidrConfig::new("10.20.0.0/24", 24).unwrap();
        put_node(&store, "a", json!({}));
        put_node(&store, "b", json!({}));
        allocate_node_pod_cidrs(&store, &cfg);
        let snap = node_cidrs_snapshot(&store);
        assert_eq!(snap["a"].0.as_deref(), Some("10.20.0.0/24"));
        assert_eq!(snap["b"].0, None);
    }
}
