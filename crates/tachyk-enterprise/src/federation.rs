use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClusterHealth {
    Healthy,
    Degraded,
    Unreachable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterRecord {
    pub id: String,
    pub region: String,
    pub endpoint: String,
    pub weight: u32,
    pub last_heartbeat_ms: u64,
    pub health: ClusterHealth,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementAllocation {
    pub cluster_id: String,
    pub region: String,
    pub replicas: u32,
}

/// Multi-cluster federation registry supporting heartbeat tracking, weighted placement,
/// and automatic cross-region failover when a cluster becomes unreachable.
pub struct FederationHub {
    clusters: RwLock<BTreeMap<String, ClusterRecord>>,
    heartbeat_timeout_ms: u64,
}

impl FederationHub {
    pub fn new(heartbeat_timeout_ms: u64) -> Self {
        Self {
            clusters: RwLock::new(BTreeMap::new()),
            heartbeat_timeout_ms,
        }
    }

    pub fn register(&self, record: ClusterRecord) {
        self.clusters.write().insert(record.id.clone(), record);
    }

    pub fn record_heartbeat(&self, cluster_id: &str, now_ms: u64) -> bool {
        let mut map = self.clusters.write();
        if let Some(c) = map.get_mut(cluster_id) {
            c.last_heartbeat_ms = now_ms;
            c.health = ClusterHealth::Healthy;
            true
        } else {
            false
        }
    }

    /// Evaluates heartbeat freshness and marks stale clusters `Unreachable`.
    pub fn reconcile_health(&self, now_ms: u64) {
        let mut map = self.clusters.write();
        for c in map.values_mut() {
            if now_ms.saturating_sub(c.last_heartbeat_ms) > self.heartbeat_timeout_ms {
                c.health = ClusterHealth::Unreachable;
            }
        }
    }

    pub fn list_clusters(&self) -> Vec<ClusterRecord> {
        self.clusters.read().values().cloned().collect()
    }

    /// Computes weighted replica placement across all healthy clusters (failing over automatically
    /// away from unreachable regions).
    pub fn plan_placement(&self, total_replicas: u32) -> Vec<PlacementAllocation> {
        let map = self.clusters.read();
        let healthy: Vec<&ClusterRecord> = map
            .values()
            .filter(|c| c.health == ClusterHealth::Healthy && c.weight > 0)
            .collect();
        if healthy.is_empty() || total_replicas == 0 {
            return Vec::new();
        }
        let weight_sum: u32 = healthy.iter().map(|c| c.weight).sum();
        let mut allocs: Vec<PlacementAllocation> = Vec::with_capacity(healthy.len());
        let mut assigned = 0u32;
        for c in &healthy {
            let share =
                (u64::from(total_replicas) * u64::from(c.weight) / u64::from(weight_sum)) as u32;
            assigned += share;
            allocs.push(PlacementAllocation {
                cluster_id: c.id.clone(),
                region: c.region.clone(),
                replicas: share,
            });
        }
        let mut rem = total_replicas.saturating_sub(assigned);
        for a in &mut allocs {
            if rem == 0 {
                break;
            }
            a.replicas += 1;
            rem -= 1;
        }
        allocs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn federation_weighted_placement_and_automatic_region_failover() {
        let hub = FederationHub::new(5_000);
        hub.register(ClusterRecord {
            id: "eu-west-1".to_string(),
            region: "fr-par".to_string(),
            endpoint: "10.0.1.10:7443".to_string(),
            weight: 2,
            last_heartbeat_ms: 10_000,
            health: ClusterHealth::Healthy,
        });
        hub.register(ClusterRecord {
            id: "eu-central-1".to_string(),
            region: "de-fra".to_string(),
            endpoint: "10.0.2.10:7443".to_string(),
            weight: 1,
            last_heartbeat_ms: 10_000,
            health: ClusterHealth::Healthy,
        });

        let plan = hub.plan_placement(9);
        assert_eq!(plan.len(), 2);
        let par = plan.iter().find(|p| p.cluster_id == "eu-west-1").unwrap();
        let fra = plan
            .iter()
            .find(|p| p.cluster_id == "eu-central-1")
            .unwrap();
        assert_eq!(par.replicas, 6);
        assert_eq!(fra.replicas, 3);

        // Simulate eu-west-1 heartbeat timeout -> failover 100% of replicas to eu-central-1
        hub.record_heartbeat("eu-central-1", 16_000);
        hub.reconcile_health(16_000);
        let failover_plan = hub.plan_placement(9);
        assert_eq!(failover_plan.len(), 1);
        assert_eq!(failover_plan[0].cluster_id, "eu-central-1");
        assert_eq!(failover_plan[0].replicas, 9);
    }
}
