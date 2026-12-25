//! Advanced Kubernetes scheduling constraints:
//! - `NodeAffinity` (required and preferred)
//! - `PodAffinity` and `PodAntiAffinity` (required and preferred, topology-aware)
//! - `TopologySpreadConstraint` (`maxSkew`, `topologyKey`, `DoNotSchedule` / `ScheduleAnyway`)

use crate::model::ModelError;
use bytes::{BufMut, BytesMut};
use std::collections::BTreeMap;

/// Label selector operator matching Kubernetes `NodeSelectorOperator` / `LabelSelectorOperator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SelectorOperator {
    In = 1,
    NotIn = 2,
    Exists = 3,
    DoesNotExist = 4,
    Gt = 5,
    Lt = 6,
}

impl SelectorOperator {
    pub fn from_u8(v: u8) -> Result<Self, ModelError> {
        match v {
            1 => Ok(Self::In),
            2 => Ok(Self::NotIn),
            3 => Ok(Self::Exists),
            4 => Ok(Self::DoesNotExist),
            5 => Ok(Self::Gt),
            6 => Ok(Self::Lt),
            _ => Err(ModelError::Malformed("invalid selector operator")),
        }
    }
}

/// A single key/operator/values requirement against a label map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchExpression {
    pub key: String,
    pub operator: SelectorOperator,
    pub values: Vec<String>,
}

impl MatchExpression {
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        let val = labels.get(&self.key);
        match self.operator {
            SelectorOperator::In => val.is_some_and(|v| self.values.iter().any(|x| x == v)),
            SelectorOperator::NotIn => val.is_none_or(|v| !self.values.iter().any(|x| x == v)),
            SelectorOperator::Exists => val.is_some(),
            SelectorOperator::DoesNotExist => val.is_none(),
            SelectorOperator::Gt => {
                let Some(actual) = val.and_then(|v| v.parse::<i64>().ok()) else {
                    return false;
                };
                let Some(bound) = self.values.first().and_then(|v| v.parse::<i64>().ok()) else {
                    return false;
                };
                actual > bound
            }
            SelectorOperator::Lt => {
                let Some(actual) = val.and_then(|v| v.parse::<i64>().ok()) else {
                    return false;
                };
                let Some(bound) = self.values.first().and_then(|v| v.parse::<i64>().ok()) else {
                    return false;
                };
                actual < bound
            }
        }
    }
}

/// A conjunction (AND) of `MatchExpression`s evaluated against a node's labels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeSelectorTerm {
    pub match_expressions: Vec<MatchExpression>,
}

impl NodeSelectorTerm {
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        self.match_expressions.iter().all(|e| e.matches(labels))
    }
}

/// Weighted preference term for `NodeAffinity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreferredSchedulingTerm {
    pub weight: i32,
    pub preference: NodeSelectorTerm,
}

/// Node affinity rules (required = OR across terms; preferred = sum of matching weights).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeAffinity {
    pub required: Vec<NodeSelectorTerm>,
    pub preferred: Vec<PreferredSchedulingTerm>,
}

impl NodeAffinity {
    pub fn matches_required(&self, node_labels: &BTreeMap<String, String>) -> bool {
        if self.required.is_empty() {
            return true;
        }
        self.required.iter().any(|term| term.matches(node_labels))
    }

    pub fn preferred_score(&self, node_labels: &BTreeMap<String, String>) -> i64 {
        self.preferred
            .iter()
            .filter(|t| t.preference.matches(node_labels))
            .map(|t| i64::from(t.weight.clamp(1, 100)))
            .sum()
    }
}

/// Inter-pod affinity/anti-affinity term scoped by `topology_key`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodAffinityTerm {
    pub label_selector: BTreeMap<String, String>,
    pub match_expressions: Vec<MatchExpression>,
    pub topology_key: String,
}

impl PodAffinityTerm {
    pub fn matches_pod_labels(&self, pod_labels: &BTreeMap<String, String>) -> bool {
        for (k, v) in &self.label_selector {
            if pod_labels.get(k) != Some(v) {
                return false;
            }
        }
        self.match_expressions.iter().all(|e| e.matches(pod_labels))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightedPodAffinityTerm {
    pub weight: i32,
    pub term: PodAffinityTerm,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodAffinity {
    pub required: Vec<PodAffinityTerm>,
    pub preferred: Vec<WeightedPodAffinityTerm>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodAntiAffinity {
    pub required: Vec<PodAffinityTerm>,
    pub preferred: Vec<WeightedPodAffinityTerm>,
}

/// Action taken when a `TopologySpreadConstraint` cannot be satisfied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum UnsatisfiableAction {
    #[default]
    DoNotSchedule = 1,
    ScheduleAnyway = 2,
}

impl UnsatisfiableAction {
    pub fn from_u8(v: u8) -> Result<Self, ModelError> {
        match v {
            1 => Ok(Self::DoNotSchedule),
            2 => Ok(Self::ScheduleAnyway),
            _ => Err(ModelError::Malformed("invalid unsatisfiable action")),
        }
    }
}

/// Kubernetes `TopologySpreadConstraint`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TopologySpreadConstraint {
    pub max_skew: u32,
    pub topology_key: String,
    pub when_unsatisfiable: UnsatisfiableAction,
    pub label_selector: BTreeMap<String, String>,
}

impl TopologySpreadConstraint {
    pub fn matches_pod_labels(&self, pod_labels: &BTreeMap<String, String>) -> bool {
        self.label_selector
            .iter()
            .all(|(k, v)| pod_labels.get(k) == Some(v))
    }
}

// --- Binary codec helpers for optional scheduling extensions ---

fn put_str(out: &mut BytesMut, s: &str) {
    out.put_u32_le(s.len() as u32);
    out.put_slice(s.as_bytes());
}

fn put_str_map(out: &mut BytesMut, m: &BTreeMap<String, String>) {
    out.put_u32_le(m.len() as u32);
    for (k, v) in m {
        put_str(out, k);
        put_str(out, v);
    }
}

pub(crate) fn put_u64_map(out: &mut BytesMut, m: &BTreeMap<String, u64>) {
    out.put_u32_le(m.len() as u32);
    for (k, v) in m {
        put_str(out, k);
        out.put_u64_le(*v);
    }
}

fn put_expr(out: &mut BytesMut, e: &MatchExpression) {
    put_str(out, &e.key);
    out.put_u8(e.operator as u8);
    out.put_u32_le(e.values.len() as u32);
    for v in &e.values {
        put_str(out, v);
    }
}

fn put_node_term(out: &mut BytesMut, t: &NodeSelectorTerm) {
    out.put_u32_le(t.match_expressions.len() as u32);
    for e in &t.match_expressions {
        put_expr(out, e);
    }
}

fn put_pod_term(out: &mut BytesMut, t: &PodAffinityTerm) {
    put_str_map(out, &t.label_selector);
    out.put_u32_le(t.match_expressions.len() as u32);
    for e in &t.match_expressions {
        put_expr(out, e);
    }
    put_str(out, &t.topology_key);
}

pub(crate) fn encode_pod_scheduling_ext(
    out: &mut BytesMut,
    extended_resources: &BTreeMap<String, u64>,
    node_affinity: Option<&NodeAffinity>,
    pod_affinity: Option<&PodAffinity>,
    pod_anti_affinity: Option<&PodAntiAffinity>,
    topology_spread: &[TopologySpreadConstraint],
) {
    put_u64_map(out, extended_resources);
    match node_affinity {
        None => out.put_u8(0),
        Some(na) => {
            out.put_u8(1);
            out.put_u32_le(na.required.len() as u32);
            for t in &na.required {
                put_node_term(out, t);
            }
            out.put_u32_le(na.preferred.len() as u32);
            for p in &na.preferred {
                out.put_i32_le(p.weight);
                put_node_term(out, &p.preference);
            }
        }
    }
    match pod_affinity {
        None => out.put_u8(0),
        Some(pa) => {
            out.put_u8(1);
            out.put_u32_le(pa.required.len() as u32);
            for t in &pa.required {
                put_pod_term(out, t);
            }
            out.put_u32_le(pa.preferred.len() as u32);
            for p in &pa.preferred {
                out.put_i32_le(p.weight);
                put_pod_term(out, &p.term);
            }
        }
    }
    match pod_anti_affinity {
        None => out.put_u8(0),
        Some(pa) => {
            out.put_u8(1);
            out.put_u32_le(pa.required.len() as u32);
            for t in &pa.required {
                put_pod_term(out, t);
            }
            out.put_u32_le(pa.preferred.len() as u32);
            for p in &pa.preferred {
                out.put_i32_le(p.weight);
                put_pod_term(out, &p.term);
            }
        }
    }
    out.put_u32_le(topology_spread.len() as u32);
    for c in topology_spread {
        out.put_u32_le(c.max_skew);
        put_str(out, &c.topology_key);
        out.put_u8(c.when_unsatisfiable as u8);
        put_str_map(out, &c.label_selector);
    }
}

pub(crate) struct ExtReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ExtReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ModelError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(ModelError::Malformed("offset overflow"))?;
        if end > self.data.len() {
            return Err(ModelError::Malformed("unexpected EOF"));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, ModelError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, ModelError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }

    fn i32(&mut self) -> Result<i32, ModelError> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }

    fn u64(&mut self) -> Result<u64, ModelError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }

    fn string(&mut self) -> Result<String, ModelError> {
        let len = self.u32()? as usize;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| ModelError::InvalidUtf8)
    }

    fn str_map(&mut self) -> Result<BTreeMap<String, String>, ModelError> {
        let n = self.u32()? as usize;
        let mut m = BTreeMap::new();
        for _ in 0..n {
            let k = self.string()?;
            let v = self.string()?;
            m.insert(k, v);
        }
        Ok(m)
    }

    pub(crate) fn u64_map(&mut self) -> Result<BTreeMap<String, u64>, ModelError> {
        let n = self.u32()? as usize;
        let mut m = BTreeMap::new();
        for _ in 0..n {
            let k = self.string()?;
            let v = self.u64()?;
            m.insert(k, v);
        }
        Ok(m)
    }

    fn expr(&mut self) -> Result<MatchExpression, ModelError> {
        let key = self.string()?;
        let operator = SelectorOperator::from_u8(self.u8()?)?;
        let n = self.u32()? as usize;
        let mut values = Vec::with_capacity(n.min(256));
        for _ in 0..n {
            values.push(self.string()?);
        }
        Ok(MatchExpression {
            key,
            operator,
            values,
        })
    }

    fn node_term(&mut self) -> Result<NodeSelectorTerm, ModelError> {
        let n = self.u32()? as usize;
        let mut match_expressions = Vec::with_capacity(n.min(256));
        for _ in 0..n {
            match_expressions.push(self.expr()?);
        }
        Ok(NodeSelectorTerm { match_expressions })
    }

    fn pod_term(&mut self) -> Result<PodAffinityTerm, ModelError> {
        let label_selector = self.str_map()?;
        let n = self.u32()? as usize;
        let mut match_expressions = Vec::with_capacity(n.min(256));
        for _ in 0..n {
            match_expressions.push(self.expr()?);
        }
        let topology_key = self.string()?;
        Ok(PodAffinityTerm {
            label_selector,
            match_expressions,
            topology_key,
        })
    }
}

pub(crate) type PodSchedulingExt = (
    BTreeMap<String, u64>,
    Option<NodeAffinity>,
    Option<PodAffinity>,
    Option<PodAntiAffinity>,
    Vec<TopologySpreadConstraint>,
);

pub(crate) fn decode_pod_scheduling_ext(
    data: &[u8],
) -> Result<(PodSchedulingExt, usize), ModelError> {
    let mut r = ExtReader::new(data);
    let extended_resources = r.u64_map()?;
    let node_affinity = match r.u8()? {
        0 => None,
        1 => {
            let rn = r.u32()? as usize;
            let mut required = Vec::with_capacity(rn.min(256));
            for _ in 0..rn {
                required.push(r.node_term()?);
            }
            let pn = r.u32()? as usize;
            let mut preferred = Vec::with_capacity(pn.min(256));
            for _ in 0..pn {
                let weight = r.i32()?;
                let preference = r.node_term()?;
                preferred.push(PreferredSchedulingTerm { weight, preference });
            }
            Some(NodeAffinity {
                required,
                preferred,
            })
        }
        _ => return Err(ModelError::Malformed("invalid node_affinity tag")),
    };
    let pod_affinity = match r.u8()? {
        0 => None,
        1 => {
            let rn = r.u32()? as usize;
            let mut required = Vec::with_capacity(rn.min(256));
            for _ in 0..rn {
                required.push(r.pod_term()?);
            }
            let pn = r.u32()? as usize;
            let mut preferred = Vec::with_capacity(pn.min(256));
            for _ in 0..pn {
                let weight = r.i32()?;
                let term = r.pod_term()?;
                preferred.push(WeightedPodAffinityTerm { weight, term });
            }
            Some(PodAffinity {
                required,
                preferred,
            })
        }
        _ => return Err(ModelError::Malformed("invalid pod_affinity tag")),
    };
    let pod_anti_affinity = match r.u8()? {
        0 => None,
        1 => {
            let rn = r.u32()? as usize;
            let mut required = Vec::with_capacity(rn.min(256));
            for _ in 0..rn {
                required.push(r.pod_term()?);
            }
            let pn = r.u32()? as usize;
            let mut preferred = Vec::with_capacity(pn.min(256));
            for _ in 0..pn {
                let weight = r.i32()?;
                let term = r.pod_term()?;
                preferred.push(WeightedPodAffinityTerm { weight, term });
            }
            Some(PodAntiAffinity {
                required,
                preferred,
            })
        }
        _ => return Err(ModelError::Malformed("invalid pod_anti_affinity tag")),
    };
    let tn = r.u32()? as usize;
    let mut topology_spread = Vec::with_capacity(tn.min(256));
    for _ in 0..tn {
        let max_skew = r.u32()?;
        let topology_key = r.string()?;
        let when_unsatisfiable = UnsatisfiableAction::from_u8(r.u8()?)?;
        let label_selector = r.str_map()?;
        topology_spread.push(TopologySpreadConstraint {
            max_skew,
            topology_key,
            when_unsatisfiable,
            label_selector,
        });
    }
    Ok((
        (
            extended_resources,
            node_affinity,
            pod_affinity,
            pod_anti_affinity,
            topology_spread,
        ),
        r.pos,
    ))
}
