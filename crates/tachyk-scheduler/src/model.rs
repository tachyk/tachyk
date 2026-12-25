use crate::constraints::{
    ExtReader, NodeAffinity, PodAffinity, PodAntiAffinity, TopologySpreadConstraint,
    decode_pod_scheduling_ext, encode_pod_scheduling_ext, put_u64_map,
};
use bytes::{BufMut, Bytes, BytesMut};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const NODES_PREFIX: &[u8] = b"nodes/";
pub const PODS_PREFIX: &[u8] = b"pods/";
pub const DEPLOYMENTS_PREFIX: &[u8] = b"deployments/";

const CODEC_VERSION: u8 = 1;

#[inline]
pub fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

#[inline]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn node_key(name: &str) -> String {
    format!("nodes/{name}")
}

pub fn pod_key(namespace: &str, name: &str) -> String {
    format!("pods/{namespace}/{name}")
}

pub fn deployment_key(namespace: &str, name: &str) -> String {
    format!("deployments/{namespace}/{name}")
}

#[derive(Debug, Error)]
pub enum ModelError {
    #[error("malformed binary object: {0}")]
    Malformed(&'static str),
    #[error("unsupported codec version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid UTF-8 string in binary object")]
    InvalidUtf8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TaintEffect {
    NoSchedule = 1,
    NoExecute = 2,
    PreferNoSchedule = 3,
}

impl TaintEffect {
    pub fn from_u8(v: u8) -> Result<Self, ModelError> {
        match v {
            1 => Ok(Self::NoSchedule),
            2 => Ok(Self::NoExecute),
            3 => Ok(Self::PreferNoSchedule),
            _ => Err(ModelError::Malformed("invalid taint effect")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taint {
    pub key: String,
    pub value: String,
    pub effect: TaintEffect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toleration {
    pub key: String,
    pub value: Option<String>,
    pub effect: Option<TaintEffect>,
}

impl Toleration {
    pub fn tolerates(&self, taint: &Taint) -> bool {
        let key_ok = self.key.is_empty() || self.key == taint.key;
        let val_ok = match &self.value {
            None => true,
            Some(v) => v == &taint.value,
        };
        let eff_ok = match self.effect {
            None => true,
            Some(e) => e == taint.effect,
        };
        key_ok && val_ok && eff_ok
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub cpu_capacity_millis: u64,
    pub mem_capacity_mib: u64,
    pub cpu_allocatable_millis: u64,
    pub mem_allocatable_mib: u64,
    pub labels: BTreeMap<String, String>,
    pub taints: Vec<Taint>,
    pub ready: bool,
    /// Extended allocatable resources such as `nvidia.com/gpu` or `amd.com/gpu`.
    pub extended_allocatable: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PodPhase {
    #[default]
    Pending = 1,
    Scheduled = 2,
    Running = 3,
    Failed = 4,
    Starting = 5,
    Succeeded = 6,
}

impl PodPhase {
    pub fn from_u8(v: u8) -> Result<Self, ModelError> {
        match v {
            1 => Ok(Self::Pending),
            2 => Ok(Self::Scheduled),
            3 => Ok(Self::Running),
            4 => Ok(Self::Failed),
            5 => Ok(Self::Starting),
            6 => Ok(Self::Succeeded),
            _ => Err(ModelError::Malformed("invalid pod phase")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum RestartPolicy {
    #[default]
    Never = 1,
    OnFailure = 2,
    Always = 3,
}

impl RestartPolicy {
    pub fn from_u8(v: u8) -> Result<Self, ModelError> {
        match v {
            1 => Ok(Self::Never),
            2 => Ok(Self::OnFailure),
            3 => Ok(Self::Always),
            _ => Err(ModelError::Malformed("invalid restart policy")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PodRuntimeSpec {
    pub command: Vec<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub restart_policy: RestartPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PodRuntimeStatus {
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub restarts: u32,
    pub started_at_ms: u64,
    pub finished_at_ms: u64,
    pub runtime_backend: Option<String>,
    pub reason: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pod {
    pub namespace: String,
    pub name: String,
    pub owner_deployment: Option<String>,
    pub cpu_millis: u64,
    pub mem_mib: u64,
    pub priority: i32,
    pub node_selector: BTreeMap<String, String>,
    pub tolerations: Vec<Toleration>,
    pub phase: PodPhase,
    pub node_name: Option<String>,
    pub created_at_ns: u64,
    pub scheduled_at_ns: u64,
    pub runtime_spec: PodRuntimeSpec,
    pub runtime_status: PodRuntimeStatus,
    pub labels: BTreeMap<String, String>,
    pub pod_ip: Option<String>,
    pub pod_port: Option<u16>,
    /// Extended resource requests (e.g. `nvidia.com/gpu`, `amd.com/gpu`).
    pub extended_resources: BTreeMap<String, u64>,
    pub node_affinity: Option<NodeAffinity>,
    pub pod_affinity: Option<PodAffinity>,
    pub pod_anti_affinity: Option<PodAntiAffinity>,
    pub topology_spread_constraints: Vec<TopologySpreadConstraint>,
}

impl Pod {
    pub fn key(&self) -> String {
        pod_key(&self.namespace, &self.name)
    }

    pub fn tolerates_taint(&self, taint: &Taint) -> bool {
        self.tolerations.iter().any(|t| t.tolerates(taint))
    }

    pub fn is_bound(&self) -> bool {
        matches!(
            self.phase,
            PodPhase::Scheduled | PodPhase::Starting | PodPhase::Running
        ) && self.node_name.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodTemplate {
    pub cpu_millis: u64,
    pub mem_mib: u64,
    pub priority: i32,
    pub node_selector: BTreeMap<String, String>,
    pub tolerations: Vec<Toleration>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deployment {
    pub namespace: String,
    pub name: String,
    pub desired_replicas: u32,
    pub template: PodTemplate,
}

impl Deployment {
    pub fn key(&self) -> String {
        deployment_key(&self.namespace, &self.name)
    }
}

// --- Compact binary codec helpers ---

fn put_str(out: &mut BytesMut, s: &str) {
    out.put_u32_le(s.len() as u32);
    out.put_slice(s.as_bytes());
}

fn put_opt_str(out: &mut BytesMut, s: Option<&str>) {
    match s {
        Some(v) => {
            out.put_u8(1);
            put_str(out, v);
        }
        None => out.put_u8(0),
    }
}

fn put_str_vec(out: &mut BytesMut, items: &[String]) {
    out.put_u32_le(items.len() as u32);
    for s in items {
        put_str(out, s);
    }
}

fn put_map(out: &mut BytesMut, m: &BTreeMap<String, String>) {
    out.put_u32_le(m.len() as u32);
    for (k, v) in m {
        put_str(out, k);
        put_str(out, v);
    }
}

fn put_tolerations(out: &mut BytesMut, tols: &[Toleration]) {
    out.put_u32_le(tols.len() as u32);
    for t in tols {
        put_str(out, &t.key);
        put_opt_str(out, t.value.as_deref());
        match t.effect {
            Some(e) => {
                out.put_u8(1);
                out.put_u8(e as u8);
            }
            None => out.put_u8(0),
        }
    }
}

struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ModelError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(ModelError::Malformed("offset overflow"))?;
        if end > self.data.len() {
            return Err(ModelError::Malformed("unexpected EOF"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ModelError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ModelError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2")))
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
            .map(ToOwned::to_owned)
            .map_err(|_| ModelError::InvalidUtf8)
    }

    fn opt_string(&mut self) -> Result<Option<String>, ModelError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.string()?)),
            _ => Err(ModelError::Malformed("invalid opt_string tag")),
        }
    }

    fn str_vec(&mut self) -> Result<Vec<String>, ModelError> {
        let count = self.u32()? as usize;
        let mut out = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            out.push(self.string()?);
        }
        Ok(out)
    }

    fn map(&mut self) -> Result<BTreeMap<String, String>, ModelError> {
        let count = self.u32()? as usize;
        let mut m = BTreeMap::new();
        for _ in 0..count {
            let k = self.string()?;
            let v = self.string()?;
            m.insert(k, v);
        }
        Ok(m)
    }

    fn tolerations(&mut self) -> Result<Vec<Toleration>, ModelError> {
        let count = self.u32()? as usize;
        let mut out = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            let key = self.string()?;
            let value = self.opt_string()?;
            let effect = match self.u8()? {
                0 => None,
                1 => Some(TaintEffect::from_u8(self.u8()?)?),
                _ => return Err(ModelError::Malformed("invalid opt_effect tag")),
            };
            out.push(Toleration { key, value, effect });
        }
        Ok(out)
    }
}

impl Node {
    pub fn encode(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(128);
        out.put_u8(CODEC_VERSION);
        put_str(&mut out, &self.name);
        out.put_u64_le(self.cpu_capacity_millis);
        out.put_u64_le(self.mem_capacity_mib);
        out.put_u64_le(self.cpu_allocatable_millis);
        out.put_u64_le(self.mem_allocatable_mib);
        put_map(&mut out, &self.labels);
        out.put_u32_le(self.taints.len() as u32);
        for t in &self.taints {
            put_str(&mut out, &t.key);
            put_str(&mut out, &t.value);
            out.put_u8(t.effect as u8);
        }
        out.put_u8(u8::from(self.ready));
        if !self.extended_allocatable.is_empty() {
            put_u64_map(&mut out, &self.extended_allocatable);
        }
        out.freeze()
    }

    pub fn decode(data: &[u8]) -> Result<Self, ModelError> {
        let mut c = ByteReader::new(data);
        let ver = c.u8()?;
        if ver != CODEC_VERSION {
            return Err(ModelError::UnsupportedVersion(ver));
        }
        let name = c.string()?;
        let cpu_capacity_millis = c.u64()?;
        let mem_capacity_mib = c.u64()?;
        let cpu_allocatable_millis = c.u64()?;
        let mem_allocatable_mib = c.u64()?;
        let labels = c.map()?;
        let taint_count = c.u32()? as usize;
        let mut taints = Vec::with_capacity(taint_count.min(256));
        for _ in 0..taint_count {
            let key = c.string()?;
            let value = c.string()?;
            let effect = TaintEffect::from_u8(c.u8()?)?;
            taints.push(Taint { key, value, effect });
        }
        let ready = c.u8()? != 0;
        let extended_allocatable = if c.remaining() > 0 {
            let tail = c.take(c.remaining())?;
            ExtReader::new(tail).u64_map()?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            name,
            cpu_capacity_millis,
            mem_capacity_mib,
            cpu_allocatable_millis,
            mem_allocatable_mib,
            labels,
            taints,
            ready,
            extended_allocatable,
        })
    }
}

impl Pod {
    pub fn encode(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(128);
        out.put_u8(CODEC_VERSION);
        put_str(&mut out, &self.namespace);
        put_str(&mut out, &self.name);
        put_opt_str(&mut out, self.owner_deployment.as_deref());
        out.put_u64_le(self.cpu_millis);
        out.put_u64_le(self.mem_mib);
        out.put_i32_le(self.priority);
        put_map(&mut out, &self.node_selector);
        put_tolerations(&mut out, &self.tolerations);
        out.put_u8(self.phase as u8);
        put_opt_str(&mut out, self.node_name.as_deref());
        out.put_u64_le(self.created_at_ns);
        out.put_u64_le(self.scheduled_at_ns);
        // Optional backwards-compatible runtime & scheduling extension blocks
        let has_status_diag =
            self.runtime_status.reason.is_some() || self.runtime_status.message.is_some();
        let has_sched_ext = has_status_diag
            || !self.extended_resources.is_empty()
            || self.node_affinity.is_some()
            || self.pod_affinity.is_some()
            || self.pod_anti_affinity.is_some()
            || !self.topology_spread_constraints.is_empty();
        let has_net = has_sched_ext
            || !self.labels.is_empty()
            || self.pod_ip.is_some()
            || self.pod_port.is_some();
        let has_runtime = has_net
            || !self.runtime_spec.command.is_empty()
            || !self.runtime_spec.args.is_empty()
            || !self.runtime_spec.env.is_empty()
            || self.runtime_spec.restart_policy != RestartPolicy::Never
            || self.runtime_status.pid.is_some()
            || self.runtime_status.exit_code.is_some()
            || self.runtime_status.restarts > 0
            || self.runtime_status.started_at_ms > 0
            || self.runtime_status.finished_at_ms > 0
            || self.runtime_status.runtime_backend.is_some();
        if has_runtime {
            put_str_vec(&mut out, &self.runtime_spec.command);
            put_str_vec(&mut out, &self.runtime_spec.args);
            put_map(&mut out, &self.runtime_spec.env);
            out.put_u8(self.runtime_spec.restart_policy as u8);
            match self.runtime_status.pid {
                Some(p) => {
                    out.put_u8(1);
                    out.put_u32_le(p);
                }
                None => out.put_u8(0),
            }
            match self.runtime_status.exit_code {
                Some(code) => {
                    out.put_u8(1);
                    out.put_i32_le(code);
                }
                None => out.put_u8(0),
            }
            out.put_u32_le(self.runtime_status.restarts);
            out.put_u64_le(self.runtime_status.started_at_ms);
            out.put_u64_le(self.runtime_status.finished_at_ms);
            put_opt_str(&mut out, self.runtime_status.runtime_backend.as_deref());
            if has_net {
                put_map(&mut out, &self.labels);
                put_opt_str(&mut out, self.pod_ip.as_deref());
                match self.pod_port {
                    Some(p) => {
                        out.put_u8(1);
                        out.put_u16_le(p);
                    }
                    None => out.put_u8(0),
                }
                if has_sched_ext {
                    encode_pod_scheduling_ext(
                        &mut out,
                        &self.extended_resources,
                        self.node_affinity.as_ref(),
                        self.pod_affinity.as_ref(),
                        self.pod_anti_affinity.as_ref(),
                        &self.topology_spread_constraints,
                    );
                    if has_status_diag {
                        put_opt_str(&mut out, self.runtime_status.reason.as_deref());
                        put_opt_str(&mut out, self.runtime_status.message.as_deref());
                    }
                }
            }
        }
        out.freeze()
    }

    pub fn decode(data: &[u8]) -> Result<Self, ModelError> {
        let mut c = ByteReader::new(data);
        let ver = c.u8()?;
        if ver != CODEC_VERSION {
            return Err(ModelError::UnsupportedVersion(ver));
        }
        let namespace = c.string()?;
        let name = c.string()?;
        let owner_deployment = c.opt_string()?;
        let cpu_millis = c.u64()?;
        let mem_mib = c.u64()?;
        let priority = c.i32()?;
        let node_selector = c.map()?;
        let tolerations = c.tolerations()?;
        let phase = PodPhase::from_u8(c.u8()?)?;
        let node_name = c.opt_string()?;
        let created_at_ns = c.u64()?;
        let scheduled_at_ns = c.u64()?;
        let (
            runtime_spec,
            runtime_status,
            labels,
            pod_ip,
            pod_port,
            extended_resources,
            node_affinity,
            pod_affinity,
            pod_anti_affinity,
            topology_spread_constraints,
        ) = if c.remaining() > 0 {
            let command = c.str_vec()?;
            let args = c.str_vec()?;
            let env = c.map()?;
            let restart_policy = RestartPolicy::from_u8(c.u8()?)?;
            let pid = match c.u8()? {
                0 => None,
                1 => Some(c.u32()?),
                _ => return Err(ModelError::Malformed("invalid pid tag")),
            };
            let exit_code = match c.u8()? {
                0 => None,
                1 => Some(c.i32()?),
                _ => return Err(ModelError::Malformed("invalid exit_code tag")),
            };
            let restarts = c.u32()?;
            let started_at_ms = c.u64()?;
            let finished_at_ms = c.u64()?;
            let runtime_backend = c.opt_string()?;
            let (labels, pod_ip, pod_port, sched_ext, status_reason, status_message) =
                if c.remaining() > 0 {
                    let labels = c.map()?;
                    let pod_ip = c.opt_string()?;
                    let pod_port = match c.u8()? {
                        0 => None,
                        1 => Some(c.u16()?),
                        _ => return Err(ModelError::Malformed("invalid pod_port tag")),
                    };
                    let (sched_ext, status_reason, status_message) = if c.remaining() > 0 {
                        let tail = c.take(c.remaining())?;
                        let (ext, consumed) = decode_pod_scheduling_ext(tail)?;
                        if consumed < tail.len() {
                            let mut diag = ByteReader::new(&tail[consumed..]);
                            let reason = diag.opt_string()?;
                            let message = diag.opt_string()?;
                            (ext, reason, message)
                        } else {
                            (ext, None, None)
                        }
                    } else {
                        ((BTreeMap::new(), None, None, None, Vec::new()), None, None)
                    };
                    (
                        labels,
                        pod_ip,
                        pod_port,
                        sched_ext,
                        status_reason,
                        status_message,
                    )
                } else {
                    (
                        BTreeMap::new(),
                        None,
                        None,
                        (BTreeMap::new(), None, None, None, Vec::new()),
                        None,
                        None,
                    )
                };
            (
                PodRuntimeSpec {
                    command,
                    args,
                    env,
                    restart_policy,
                },
                PodRuntimeStatus {
                    pid,
                    exit_code,
                    restarts,
                    started_at_ms,
                    finished_at_ms,
                    runtime_backend,
                    reason: status_reason,
                    message: status_message,
                },
                labels,
                pod_ip,
                pod_port,
                sched_ext.0,
                sched_ext.1,
                sched_ext.2,
                sched_ext.3,
                sched_ext.4,
            )
        } else {
            (
                PodRuntimeSpec::default(),
                PodRuntimeStatus::default(),
                BTreeMap::new(),
                None,
                None,
                BTreeMap::new(),
                None,
                None,
                None,
                Vec::new(),
            )
        };
        Ok(Self {
            namespace,
            name,
            owner_deployment,
            cpu_millis,
            mem_mib,
            priority,
            node_selector,
            tolerations,
            phase,
            node_name,
            created_at_ns,
            scheduled_at_ns,
            runtime_spec,
            runtime_status,
            labels,
            pod_ip,
            pod_port,
            extended_resources,
            node_affinity,
            pod_affinity,
            pod_anti_affinity,
            topology_spread_constraints,
        })
    }
}

impl Deployment {
    pub fn encode(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(128);
        out.put_u8(CODEC_VERSION);
        put_str(&mut out, &self.namespace);
        put_str(&mut out, &self.name);
        out.put_u32_le(self.desired_replicas);
        out.put_u64_le(self.template.cpu_millis);
        out.put_u64_le(self.template.mem_mib);
        out.put_i32_le(self.template.priority);
        put_map(&mut out, &self.template.node_selector);
        put_tolerations(&mut out, &self.template.tolerations);
        out.freeze()
    }

    pub fn decode(data: &[u8]) -> Result<Self, ModelError> {
        let mut c = ByteReader::new(data);
        let ver = c.u8()?;
        if ver != CODEC_VERSION {
            return Err(ModelError::UnsupportedVersion(ver));
        }
        let namespace = c.string()?;
        let name = c.string()?;
        let desired_replicas = c.u32()?;
        let cpu_millis = c.u64()?;
        let mem_mib = c.u64()?;
        let priority = c.i32()?;
        let node_selector = c.map()?;
        let tolerations = c.tolerations()?;
        Ok(Self {
            namespace,
            name,
            desired_replicas,
            template: PodTemplate {
                cpu_millis,
                mem_mib,
                priority,
                node_selector,
                tolerations,
            },
        })
    }
}
