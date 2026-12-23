use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CniError {
    #[error("invalid CIDR subnet: {0}")]
    InvalidCidr(String),
    #[error("IPAM subnet exhausted")]
    SubnetExhausted,
    #[error("CNI plugin binary not found: {0}")]
    PluginNotFound(PathBuf),
    #[error("CNI plugin '{0}' failed (exit={1}): {2}")]
    PluginFailed(String, i32, String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Deterministic in-memory IPAM subnet allocator (e.g. `10.244.0.0/16`).
pub struct IpamAllocator {
    network: u32,
    prefix_len: u8,
    gateway: Ipv4Addr,
    host_start: u32,
    host_end: u32,
    leases: Mutex<IpamState>,
}

struct IpamState {
    by_container: BTreeMap<String, Ipv4Addr>,
    used: BTreeSet<u32>,
}

impl IpamAllocator {
    pub fn from_cidr(cidr: &str) -> Result<Self, CniError> {
        let (ip_str, prefix_str) = cidr
            .split_once('/')
            .ok_or_else(|| CniError::InvalidCidr(cidr.to_string()))?;
        let base: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| CniError::InvalidCidr(cidr.to_string()))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| CniError::InvalidCidr(cidr.to_string()))?;
        if !(8..=30).contains(&prefix_len) {
            return Err(CniError::InvalidCidr(cidr.to_string()));
        }
        let mask = !0u32 << (32 - prefix_len);
        let network = u32::from(base) & mask;
        let broadcast = network | !mask;
        let gateway_u32 = network + 1;
        let host_start = network + 2;
        let host_end = broadcast - 1;
        Ok(Self {
            network,
            prefix_len,
            gateway: Ipv4Addr::from(gateway_u32),
            host_start,
            host_end,
            leases: Mutex::new(IpamState {
                by_container: BTreeMap::new(),
                used: BTreeSet::new(),
            }),
        })
    }

    pub fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn subnet_cidr(&self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.network), self.prefix_len)
    }

    /// Allocates (or returns existing) deterministic IPv4 address for `container_id`.
    pub fn allocate(&self, container_id: &str) -> Result<Ipv4Addr, CniError> {
        let mut st = self.leases.lock();
        if let Some(&existing) = st.by_container.get(container_id) {
            return Ok(existing);
        }
        for cand in self.host_start..=self.host_end {
            if !st.used.contains(&cand) {
                st.used.insert(cand);
                let ip = Ipv4Addr::from(cand);
                st.by_container.insert(container_id.to_string(), ip);
                return Ok(ip);
            }
        }
        Err(CniError::SubnetExhausted)
    }

    pub fn release(&self, container_id: &str) -> Option<Ipv4Addr> {
        let mut st = self.leases.lock();
        let ip = st.by_container.remove(container_id)?;
        st.used.remove(&u32::from(ip));
        Some(ip)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CniCommand {
    Add,
    Del,
    Check,
}

impl CniCommand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "ADD",
            Self::Del => "DEL",
            Self::Check => "CHECK",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CniNetworkConfig {
    pub cni_version: String,
    pub name: String,
    #[serde(rename = "type")]
    pub plugin_type: String,
    pub bridge: String,
    pub is_gateway: bool,
    pub ip_masq: bool,
    pub ipam: CniIpamConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CniIpamConfig {
    #[serde(rename = "type")]
    pub ipam_type: String,
    pub subnet: String,
    pub gateway: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CniResult {
    pub cni_version: String,
    #[serde(default)]
    pub ips: Vec<CniIpEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CniIpEntry {
    pub address: String,
    #[serde(default)]
    pub gateway: Option<String>,
}

/// Builds a standard CNI v1.0.0 bridge + host-local IPAM configuration JSON.
pub fn build_bridge_cni_config(name: &str, bridge: &str, ipam: &IpamAllocator) -> CniNetworkConfig {
    CniNetworkConfig {
        cni_version: "1.0.0".to_string(),
        name: name.to_string(),
        plugin_type: "bridge".to_string(),
        bridge: bridge.to_string(),
        is_gateway: true,
        ip_masq: true,
        ipam: CniIpamConfig {
            ipam_type: "host-local".to_string(),
            subnet: ipam.subnet_cidr(),
            gateway: ipam.gateway().to_string(),
        },
    }
}

/// Invokes a CNI v1.0.0 plugin binary under `cni_bin_dir` (default `/opt/cni/bin`).
pub fn invoke_cni_plugin(
    cni_bin_dir: &Path,
    cmd: CniCommand,
    container_id: &str,
    netns_path: &str,
    ifname: &str,
    config: &CniNetworkConfig,
) -> Result<Option<CniResult>, CniError> {
    let bin = cni_bin_dir.join(&config.plugin_type);
    if !bin.is_file() {
        return Err(CniError::PluginNotFound(bin));
    }
    let payload = serde_json::to_vec(config)?;
    let mut child = Command::new(&bin)
        .env("CNI_COMMAND", cmd.as_str())
        .env("CNI_CONTAINERID", container_id)
        .env("CNI_NETNS", netns_path)
        .env("CNI_IFNAME", ifname)
        .env("CNI_PATH", cni_bin_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&payload)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(CniError::PluginFailed(
            config.plugin_type.clone(),
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }
    if cmd == CniCommand::Del || output.stdout.is_empty() {
        return Ok(None);
    }
    let res: CniResult = serde_json::from_slice(&output.stdout)?;
    Ok(Some(res))
}

/// Sets up pod networking via CNI plugin when available, or falls back gracefully
/// to native IPAM allocation in rootless environments without `/opt/cni/bin`.
pub fn setup_pod_network(
    cni_bin_dir: &Path,
    container_id: &str,
    netns_path: &str,
    ipam: &IpamAllocator,
) -> Result<Ipv4Addr, CniError> {
    let cfg = build_bridge_cni_config("tachyk-net", "tachyk0", ipam);
    if cni_bin_dir.join(&cfg.plugin_type).is_file()
        && let Ok(Some(res)) = invoke_cni_plugin(
            cni_bin_dir,
            CniCommand::Add,
            container_id,
            netns_path,
            "eth0",
            &cfg,
        )
        && let Some(first) = res.ips.first()
        && let Some(ip_str) = first.address.split('/').next()
        && let Ok(ip) = ip_str.parse::<Ipv4Addr>()
    {
        return Ok(ip);
    }
    ipam.allocate(container_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn ipam_allocates_deterministically_exhausts_and_releases() {
        // /30 has 4 addresses: .0 (net), .1 (gw), .2 (host), .3 (bcast) -> 1 usable pod IP
        let small = IpamAllocator::from_cidr("10.244.1.0/30").unwrap();
        assert_eq!(small.gateway(), Ipv4Addr::new(10, 244, 1, 1));
        let ip1 = small.allocate("pod-a").unwrap();
        assert_eq!(ip1, Ipv4Addr::new(10, 244, 1, 2));
        // Idempotent re-allocation for same container
        assert_eq!(small.allocate("pod-a").unwrap(), ip1);
        // Exhausted for new container
        assert!(matches!(
            small.allocate("pod-b"),
            Err(CniError::SubnetExhausted)
        ));
        // Release frees slot
        assert_eq!(small.release("pod-a"), Some(ip1));
        assert_eq!(small.allocate("pod-b").unwrap(), ip1);
    }

    #[test]
    fn cni_config_and_mock_plugin_invocation() {
        let tmp = TempDir::new().unwrap();
        let plugin_path = tmp.path().join("bridge");
        fs::write(
            &plugin_path,
            r#"#!/bin/sh
cat >/dev/null
if [ "$CNI_COMMAND" = "ADD" ]; then
  echo '{"cniVersion":"1.0.0","ips":[{"address":"10.244.0.10/16","gateway":"10.244.0.1"}]}'
fi
"#,
        )
        .unwrap();
        let mut perms = fs::metadata(&plugin_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&plugin_path, perms).unwrap();

        let ipam = IpamAllocator::from_cidr("10.244.0.0/16").unwrap();
        let cfg = build_bridge_cni_config("tachyk-net", "tachyk0", &ipam);
        let add_res = invoke_cni_plugin(
            tmp.path(),
            CniCommand::Add,
            "cid-1",
            "/var/run/netns/p1",
            "eth0",
            &cfg,
        )
        .unwrap()
        .unwrap();
        assert_eq!(add_res.ips[0].address, "10.244.0.10/16");

        let del_res = invoke_cni_plugin(
            tmp.path(),
            CniCommand::Del,
            "cid-1",
            "/var/run/netns/p1",
            "eth0",
            &cfg,
        )
        .unwrap();
        assert!(del_res.is_none());
    }
}
