//! Opt-in cloud provider metadata discovery for `tachyk-agent`.
//!
//! Vendor-neutral by default: when `CloudProviderMode::None` is selected, no metadata
//! service or config-drive is ever probed. When `--cloud-provider openstack` is enabled,
//! the agent discovers instance identity (`spec.providerID`), topology labels, instance
//! type, and addresses from the OpenStack config-drive first, falling back to the Nova
//! metadata service (`http://169.254.169.254/openstack/latest/meta_data.json`).

use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

/// Internal transport label carrying `spec.providerID` from `tachyk-agent` to the node projector.
/// Stripped from projected Kubernetes `metadata.labels`.
pub const INTERNAL_PROVIDER_ID_LABEL: &str = "tachyk.io/provider-id";

/// Internal transport label carrying `ExternalIP` from `tachyk-agent` to the node projector.
/// Stripped from projected Kubernetes `metadata.labels`.
pub const INTERNAL_EXTERNAL_IP_LABEL: &str = "tachyk.io/external-ip";

/// Default OpenStack Nova metadata service base URL.
pub const DEFAULT_OPENSTACK_METADATA_URL: &str = "http://169.254.169.254";

/// Opt-in cloud provider integration mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloudProviderMode {
    /// Vendor-neutral default: never contact cloud metadata endpoints or config drives.
    #[default]
    None,
    /// OpenStack Nova metadata / config-drive discovery and lifecycle integration.
    OpenStack,
}

impl CloudProviderMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::OpenStack => "openstack",
        }
    }
}

impl fmt::Display for CloudProviderMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CloudProviderMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "off" | "disabled" => Ok(Self::None),
            "openstack" => Ok(Self::OpenStack),
            other => Err(format!(
                "unsupported cloud provider '{other}' (expected 'none' or 'openstack')"
            )),
        }
    }
}

/// Discovered cloud instance identity and topology attributes for a Kubernetes Node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudNodeMetadata {
    /// Kubernetes `spec.providerID` (e.g. `openstack:///<instance-uuid>`).
    pub provider_id: Option<String>,
    /// Private/internal IP address (`InternalIP`).
    pub internal_ip: Option<String>,
    /// Public/floating IP address (`ExternalIP`).
    pub external_ip: Option<String>,
    /// Region label (`topology.kubernetes.io/region`).
    pub region: Option<String>,
    /// Availability zone label (`topology.kubernetes.io/zone`).
    pub zone: Option<String>,
    /// Flavor / instance type label (`node.kubernetes.io/instance-type`).
    pub instance_type: Option<String>,
    /// Cloud-reported instance hostname.
    pub hostname: Option<String>,
}

/// Options controlling OpenStack metadata discovery.
#[derive(Debug, Clone)]
pub struct OpenStackMetadataOptions {
    /// Directories checked in order for an OpenStack config-drive layout
    /// (`openstack/latest/meta_data.json`).
    pub config_drive_dirs: Vec<PathBuf>,
    /// Base URL for the Nova metadata service fallback.
    pub metadata_base_url: String,
    /// Optional explicit region name override (takes precedence if metadata omits region).
    pub region_override: Option<String>,
    /// HTTP timeout for metadata service fallback requests.
    pub http_timeout: Duration,
}

impl Default for OpenStackMetadataOptions {
    fn default() -> Self {
        let mut config_drive_dirs = Vec::new();
        if let Ok(dir) = std::env::var("TACHYK_OPENSTACK_CONFIG_DRIVE_DIR") {
            let trimmed = dir.trim();
            if !trimmed.is_empty() {
                config_drive_dirs.push(PathBuf::from(trimmed));
            }
        }
        config_drive_dirs.push(PathBuf::from("/mnt/config-drive"));
        config_drive_dirs.push(PathBuf::from("/media/config-drive"));
        config_drive_dirs.push(PathBuf::from("/run/cloud-init/config-drive"));

        let metadata_base_url = std::env::var("TACHYK_OPENSTACK_METADATA_URL")
            .ok()
            .map(|v| v.trim().trim_end_matches('/').to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_OPENSTACK_METADATA_URL.to_string());

        let region_override = std::env::var("TACHYK_OPENSTACK_REGION")
            .ok()
            .or_else(|| std::env::var("OS_REGION_NAME").ok())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        Self {
            config_drive_dirs,
            metadata_base_url,
            region_override,
            http_timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Deserialize)]
struct NovaMetaDataJson {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    availability_zone: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    instance_type: Option<String>,
    #[serde(default)]
    flavor: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    public_ipv4: Option<String>,
    #[serde(default)]
    local_ipv4: Option<String>,
    #[serde(default)]
    meta: BTreeMap<String, String>,
}

/// Formats a Nova instance UUID into the standard Kubernetes OpenStack `spec.providerID`.
pub fn format_openstack_provider_id(uuid: &str) -> Option<String> {
    let trimmed = uuid.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("openstack:///") {
        Some(trimmed.to_string())
    } else {
        Some(format!("openstack:///{trimmed}"))
    }
}

fn parse_nova_metadata_json(
    raw: &str,
    region_override: Option<&str>,
) -> Result<CloudNodeMetadata, String> {
    let parsed: NovaMetaDataJson =
        serde_json::from_str(raw).map_err(|e| format!("invalid Nova meta_data.json: {e}"))?;

    let provider_id = parsed
        .uuid
        .as_deref()
        .and_then(format_openstack_provider_id);
    let zone = parsed
        .availability_zone
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let region = parsed
        .region
        .or_else(|| parsed.meta.get("region").cloned())
        .or_else(|| region_override.map(ToString::to_string))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let instance_type = parsed
        .instance_type
        .or(parsed.flavor)
        .or_else(|| parsed.meta.get("instance_type").cloned())
        .or_else(|| parsed.meta.get("flavor").cloned())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let hostname = parsed
        .hostname
        .or(parsed.name)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let external_ip = parsed
        .public_ipv4
        .or_else(|| parsed.meta.get("public_ipv4").cloned())
        .and_then(|v| parse_valid_ip(&v));
    let internal_ip = parsed
        .local_ipv4
        .or_else(|| parsed.meta.get("local_ipv4").cloned())
        .and_then(|v| parse_valid_ip(&v));

    Ok(CloudNodeMetadata {
        provider_id,
        internal_ip,
        external_ip,
        region,
        zone,
        instance_type,
        hostname,
    })
}

fn parse_valid_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

/// Reads the EC2-compatible `ec2/latest/meta-data.json` document that Nova writes to the
/// config-drive (and serves from the metadata service). Unlike `openstack/latest/meta_data.json`,
/// this document carries the flavor name (`instance-type`) and the local/public IPv4 addresses.
fn apply_ec2_metadata_json(meta: &mut CloudNodeMetadata, raw: &str) {
    let Ok(doc) = serde_json::from_str::<Value>(raw) else {
        return;
    };
    if meta.instance_type.is_none()
        && let Some(t) = doc.get("instance-type").and_then(Value::as_str)
    {
        let t = t.trim();
        if !t.is_empty() {
            meta.instance_type = Some(t.to_string());
        }
    }
    if meta.zone.is_none()
        && let Some(z) = doc
            .pointer("/placement/availability-zone")
            .and_then(Value::as_str)
    {
        let z = z.trim();
        if !z.is_empty() {
            meta.zone = Some(z.to_string());
        }
    }
    if meta.internal_ip.is_none()
        && let Some(ip) = doc.get("local-ipv4").and_then(Value::as_str)
    {
        meta.internal_ip = parse_valid_ip(ip);
    }
    if meta.external_ip.is_none()
        && let Some(ip) = doc.get("public-ipv4").and_then(Value::as_str)
    {
        meta.external_ip = parse_valid_ip(ip);
    }
}

/// Scans `/proc/mounts` for any mounted config-drive filesystem labeled `config-2` or `CONFIG-2`.
fn mounted_config_drive_paths() -> Vec<PathBuf> {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev) = parts.next() else { continue };
        let Some(mnt) = parts.next() else { continue };
        let lower_dev = dev.to_ascii_lowercase();
        let lower_mnt = mnt.to_ascii_lowercase();
        if lower_dev.contains("config-2") || lower_mnt.contains("config-2") {
            out.push(PathBuf::from(mnt));
        }
    }
    out
}

fn read_config_drive_dir(
    root: &Path,
    region_override: Option<&str>,
) -> Option<Result<CloudNodeMetadata, String>> {
    let meta_path = root.join("openstack/latest/meta_data.json");
    if !meta_path.is_file() {
        return None;
    }
    let raw = match std::fs::read_to_string(&meta_path) {
        Ok(s) => s,
        Err(e) => return Some(Err(format!("failed to read {}: {e}", meta_path.display()))),
    };
    let mut meta = match parse_nova_metadata_json(&raw, region_override) {
        Ok(m) => m,
        Err(e) => return Some(Err(e)),
    };
    if meta.external_ip.is_none()
        && let Ok(raw_ip) = std::fs::read_to_string(root.join("ec2/latest/meta-data/public-ipv4"))
    {
        meta.external_ip = parse_valid_ip(&raw_ip);
    }
    if meta.internal_ip.is_none()
        && let Ok(raw_ip) = std::fs::read_to_string(root.join("ec2/latest/meta-data/local-ipv4"))
    {
        meta.internal_ip = parse_valid_ip(&raw_ip);
    }
    if let Ok(raw_ec2) = std::fs::read_to_string(root.join("ec2/latest/meta-data.json")) {
        apply_ec2_metadata_json(&mut meta, &raw_ec2);
    }
    Some(Ok(meta))
}

/// Mount point used when tachyk mounts an unmounted OpenStack config-drive itself.
const CONFIG_DRIVE_MOUNT_POINT: &str = "/run/tachyk/config-drive";

/// Returns the config-drive block device exposed by udev, if present.
fn config_drive_device() -> Option<PathBuf> {
    for label in ["config-2", "CONFIG-2"] {
        let p = PathBuf::from(format!("/dev/disk/by-label/{label}"));
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// Locates the OpenStack config-drive: prefers an existing mount that contains
/// `openstack/latest/meta_data.json`, otherwise mounts the `config-2` device read-only
/// (cloud-init unmounts the config-drive after reading it, so it is usually not mounted
/// by the time the node agent registers).
fn locate_config_drive() -> Option<PathBuf> {
    let own = PathBuf::from(CONFIG_DRIVE_MOUNT_POINT);
    if own.join("openstack/latest/meta_data.json").is_file() {
        return Some(own);
    }
    let device = config_drive_device()?;
    let real_device = std::fs::canonicalize(&device).unwrap_or_else(|_| device.clone());
    if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            let mut parts = line.split_whitespace();
            let (Some(dev), Some(mnt)) = (parts.next(), parts.next()) else {
                continue;
            };
            if Path::new(dev) == real_device {
                let mnt = PathBuf::from(mnt);
                if mnt.join("openstack/latest/meta_data.json").is_file() {
                    return Some(mnt);
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if std::fs::create_dir_all(&own).is_err() {
            return None;
        }
        let src = std::ffi::CString::new(real_device.to_string_lossy().as_bytes()).ok()?;
        let dst = std::ffi::CString::new(CONFIG_DRIVE_MOUNT_POINT).ok()?;
        let fstype = c"iso9660";
        // SAFETY: all pointers are valid NUL-terminated C strings that live for the call.
        let rc = unsafe {
            libc::mount(
                src.as_ptr(),
                dst.as_ptr(),
                fstype.as_ptr(),
                libc::MS_RDONLY,
                std::ptr::null(),
            )
        };
        if rc == 0 && own.join("openstack/latest/meta_data.json").is_file() {
            return Some(own);
        }
    }
    None
}

/// Discovers OpenStack instance metadata: checks config-drive first, then falls back to
/// the Nova metadata HTTP service (`http://169.254.169.254/openstack/latest/meta_data.json`).
pub async fn discover_openstack_metadata(
    opts: &OpenStackMetadataOptions,
) -> Result<CloudNodeMetadata, String> {
    let mut candidate_dirs = opts.config_drive_dirs.clone();
    for mnt in mounted_config_drive_paths() {
        if !candidate_dirs.contains(&mnt) {
            candidate_dirs.push(mnt);
        }
    }

    for dir in &candidate_dirs {
        if let Some(res) = read_config_drive_dir(dir, opts.region_override.as_deref()) {
            return res;
        }
    }
    if let Some(dir) = locate_config_drive()
        && let Some(res) = read_config_drive_dir(&dir, opts.region_override.as_deref())
    {
        return res;
    }

    // Fallback: Nova HTTP metadata service.
    let client = reqwest::Client::builder()
        .timeout(opts.http_timeout)
        .build()
        .map_err(|e| format!("failed to build metadata HTTP client: {e}"))?;
    let base = opts.metadata_base_url.trim_end_matches('/');
    let meta_url = format!("{base}/openstack/latest/meta_data.json");
    let resp = client
        .get(&meta_url)
        .send()
        .await
        .map_err(|e| format!("OpenStack metadata request to {meta_url} failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "OpenStack metadata request to {meta_url} returned HTTP {}",
            resp.status().as_u16()
        ));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read OpenStack metadata body: {e}"))?;
    let mut meta = parse_nova_metadata_json(&body, opts.region_override.as_deref())?;

    // Best-effort EC2-compatible Nova metadata endpoints for floating/local IPv4.
    if meta.external_ip.is_none()
        && let Ok(r) = client
            .get(format!("{base}/latest/meta-data/public-ipv4"))
            .send()
            .await
        && r.status().is_success()
        && let Ok(t) = r.text().await
    {
        meta.external_ip = parse_valid_ip(&t);
    }
    if meta.internal_ip.is_none()
        && let Ok(r) = client
            .get(format!("{base}/latest/meta-data/local-ipv4"))
            .send()
            .await
        && r.status().is_success()
        && let Ok(t) = r.text().await
    {
        meta.internal_ip = parse_valid_ip(&t);
    }
    if (meta.instance_type.is_none() || meta.internal_ip.is_none() || meta.external_ip.is_none())
        && let Ok(r) = client
            .get(format!("{base}/latest/meta-data.json"))
            .send()
            .await
        && r.status().is_success()
        && let Ok(t) = r.text().await
    {
        apply_ec2_metadata_json(&mut meta, &t);
    }

    Ok(meta)
}

/// Applies discovered cloud metadata onto the agent's native node labels.
pub fn apply_cloud_metadata_to_labels(
    meta: &CloudNodeMetadata,
    labels: &mut BTreeMap<String, String>,
) {
    if let Some(pid) = &meta.provider_id {
        labels.insert(INTERNAL_PROVIDER_ID_LABEL.to_string(), pid.clone());
    }
    if let Some(ext_ip) = &meta.external_ip {
        labels.insert(INTERNAL_EXTERNAL_IP_LABEL.to_string(), ext_ip.clone());
    }
    if let Some(int_ip) = &meta.internal_ip {
        // Respect explicit TACHYK_NODE_IP or user-supplied label if already set.
        if std::env::var("TACHYK_NODE_IP")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_none()
        {
            labels
                .entry("tachyk.io/node-ip".to_string())
                .or_insert_with(|| int_ip.clone());
        }
    }
    if let Some(region) = &meta.region {
        labels
            .entry("topology.kubernetes.io/region".to_string())
            .or_insert_with(|| region.clone());
    }
    if let Some(zone) = &meta.zone {
        labels
            .entry("topology.kubernetes.io/zone".to_string())
            .or_insert_with(|| zone.clone());
    }
    if let Some(itype) = &meta.instance_type {
        labels
            .entry("node.kubernetes.io/instance-type".to_string())
            .or_insert_with(|| itype.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[test]
    fn cloud_provider_mode_defaults_to_none_and_parses() {
        assert_eq!(CloudProviderMode::default(), CloudProviderMode::None);
        assert_eq!(
            "none".parse::<CloudProviderMode>().unwrap(),
            CloudProviderMode::None
        );
        assert_eq!(
            "openstack".parse::<CloudProviderMode>().unwrap(),
            CloudProviderMode::OpenStack
        );
        assert_eq!(
            "OpenStack".parse::<CloudProviderMode>().unwrap(),
            CloudProviderMode::OpenStack
        );
        assert!("aws".parse::<CloudProviderMode>().is_err());
    }

    #[test]
    fn provider_id_formatting_uses_kubernetes_openstack_triple_slash() {
        assert_eq!(
            format_openstack_provider_id("550e8400-e29b-41d4-a716-446655440000").as_deref(),
            Some("openstack:///550e8400-e29b-41d4-a716-446655440000")
        );
        assert_eq!(
            format_openstack_provider_id("openstack:///abc-123").as_deref(),
            Some("openstack:///abc-123")
        );
        assert_eq!(format_openstack_provider_id("   "), None);
    }

    #[tokio::test]
    async fn config_drive_takes_precedence_over_metadata_service() {
        let dir = tempfile::tempdir().unwrap();
        let meta_dir = dir.path().join("openstack/latest");
        std::fs::create_dir_all(&meta_dir).unwrap();
        std::fs::write(
            meta_dir.join("meta_data.json"),
            r#"{
                "uuid": "11111111-2222-3333-4444-555555555555",
                "availability_zone": "nova-az1",
                "hostname": "os-worker-1",
                "instance_type": "m1.medium",
                "meta": { "region": "RegionOne" }
            }"#,
        )
        .unwrap();
        let ec2_dir = dir.path().join("ec2/latest/meta-data");
        std::fs::create_dir_all(&ec2_dir).unwrap();
        std::fs::write(
            ec2_dir.join("public-ipv4"),
            "203.0.113.10
",
        )
        .unwrap();
        std::fs::write(
            ec2_dir.join("local-ipv4"),
            "10.0.0.12
",
        )
        .unwrap();

        let opts = OpenStackMetadataOptions {
            config_drive_dirs: vec![dir.path().to_path_buf()],
            // Intentionally unreachable to prove config-drive is used first.
            metadata_base_url: "http://127.0.0.1:1".to_string(),
            region_override: None,
            http_timeout: Duration::from_millis(200),
        };
        let meta = discover_openstack_metadata(&opts).await.unwrap();
        assert_eq!(
            meta.provider_id.as_deref(),
            Some("openstack:///11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(meta.zone.as_deref(), Some("nova-az1"));
        assert_eq!(meta.region.as_deref(), Some("RegionOne"));
        assert_eq!(meta.instance_type.as_deref(), Some("m1.medium"));
        assert_eq!(meta.external_ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(meta.internal_ip.as_deref(), Some("10.0.0.12"));

        let mut labels = BTreeMap::new();
        apply_cloud_metadata_to_labels(&meta, &mut labels);
        assert_eq!(
            labels.get(INTERNAL_PROVIDER_ID_LABEL).map(String::as_str),
            Some("openstack:///11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(
            labels
                .get("topology.kubernetes.io/region")
                .map(String::as_str),
            Some("RegionOne")
        );
        assert_eq!(
            labels
                .get("topology.kubernetes.io/zone")
                .map(String::as_str),
            Some("nova-az1")
        );
        assert_eq!(
            labels
                .get("node.kubernetes.io/instance-type")
                .map(String::as_str),
            Some("m1.medium")
        );
        assert_eq!(
            labels.get(INTERNAL_EXTERNAL_IP_LABEL).map(String::as_str),
            Some("203.0.113.10")
        );
    }

    #[tokio::test]
    async fn metadata_service_http_fallback_works() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let hits_conn = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<hyper::body::Incoming>| {
                                let hits_req = Arc::clone(&hits_conn);
                                async move {
                                    hits_req.fetch_add(1, Ordering::SeqCst);
                                    let (status, body) = match req.uri().path() {
                                        "/openstack/latest/meta_data.json" => (
                                            StatusCode::OK,
                                            r#"{"uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","availability_zone":"nova","hostname":"w-meta","flavor":"ds1G"}"#,
                                        ),
                                        "/latest/meta-data/public-ipv4" => {
                                            (StatusCode::OK, "198.51.100.42")
                                        }
                                        "/latest/meta-data/local-ipv4" => {
                                            (StatusCode::OK, "10.0.0.42")
                                        }
                                        _ => (StatusCode::NOT_FOUND, "not found"),
                                    };
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let opts = OpenStackMetadataOptions {
            config_drive_dirs: vec![PathBuf::from("/nonexistent-tachyk-config-drive")],
            metadata_base_url: format!("http://{addr}"),
            region_override: Some("eu-central-1".to_string()),
            http_timeout: Duration::from_secs(2),
        };
        let meta = discover_openstack_metadata(&opts).await.unwrap();
        assert_eq!(
            meta.provider_id.as_deref(),
            Some("openstack:///aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );
        assert_eq!(meta.zone.as_deref(), Some("nova"));
        assert_eq!(meta.region.as_deref(), Some("eu-central-1"));
        assert_eq!(meta.instance_type.as_deref(), Some("ds1G"));
        assert_eq!(meta.external_ip.as_deref(), Some("198.51.100.42"));
        assert_eq!(meta.internal_ip.as_deref(), Some("10.0.0.42"));
        assert!(hits.load(Ordering::SeqCst) >= 1);
        srv.abort();
    }
    #[tokio::test]
    async fn config_drive_ec2_meta_data_json_supplies_instance_type_and_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let meta_dir = dir.path().join("openstack/latest");
        std::fs::create_dir_all(&meta_dir).unwrap();
        // Shape observed on a real Nova 2026.2 config-drive: no flavor or region fields.
        std::fs::write(
            meta_dir.join("meta_data.json"),
            r#"{"uuid":"89f1df18-f23d-4f4f-b696-b7afe1682dbe","meta":{},"hostname":"w.novalocal","name":"w","availability_zone":"nova"}"#,
        )
        .unwrap();
        let ec2_dir = dir.path().join("ec2/latest");
        std::fs::create_dir_all(&ec2_dir).unwrap();
        std::fs::write(
            ec2_dir.join("meta-data.json"),
            r#"{"local-ipv4":"10.0.0.3","public-ipv4":"","instance-type":"tachyk.small","placement":{"availability-zone":"nova"}}"#,
        )
        .unwrap();

        let opts = OpenStackMetadataOptions {
            config_drive_dirs: vec![dir.path().to_path_buf()],
            metadata_base_url: "http://127.0.0.1:1".to_string(),
            region_override: Some("RegionOne".to_string()),
            http_timeout: Duration::from_millis(200),
        };
        let meta = discover_openstack_metadata(&opts).await.unwrap();
        assert_eq!(
            meta.provider_id.as_deref(),
            Some("openstack:///89f1df18-f23d-4f4f-b696-b7afe1682dbe")
        );
        assert_eq!(meta.instance_type.as_deref(), Some("tachyk.small"));
        assert_eq!(meta.internal_ip.as_deref(), Some("10.0.0.3"));
        assert_eq!(meta.external_ip, None);
        assert_eq!(meta.zone.as_deref(), Some("nova"));
        assert_eq!(meta.region.as_deref(), Some("RegionOne"));

        let mut labels = BTreeMap::new();
        apply_cloud_metadata_to_labels(&meta, &mut labels);
        assert_eq!(
            labels
                .get("node.kubernetes.io/instance-type")
                .map(String::as_str),
            Some("tachyk.small")
        );
    }
}
