//! `tachyk doctor`: structured host and cluster preflight and health diagnostics.

use crate::redact::{RedactionOptions, redact_json_to_string};
use serde::Serialize;
use std::fs;
use std::io::IsTerminal;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Options for `tachyk doctor`.
#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub format: String,
    /// Data directory, only when `--data-dir` or `TACHYK_DATA_DIR` was given explicitly.
    pub data_dir: Option<PathBuf>,
    /// Native API endpoint from the global `--addr`, used for live Raft member metadata.
    pub addr: Option<String>,
    pub api: Option<String>,
    pub strict: bool,
    pub tls_ca: Option<PathBuf>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// TLS server name for the native API; defaults to localhost.
    pub tls_server_name: Option<String>,
}

/// Result status of a single diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

impl CheckStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
            Self::Skip => "SKIP",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Self::Pass => "\x1b[32m",
            Self::Warn => "\x1b[33m",
            Self::Fail => "\x1b[31m",
            Self::Skip => "\x1b[2m",
        }
    }
}

/// One diagnostic check result with an optional remediation hint.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub id: String,
    pub category: String,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Aggregated counts by status.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub skip: usize,
}

/// Full doctor report.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub tachyk_version: String,
    pub strict: bool,
    pub healthy: bool,
    pub summary: Summary,
    pub checks: Vec<Check>,
}

fn check(
    checks: &mut Vec<Check>,
    category: &str,
    id: &str,
    status: CheckStatus,
    summary: impl Into<String>,
    remediation: Option<&str>,
) {
    checks.push(Check {
        id: id.to_string(),
        category: category.to_string(),
        status,
        summary: summary.into(),
        remediation: if status == CheckStatus::Pass || status == CheckStatus::Skip {
            None
        } else {
            remediation.map(str::to_string)
        },
    });
}

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Host checks
// ---------------------------------------------------------------------------

fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

fn host_checks(checks: &mut Vec<Check>, disk_path: &Path) {
    const CAT: &str = "host";
    if !cfg!(target_os = "linux") {
        check(
            checks,
            CAT,
            "host.os",
            CheckStatus::Warn,
            format!("operating system is {}", std::env::consts::OS),
            Some("tachyk targets Linux; kernel feature checks are only meaningful on Linux hosts"),
        );
    }

    // Kernel version.
    match read_trim("/proc/sys/kernel/osrelease") {
        Some(release) => match parse_kernel_version(&release) {
            Some((maj, min)) if (maj, min) >= (5, 13) => check(
                checks,
                CAT,
                "host.kernel",
                CheckStatus::Pass,
                format!("Linux kernel {release} (>= 5.13)"),
                None,
            ),
            Some((maj, min)) if (maj, min) >= (5, 4) => check(
                checks,
                CAT,
                "host.kernel",
                CheckStatus::Warn,
                format!("Linux kernel {release} is older than 5.13"),
                Some(
                    "upgrade to Linux 5.15 LTS or newer for Landlock, stable cgroup v2, and WireGuard support",
                ),
            ),
            _ => check(
                checks,
                CAT,
                "host.kernel",
                CheckStatus::Fail,
                format!("Linux kernel {release} is too old or unparsable"),
                Some("upgrade to Linux 5.15 LTS or newer"),
            ),
        },
        None => check(
            checks,
            CAT,
            "host.kernel",
            CheckStatus::Warn,
            "cannot read /proc/sys/kernel/osrelease",
            Some("run doctor on a Linux host with /proc mounted"),
        ),
    }

    // cgroups v2.
    match read_trim("/sys/fs/cgroup/cgroup.controllers") {
        Some(controllers) if !controllers.is_empty() => {
            let missing: Vec<&str> = ["cpu", "memory", "pids"]
                .into_iter()
                .filter(|c| !controllers.split_whitespace().any(|x| x == *c))
                .collect();
            if missing.is_empty() {
                check(
                    checks,
                    CAT,
                    "host.cgroups_v2",
                    CheckStatus::Pass,
                    format!("cgroups v2 unified hierarchy with controllers: {controllers}"),
                    None,
                );
            } else {
                check(
                    checks,
                    CAT,
                    "host.cgroups_v2",
                    CheckStatus::Warn,
                    format!(
                        "cgroups v2 active but controllers missing: {}",
                        missing.join(", ")
                    ),
                    Some(
                        "delegate cpu, memory, and pids controllers to the cgroup subtree (systemd: Delegate=yes)",
                    ),
                );
            }
        }
        _ => check(
            checks,
            CAT,
            "host.cgroups_v2",
            CheckStatus::Fail,
            "cgroups v2 unified hierarchy not detected (/sys/fs/cgroup/cgroup.controllers)",
            Some(
                "boot with systemd.unified_cgroup_hierarchy=1 (or cgroup_no_v1=all) and mount cgroup2 at /sys/fs/cgroup",
            ),
        ),
    }

    // Landlock.
    let lsm = read_trim("/sys/kernel/security/lsm").unwrap_or_default();
    if lsm.split(',').any(|s| s.trim() == "landlock") {
        check(
            checks,
            CAT,
            "host.landlock",
            CheckStatus::Pass,
            format!("Landlock LSM enabled (lsm={lsm})"),
            None,
        );
    } else {
        check(
            checks,
            CAT,
            "host.landlock",
            CheckStatus::Warn,
            if lsm.is_empty() {
                "Landlock LSM status unknown (securityfs not readable)".to_string()
            } else {
                format!("Landlock LSM not enabled (lsm={lsm})")
            },
            Some(
                "enable Landlock by adding landlock to the kernel lsm= boot parameter for --landlock sandboxing",
            ),
        );
    }

    // Seccomp.
    let actions = read_trim("/proc/sys/kernel/seccomp/actions_avail");
    let self_status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let seccomp_field = self_status.lines().any(|l| l.starts_with("Seccomp:"));
    if actions.is_some() || seccomp_field {
        check(
            checks,
            CAT,
            "host.seccomp",
            CheckStatus::Pass,
            format!(
                "Seccomp available{}",
                actions
                    .map(|a| format!(" (actions: {a})"))
                    .unwrap_or_default()
            ),
            None,
        );
    } else {
        check(
            checks,
            CAT,
            "host.seccomp",
            CheckStatus::Warn,
            "Seccomp support not detected",
            Some(
                "use a kernel built with CONFIG_SECCOMP and CONFIG_SECCOMP_FILTER for --seccomp filtering",
            ),
        );
    }

    // kTLS.
    let ktls_caps = tachyk_security::KtlsCapabilities::probe();
    if ktls_caps.fips_blocked {
        check(
            checks,
            CAT,
            "host.ktls",
            CheckStatus::Pass,
            ktls_caps.summary(),
            None,
        );
    } else if ktls_caps.any_supported() {
        check(
            checks,
            CAT,
            "host.ktls",
            CheckStatus::Pass,
            format!("Linux kTLS {}", ktls_caps.summary()),
            None,
        );
    } else {
        check(
            checks,
            CAT,
            "host.ktls",
            CheckStatus::Warn,
            format!("Linux kTLS {}", ktls_caps.summary()),
            Some(
                "load the kernel tls module (modprobe tls) on Linux >= 5.2 to enable --ktls=auto|on",
            ),
        );
    }

    // eBPF.
    if Path::new("/sys/fs/bpf").exists()
        || Path::new("/proc/sys/kernel/unprivileged_bpf_disabled").exists()
    {
        let unpriv = read_trim("/proc/sys/kernel/unprivileged_bpf_disabled").unwrap_or_default();
        check(
            checks,
            CAT,
            "host.ebpf",
            CheckStatus::Pass,
            format!(
                "eBPF subsystem present{}",
                if unpriv.is_empty() {
                    String::new()
                } else {
                    format!(" (unprivileged_bpf_disabled={unpriv})")
                }
            ),
            None,
        );
    } else {
        check(
            checks,
            CAT,
            "host.ebpf",
            CheckStatus::Warn,
            "eBPF subsystem not detected (bpffs not mounted)",
            Some(
                "mount bpffs (mount -t bpf bpffs /sys/fs/bpf) and use a kernel with CONFIG_BPF_SYSCALL for eBPF load balancing and network policy",
            ),
        );
    }

    // Filesystems.
    let filesystems = fs::read_to_string("/proc/filesystems").unwrap_or_default();
    let module_loaded = |name: &str| Path::new(&format!("/sys/module/{name}")).exists();
    for (fs_name, module) in [("overlay", "overlay"), ("erofs", "erofs")] {
        let listed = filesystems
            .lines()
            .any(|l| l.split_whitespace().last() == Some(fs_name));
        let id = format!("host.{fs_name}");
        if listed {
            check(
                checks,
                CAT,
                &id,
                CheckStatus::Pass,
                format!("{fs_name} filesystem registered"),
                None,
            );
        } else if module_loaded(module) {
            check(
                checks,
                CAT,
                &id,
                CheckStatus::Pass,
                format!("{fs_name} kernel module loaded"),
                None,
            );
        } else {
            check(
                checks,
                CAT,
                &id,
                CheckStatus::Warn,
                format!("{fs_name} filesystem not registered (module may load on demand)"),
                Some(&format!(
                    "load the module with modprobe {module} or use a kernel with {fs_name} support"
                )),
            );
        }
    }

    // IP forwarding.
    match read_trim("/proc/sys/net/ipv4/ip_forward").as_deref() {
        Some("1") => check(
            checks,
            CAT,
            "host.ip_forward",
            CheckStatus::Pass,
            "net.ipv4.ip_forward=1",
            None,
        ),
        Some(v) => check(
            checks,
            CAT,
            "host.ip_forward",
            CheckStatus::Warn,
            format!("net.ipv4.ip_forward={v}"),
            Some(
                "enable forwarding on nodes that route Pod traffic: sysctl -w net.ipv4.ip_forward=1",
            ),
        ),
        None => check(
            checks,
            CAT,
            "host.ip_forward",
            CheckStatus::Warn,
            "cannot read /proc/sys/net/ipv4/ip_forward",
            Some("ensure /proc is mounted"),
        ),
    }

    // Disk space.
    let probe = if disk_path.exists() {
        disk_path.to_path_buf()
    } else {
        PathBuf::from("/")
    };
    match available_disk_bytes(&probe) {
        Some(bytes) => {
            let gib = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let (status, hint) = if bytes < 512 * 1024 * 1024 {
                (
                    CheckStatus::Fail,
                    Some(
                        "free disk space on the data directory filesystem (at least 2 GiB recommended)",
                    ),
                )
            } else if bytes < 2 * 1024 * 1024 * 1024 {
                (
                    CheckStatus::Warn,
                    Some(
                        "free disk space; less than 2 GiB is available for images, WAL, and snapshots",
                    ),
                )
            } else {
                (CheckStatus::Pass, None)
            };
            check(
                checks,
                CAT,
                "host.disk",
                status,
                format!("{gib:.1} GiB available on {}", probe.display()),
                hint,
            );
        }
        None => check(
            checks,
            CAT,
            "host.disk",
            CheckStatus::Warn,
            format!("cannot determine free disk space on {}", probe.display()),
            Some("check filesystem permissions"),
        ),
    }

    // Memory.
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem_kib = |key: &str| -> Option<u64> {
        meminfo.lines().find_map(|l| {
            let rest = l.strip_prefix(key)?.strip_prefix(':')?;
            rest.split_whitespace().next()?.parse().ok()
        })
    };
    match (mem_kib("MemAvailable"), mem_kib("MemTotal")) {
        (Some(avail), total) => {
            let (status, hint) = if avail < 128 * 1024 {
                (
                    CheckStatus::Fail,
                    Some("free memory; less than 128 MiB is available"),
                )
            } else if avail < 512 * 1024 {
                (
                    CheckStatus::Warn,
                    Some("free memory; less than 512 MiB is available for the in-memory store"),
                )
            } else {
                (CheckStatus::Pass, None)
            };
            check(
                checks,
                CAT,
                "host.memory",
                status,
                format!(
                    "{} MiB available of {} MiB total",
                    avail / 1024,
                    total.map(|t| t / 1024).unwrap_or(0)
                ),
                hint,
            );
        }
        _ => check(
            checks,
            CAT,
            "host.memory",
            CheckStatus::Warn,
            "cannot read MemAvailable from /proc/meminfo",
            Some("ensure /proc is mounted"),
        ),
    }

    port_checks(checks);
    wireguard_checks(checks);
    nvidia_checks(checks);
}

fn available_disk_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c_path is a valid NUL-terminated string and st is a valid out pointer.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    Some(st.f_bavail as u64 * st.f_frsize as u64)
}

/// Returns the set of locally bound ports for TCP listeners and UDP sockets.
fn bound_ports() -> (Vec<u16>, Vec<u16>) {
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for (file, is_tcp, listen_only) in [
        ("/proc/net/tcp", true, true),
        ("/proc/net/tcp6", true, true),
        ("/proc/net/udp", false, false),
        ("/proc/net/udp6", false, false),
    ] {
        let list = if is_tcp { &mut tcp } else { &mut udp };
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            if listen_only && cols[3] != "0A" {
                continue;
            }
            if let Some(port_hex) = cols[1].rsplit(':').next()
                && let Ok(port) = u16::from_str_radix(port_hex, 16)
            {
                list.push(port);
            }
        }
    }
    (tcp, udp)
}

fn port_checks(checks: &mut Vec<Check>) {
    const CAT: &str = "host";
    let (tcp, udp) = bound_ports();
    for (port, proto, purpose) in [
        (6443u16, "tcp", "Kubernetes API"),
        (2379, "tcp", "reserved control-plane port"),
        (51820, "udp", "WireGuard"),
        (53, "udp", "cluster DNS"),
    ] {
        let in_use = if proto == "tcp" {
            tcp.contains(&port)
        } else {
            udp.contains(&port)
        };
        let id = format!("host.port_{port}_{proto}");
        if in_use {
            check(
                checks,
                CAT,
                &id,
                CheckStatus::Pass,
                format!("{proto} port {port} ({purpose}) is bound by a local listener"),
                None,
            );
        } else {
            let bind_result = if proto == "tcp" {
                std::net::TcpListener::bind(("0.0.0.0", port)).map(|_| ())
            } else {
                UdpSocket::bind(("0.0.0.0", port)).map(|_| ())
            };
            match bind_result {
                Ok(()) => check(
                    checks,
                    CAT,
                    &id,
                    CheckStatus::Pass,
                    format!("{proto} port {port} ({purpose}) is available"),
                    None,
                ),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => check(
                    checks,
                    CAT,
                    &id,
                    CheckStatus::Pass,
                    format!("{proto} port {port} ({purpose}) is free (privileged port)"),
                    None,
                ),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => check(
                    checks,
                    CAT,
                    &id,
                    CheckStatus::Warn,
                    format!("{proto} port {port} ({purpose}) is in use on a specific address"),
                    Some(&format!(
                        "identify the process holding {proto} port {port} (ss -lpn) and choose a different bind address if it is not tachyk"
                    )),
                ),
                Err(e) => check(
                    checks,
                    CAT,
                    &id,
                    CheckStatus::Warn,
                    format!("{proto} port {port} ({purpose}) could not be probed: {e}"),
                    Some("check host network namespace restrictions"),
                ),
            }
        }
    }
}

fn wireguard_checks(checks: &mut Vec<Check>) {
    const CAT: &str = "host";
    let kernel = Path::new("/sys/module/wireguard").exists()
        || fs::read_to_string("/proc/modules")
            .map(|m| m.lines().any(|l| l.starts_with("wireguard ")))
            .unwrap_or(false);
    let userspace = [
        "/usr/bin/wireguard-go",
        "/usr/local/bin/wireguard-go",
        "/usr/sbin/wireguard-go",
    ]
    .iter()
    .any(|p| Path::new(p).exists());
    let builtin_probe = kernel || wireguard_module_available_on_disk();
    if kernel {
        check(
            checks,
            CAT,
            "host.wireguard",
            CheckStatus::Pass,
            "WireGuard kernel module loaded",
            None,
        );
    } else if builtin_probe {
        check(
            checks,
            CAT,
            "host.wireguard",
            CheckStatus::Pass,
            "WireGuard kernel module installed (not loaded yet)",
            None,
        );
    } else if userspace {
        check(
            checks,
            CAT,
            "host.wireguard",
            CheckStatus::Pass,
            "WireGuard userspace implementation (wireguard-go) installed",
            None,
        );
    } else {
        check(
            checks,
            CAT,
            "host.wireguard",
            CheckStatus::Warn,
            "neither the WireGuard kernel module nor wireguard-go was detected",
            Some(
                "install a kernel with CONFIG_WIREGUARD (Linux 5.6+) or wireguard-go, then load it with modprobe wireguard",
            ),
        );
    }
}

fn wireguard_module_available_on_disk() -> bool {
    let Some(release) = read_trim("/proc/sys/kernel/osrelease") else {
        return false;
    };
    let root = PathBuf::from("/lib/modules").join(&release);
    let mut stack = vec![root];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        visited += 1;
        if visited > 20_000 {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                stack.push(path);
            } else if name.starts_with("wireguard.ko") {
                return true;
            }
        }
    }
    false
}

fn nvidia_checks(checks: &mut Vec<Check>) {
    const CAT: &str = "host";
    let gpu_present = Path::new("/proc/driver/nvidia/version").exists()
        || Path::new("/dev/nvidia0").exists()
        || Path::new("/sys/module/nvidia").exists();
    if !gpu_present {
        check(
            checks,
            CAT,
            "host.nvidia_cdi",
            CheckStatus::Skip,
            "no NVIDIA GPU detected",
            None,
        );
        return;
    }
    let mut specs = Vec::new();
    for dir in ["/etc/cdi", "/var/run/cdi"] {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if (name.ends_with(".json") || name.ends_with(".yaml") || name.ends_with(".yml"))
                    && fs::read_to_string(entry.path())
                        .map(|s| s.contains("nvidia.com/gpu"))
                        .unwrap_or(false)
                {
                    specs.push(format!("{dir}/{name}"));
                }
            }
        }
    }
    specs.sort();
    if specs.is_empty() {
        check(
            checks,
            CAT,
            "host.nvidia_cdi",
            CheckStatus::Warn,
            "NVIDIA GPU detected but no NVIDIA CDI specification found in /etc/cdi or /var/run/cdi",
            Some("generate a CDI spec with nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml"),
        );
    } else {
        check(
            checks,
            CAT,
            "host.nvidia_cdi",
            CheckStatus::Pass,
            format!("NVIDIA GPU detected with CDI specs: {}", specs.join(", ")),
            None,
        );
    }
}

// ---------------------------------------------------------------------------
// X.509 parsing (minimal DER walker)
// ---------------------------------------------------------------------------

/// Certificate metadata extracted from a PEM file.
#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub file: String,
    pub subject: String,
    pub issuer: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub not_after_utc: String,
    pub days_remaining: i64,
}

struct DerItem<'a> {
    tag: u8,
    body: &'a [u8],
    next: usize,
}

fn der_item(buf: &[u8], pos: usize) -> Option<DerItem<'_>> {
    let tag = *buf.get(pos)?;
    let first = *buf.get(pos + 1)?;
    let (len, hdr) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | (*buf.get(pos + 2 + i)? as usize);
        }
        (len, 2 + count)
    };
    let start = pos + hdr;
    let end = start.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some(DerItem {
        tag,
        body: &buf[start..end],
        next: end,
    })
}

fn der_children(buf: &[u8]) -> Vec<DerItem<'_>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        match der_item(buf, pos) {
            Some(item) => {
                pos = item.next;
                out.push(item);
            }
            None => break,
        }
    }
    out
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_asn1_time(tag: u8, raw: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(raw).ok()?;
    let (year, rest) = if tag == 0x17 {
        if s.len() < 11 {
            return None;
        }
        let yy: i64 = s.get(0..2)?.parse().ok()?;
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
    } else if tag == 0x18 {
        if s.len() < 13 {
            return None;
        }
        (s.get(0..4)?.parse().ok()?, &s[4..])
    } else {
        return None;
    };
    let num = |a: usize| -> Option<i64> { rest.get(a..a + 2)?.parse().ok() };
    let (month, day, hour, minute) = (num(0)?, num(2)?, num(4)?, num(6)?);
    let second = if rest.len() >= 10 && !rest[8..].starts_with('Z') {
        num(8).unwrap_or(0)
    } else {
        0
    };
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn decode_oid(body: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    let Some(&first) = body.first() else {
        return out;
    };
    out.push((first / 40) as u64);
    out.push((first % 40) as u64);
    let mut value = 0u64;
    for &b in &body[1..] {
        value = (value << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            out.push(value);
            value = 0;
        }
    }
    out
}

fn parse_name(body: &[u8]) -> String {
    let mut parts = Vec::new();
    for rdn in der_children(body) {
        for atv in der_children(rdn.body) {
            let fields = der_children(atv.body);
            if fields.len() < 2 || fields[0].tag != 0x06 {
                continue;
            }
            let oid = decode_oid(fields[0].body);
            let label = match oid.as_slice() {
                [2, 5, 4, 3] => "CN",
                [2, 5, 4, 6] => "C",
                [2, 5, 4, 7] => "L",
                [2, 5, 4, 8] => "ST",
                [2, 5, 4, 10] => "O",
                [2, 5, 4, 11] => "OU",
                _ => "OID",
            };
            let value = String::from_utf8_lossy(fields[1].body).into_owned();
            parts.push(format!("{label}={value}"));
        }
    }
    parts.join(",")
}

/// Formats Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_unix_utc(secs: i64) -> String {
    tachyk_wal::replay::format_unix_secs_rfc3339(secs.max(0) as u64)
}

/// Parses the first certificate in a PEM document.
pub fn parse_certificate_pem(file: &str, pem: &str) -> Result<CertInfo, String> {
    use base64::Engine as _;
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let start = pem
        .find(begin)
        .ok_or_else(|| "no PEM certificate block found".to_string())?
        + begin.len();
    let stop = pem[start..]
        .find(end)
        .ok_or_else(|| "unterminated PEM certificate block".to_string())?
        + start;
    let b64: String = pem[start..stop].split_whitespace().collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("invalid base64: {e}"))?;
    let cert = der_item(&der, 0).ok_or("malformed DER certificate")?;
    let tbs = der_item(cert.body, 0).ok_or("malformed TBSCertificate")?;
    let fields = der_children(tbs.body);
    let mut idx = 0usize;
    if fields.first().is_some_and(|f| f.tag == 0xa0) {
        idx = 1;
    }
    // serial, signature, issuer, validity, subject
    let issuer = fields.get(idx + 2).ok_or("missing issuer")?;
    let validity = fields.get(idx + 3).ok_or("missing validity")?;
    let subject = fields.get(idx + 4).ok_or("missing subject")?;
    if validity.tag != 0x30 {
        return Err("malformed validity".to_string());
    }
    let times = der_children(validity.body);
    if times.len() < 2 {
        return Err("malformed validity".to_string());
    }
    let not_before = parse_asn1_time(times[0].tag, times[0].body).ok_or("bad notBefore")?;
    let not_after = parse_asn1_time(times[1].tag, times[1].body).ok_or("bad notAfter")?;
    let remaining = not_after - now_unix();
    let days_remaining = if remaining >= 0 {
        remaining / 86_400
    } else {
        -((-remaining + 86_399) / 86_400)
    };
    Ok(CertInfo {
        file: file.to_string(),
        subject: parse_name(subject.body),
        issuer: parse_name(issuer.body),
        not_before_unix: not_before,
        not_after_unix: not_after,
        not_after_utc: format_unix_utc(not_after),
        days_remaining,
    })
}

/// Days before expiry at which certificates produce a warning.
pub const CERT_WARN_DAYS: i64 = 30;

/// Collects certificate metadata from `<data_dir>/pki` (never reads private keys).
pub fn collect_certificates(data_dir: &Path) -> (Vec<CertInfo>, Vec<String>) {
    let pki = data_dir.join("pki");
    let mut infos = Vec::new();
    let mut errors = Vec::new();
    let Ok(entries) = fs::read_dir(&pki) else {
        return (infos, errors);
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            p.is_file()
                && !crate::redact::is_private_key_file(&name)
                && (name.ends_with(".crt") || name.ends_with(".pem") || name.ends_with(".cert"))
        })
        .collect();
    paths.sort();
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match fs::read_to_string(&path) {
            Ok(pem) => match parse_certificate_pem(&name, &pem) {
                Ok(info) => infos.push(info),
                Err(e) => errors.push(format!("{name}: {e}")),
            },
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }
    (infos, errors)
}

// ---------------------------------------------------------------------------
// Cluster checks from --data-dir
// ---------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// Read-only verification of the Raft log CRC framing. Returns (entries, trailing_bytes, corrupt).
pub fn verify_raft_log(data: &[u8]) -> (usize, usize, bool) {
    let mut pos = 0usize;
    let mut entries = 0usize;
    while pos + 8 <= data.len() {
        let len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap_or([0; 4])) as usize;
        let expected = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap_or([0; 4]));
        if len == 0 {
            // Pre-zeroed tail.
            let tail_zero = data[pos..].iter().all(|b| *b == 0);
            return (entries, data.len() - pos, !tail_zero);
        }
        if pos + 8 + len > data.len() {
            return (entries, data.len() - pos, false);
        }
        let payload = &data[pos + 8..pos + 8 + len];
        if crc32(payload) != expected {
            let rest_zero = data[pos..].iter().all(|b| *b == 0);
            return (entries, data.len() - pos, !rest_zero);
        }
        entries += 1;
        pos += 8 + len;
    }
    (entries, data.len() - pos, false)
}

fn verify_crc_trailer(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let split = data.len() - 4;
    let expected = u32::from_le_bytes(data[split..].try_into().unwrap_or([0; 4]));
    crc32(&data[..split]) == expected
}

/// Resolves the directory holding WAL/Raft state: the data directory itself, or
/// its `store/` subdirectory as used by `tachyk dev`.
pub fn storage_dir(data_dir: &Path) -> PathBuf {
    if data_dir.join(tachyk_wal::WAL_FILENAME).is_file() || data_dir.join("raft_log.wal").is_file()
    {
        return data_dir.to_path_buf();
    }
    let nested = data_dir.join("store");
    if nested.join(tachyk_wal::WAL_FILENAME).is_file() || nested.join("raft_log.wal").is_file() {
        return nested;
    }
    data_dir.to_path_buf()
}

fn data_dir_checks(checks: &mut Vec<Check>, data_dir: &Path) {
    const CAT: &str = "cluster";
    if !data_dir.is_dir() {
        check(
            checks,
            CAT,
            "cluster.data_dir",
            CheckStatus::Fail,
            format!("data directory {} does not exist", data_dir.display()),
            Some("pass the data directory used by tachyk serve via --data-dir"),
        );
        return;
    }

    // Certificates.
    let pki = data_dir.join("pki");
    if !pki.is_dir() {
        check(
            checks,
            CAT,
            "cluster.certificates",
            CheckStatus::Warn,
            format!("no PKI directory at {}", pki.display()),
            Some(
                "generate cluster certificates with tachyk cert init --out <data-dir>/pki if this node uses mTLS",
            ),
        );
    } else {
        let (certs, errors) = collect_certificates(data_dir);
        if certs.is_empty() && errors.is_empty() {
            check(
                checks,
                CAT,
                "cluster.certificates",
                CheckStatus::Warn,
                format!("no certificates found in {}", pki.display()),
                Some("generate cluster certificates with tachyk cert init"),
            );
        }
        for err in errors {
            check(
                checks,
                CAT,
                "cluster.certificate_parse",
                CheckStatus::Fail,
                format!("cannot parse certificate {err}"),
                Some("replace the unreadable certificate by re-issuing it from the cluster CA"),
            );
        }
        let now = now_unix();
        for cert in certs {
            let id = format!("cluster.certificate.{}", cert.file);
            if cert.not_after_unix <= now {
                check(
                    checks,
                    CAT,
                    &id,
                    CheckStatus::Fail,
                    format!(
                        "{} ({}) expired on {}",
                        cert.file, cert.subject, cert.not_after_utc
                    ),
                    Some(
                        "rotate the expired certificate (tachyk cert) and restart affected components",
                    ),
                );
            } else if cert.not_before_unix > now {
                check(
                    checks,
                    CAT,
                    &id,
                    CheckStatus::Fail,
                    format!("{} ({}) is not valid yet", cert.file, cert.subject),
                    Some("check the host clock (NTP) and certificate issuance time"),
                );
            } else if cert.days_remaining < CERT_WARN_DAYS {
                check(
                    checks,
                    CAT,
                    &id,
                    CheckStatus::Warn,
                    format!(
                        "{} ({}) expires in {} day(s) on {}",
                        cert.file, cert.subject, cert.days_remaining, cert.not_after_utc
                    ),
                    Some(
                        "renew the certificate before it expires (tachyk cert) and distribute it to clients",
                    ),
                );
            } else {
                check(
                    checks,
                    CAT,
                    &id,
                    CheckStatus::Pass,
                    format!(
                        "{} ({}) valid, expires in {} day(s) on {}",
                        cert.file, cert.subject, cert.days_remaining, cert.not_after_utc
                    ),
                    None,
                );
            }
        }
    }

    // Two-phase CA rotation state check.
    if pki.is_dir() {
        match tachyk_security::load_local_rotation_state(&pki) {
            Ok(Some(st)) if st.phase == tachyk_security::CaRotationPhase::Prepared => {
                let elapsed = st
                    .started_at_unix
                    .map(|ts| (now_unix().max(0) as u64).saturating_sub(ts))
                    .unwrap_or(0);
                if elapsed > tachyk_security::CA_ROTATION_STALE_SECS {
                    check(
                        checks,
                        CAT,
                        "cluster.ca_rotation",
                        CheckStatus::Warn,
                        format!(
                            "CA rotation generation {} has been in phase 1 (prepared) for {}h",
                            st.generation,
                            elapsed / 3600
                        ),
                        Some(
                            "verify all nodes trust the new CA with 'tachyk cert rotate-ca status' and finalize with 'tachyk cert rotate-ca complete'",
                        ),
                    );
                } else {
                    check(
                        checks,
                        CAT,
                        "cluster.ca_rotation",
                        CheckStatus::Pass,
                        format!(
                            "CA rotation generation {} in progress (phase 1 prepared, {}s elapsed)",
                            st.generation, elapsed
                        ),
                        None,
                    );
                }
            }
            Ok(Some(st)) => {
                check(
                    checks,
                    CAT,
                    "cluster.ca_rotation",
                    CheckStatus::Pass,
                    format!(
                        "CA rotation state is {} (generation {})",
                        st.phase, st.generation
                    ),
                    None,
                );
            }
            Ok(None) => {
                check(
                    checks,
                    CAT,
                    "cluster.ca_rotation",
                    CheckStatus::Pass,
                    "no CA rotation in progress".to_string(),
                    None,
                );
            }
            Err(e) => {
                check(
                    checks,
                    CAT,
                    "cluster.ca_rotation",
                    CheckStatus::Warn,
                    format!("cannot parse CA rotation state: {e}"),
                    Some("inspect <data-dir>/pki/ca-rotation-state.json"),
                );
            }
        }
    }

    // WAL integrity (read-only replay).
    let store_dir = storage_dir(data_dir);
    let wal = store_dir.join(tachyk_wal::WAL_FILENAME);
    if wal.is_file() {
        let opts = tachyk_wal::replay::ReplayOptions {
            from_rev: None,
            to_rev: None,
            from_time_unix_secs: None,
            to_time_unix_secs: None,
            filter_prefix: None,
            export_snapshot: None,
            kms: tachyk_wal::kms_from_env().ok().flatten(),
        };
        match tachyk_wal::replay::replay_dir(&store_dir, &opts) {
            Ok(report) if report.truncated_tail_bytes == 0 => check(
                checks,
                CAT,
                "cluster.wal_integrity",
                CheckStatus::Pass,
                format!(
                    "WAL verified: {} record(s), revision {}",
                    report.total_wal_records_scanned, report.reconstructed_revision
                ),
                None,
            ),
            Ok(report) => check(
                checks,
                CAT,
                "cluster.wal_integrity",
                CheckStatus::Warn,
                format!(
                    "WAL has a {} byte torn tail (recovered automatically on next start)",
                    report.truncated_tail_bytes
                ),
                Some(
                    "restart tachyk serve to truncate the torn tail, or restore from backup if records are missing",
                ),
            ),
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("KMS") || msg.contains("encrypted") {
                    check(
                        checks,
                        CAT,
                        "cluster.wal_integrity",
                        CheckStatus::Warn,
                        format!("encrypted WAL could not be verified: {msg}"),
                        Some(
                            "configure the KMS environment variables used by tachyk serve to verify encrypted WAL frames",
                        ),
                    );
                } else {
                    check(
                        checks,
                        CAT,
                        "cluster.wal_integrity",
                        CheckStatus::Fail,
                        format!("WAL integrity check failed: {msg}"),
                        Some(
                            "restore the data directory from the latest verified backup (tachyk restore)",
                        ),
                    );
                }
            }
        }
    } else {
        check(
            checks,
            CAT,
            "cluster.wal_integrity",
            CheckStatus::Skip,
            format!("no {} in {}", tachyk_wal::WAL_FILENAME, data_dir.display()),
            None,
        );
    }

    // Raft log and metadata integrity (read-only).
    let raft_log = store_dir.join("raft_log.wal");
    let raft_present = raft_log.is_file()
        || store_dir.join("raft_hard_state.bin").is_file()
        || store_dir.join("raft_peers.bin").is_file();
    if !raft_present {
        check(
            checks,
            CAT,
            "cluster.raft_integrity",
            CheckStatus::Skip,
            "no Raft state in data directory (single-node mode)",
            None,
        );
    } else {
        let mut problems = Vec::new();
        let mut entries = 0usize;
        if let Ok(data) = fs::read(&raft_log) {
            let (n, _tail, corrupt) = verify_raft_log(&data);
            entries = n;
            if corrupt {
                problems.push("raft_log.wal has a CRC mismatch".to_string());
            }
        }
        for (file, exact) in [
            ("raft_hard_state.bin", Some(20usize)),
            ("raft_peers.bin", None),
            ("raft_meta.bin", None),
        ] {
            let path = store_dir.join(file);
            if let Ok(data) = fs::read(&path) {
                let ok = match exact {
                    Some(len) if data.len() != len => true,
                    _ => verify_crc_trailer(&data),
                };
                if !ok {
                    problems.push(format!("{file} CRC mismatch"));
                }
            }
        }
        if problems.is_empty() {
            check(
                checks,
                CAT,
                "cluster.raft_integrity",
                CheckStatus::Pass,
                format!("Raft state verified ({entries} log entries)"),
                None,
            );
        } else {
            check(
                checks,
                CAT,
                "cluster.raft_integrity",
                CheckStatus::Fail,
                problems.join("; "),
                Some(
                    "restore this member from a healthy peer or from backup; do not start it with corrupted Raft state",
                ),
            );
        }
    }

    // Raft peer transport posture: warn when a running server allows plaintext peer RPCs.
    if raft_plaintext_opt_in_running() {
        check(
            checks,
            CAT,
            "cluster.raft_peer_transport",
            CheckStatus::Warn,
            "a running tachyk serve process uses --insecure-raft-plaintext; Raft peer RPCs are unencrypted and unauthenticated",
            Some(
                "configure --tls-cert, --tls-key, and --tls-client-ca and remove --insecure-raft-plaintext (or TACHYK_INSECURE_RAFT_PLAINTEXT)",
            ),
        );
    } else if raft_present {
        check(
            checks,
            CAT,
            "cluster.raft_peer_transport",
            CheckStatus::Pass,
            "no running tachyk serve process opts into plaintext Raft peer RPCs",
            None,
        );
    }
}

// ---------------------------------------------------------------------------
// Live API checks
// ---------------------------------------------------------------------------

/// Normalizes an `--api` value into a base URL.
pub fn normalize_api_url(api: &str) -> String {
    let trimmed = api.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    }
}

pub fn build_http_client(opts: &DoctorOptions) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(5));
    if let Some(ca) = &opts.tls_ca {
        let pem = fs::read(ca).map_err(|e| format!("read --tls-ca {}: {e}", ca.display()))?;
        let cert =
            reqwest::Certificate::from_pem(&pem).map_err(|e| format!("parse --tls-ca: {e}"))?;
        builder = builder.add_root_certificate(cert);
    }
    if let (Some(cert), Some(key)) = (&opts.tls_cert, &opts.tls_key) {
        let mut pem = fs::read(cert).map_err(|e| format!("read --tls-cert: {e}"))?;
        pem.push(b'\n');
        pem.extend(fs::read(key).map_err(|e| format!("read --tls-key: {e}"))?);
        let id =
            reqwest::Identity::from_pem(&pem).map_err(|e| format!("parse client identity: {e}"))?;
        builder = builder.identity(id);
    }
    builder
        .build()
        .map_err(|e| format!("build HTTP client: {e}"))
}

/// HTTP GET returning status and body.
pub async fn http_get(client: &reqwest::Client, url: &str) -> Result<(u16, String), String> {
    let resp = client.get(url).send().await.map_err(|e| {
        let mut msg = e.to_string();
        let mut src = std::error::Error::source(&e);
        while let Some(s) = src {
            msg.push_str(": ");
            msg.push_str(&s.to_string());
            src = s.source();
        }
        msg
    })?;
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    Ok((status, body))
}

async fn api_checks(
    checks: &mut Vec<Check>,
    opts: &DoctorOptions,
    api: &str,
) -> Option<reqwest::Client> {
    const CAT: &str = "api";
    let base = normalize_api_url(api);
    let client = match build_http_client(opts) {
        Ok(c) => c,
        Err(e) => {
            check(
                checks,
                CAT,
                "api.client",
                CheckStatus::Fail,
                e,
                Some("check --tls-ca, --tls-cert, and --tls-key paths"),
            );
            return None;
        }
    };
    let mut reachable = false;
    for path in ["/healthz", "/readyz", "/metrics"] {
        let id = format!("api{}", path.replace('/', "."));
        match http_get(&client, &format!("{base}{path}")).await {
            Ok((status, body)) if (200..300).contains(&status) => {
                reachable = true;
                let detail = if path == "/metrics" {
                    format!(
                        "{status}, {} metric lines",
                        body.lines().filter(|l| !l.starts_with('#')).count()
                    )
                } else {
                    format!(
                        "{status} {}",
                        body.trim().chars().take(40).collect::<String>()
                    )
                };
                check(
                    checks,
                    CAT,
                    &id,
                    CheckStatus::Pass,
                    format!("{path}: {detail}"),
                    None,
                );
            }
            Ok((status, _)) => {
                reachable = true;
                check(
                    checks,
                    CAT,
                    &id,
                    CheckStatus::Fail,
                    format!("{path} returned HTTP {status}"),
                    Some(
                        "inspect tachyk serve logs; 401/403 means the endpoint requires credentials or mTLS (--tls-cert/--tls-key)",
                    ),
                );
            }
            Err(e) => check(
                checks,
                CAT,
                &id,
                CheckStatus::Fail,
                format!("{path} unreachable: {e}"),
                Some(
                    "verify --api points at the Kubernetes HTTP shim (default port 6443), the server is running, and --tls-ca trusts its certificate",
                ),
            ),
        }
    }

    // Raft quorum through the metrics endpoint.
    if reachable {
        if let Ok((200, metrics)) = http_get(&client, &format!("{base}/metrics")).await {
            raft_quorum_from_metrics(checks, &metrics);
        }
        wireguard_peer_check(checks, &client, &base).await;
    }
    dns_check(checks, &base).await;
    Some(client)
}

fn metric_value(metrics: &str, name: &str) -> Option<f64> {
    metrics.lines().find_map(|l| {
        let rest = l.strip_prefix(name)?;
        if !(rest.starts_with(' ') || rest.starts_with('{')) {
            return None;
        }
        rest.rsplit(' ').next()?.parse().ok()
    })
}

fn raft_quorum_from_metrics(checks: &mut Vec<Check>, metrics: &str) {
    let leader = metric_value(metrics, "tachyk_raft_leader_id")
        .or_else(|| metric_value(metrics, "tachyk_raft_is_leader"));
    match leader {
        Some(v) if v > 0.0 => check(
            checks,
            "cluster",
            "cluster.raft_quorum",
            CheckStatus::Pass,
            format!("Raft leader elected (metric value {v})"),
            None,
        ),
        Some(_) => check(
            checks,
            "cluster",
            "cluster.raft_quorum",
            CheckStatus::Fail,
            "no Raft leader elected",
            Some("check peer connectivity on the Raft port and restore a majority of voters"),
        ),
        None => check(
            checks,
            "cluster",
            "cluster.raft_quorum",
            CheckStatus::Skip,
            "Raft quorum metrics not exported by this endpoint (use tachyk cluster status --addr for live Raft state)",
            None,
        ),
    }
}

async fn wireguard_peer_check(checks: &mut Vec<Check>, client: &reqwest::Client, base: &str) {
    const CAT: &str = "network";
    match http_get(client, &format!("{base}/tachyk/v1/wg-mesh/peers")).await {
        Ok((200, body)) => {
            let peers = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("peers").and_then(|p| p.as_array()).map(|a| a.len()))
                .unwrap_or(0);
            let local = local_wireguard_handshakes();
            match local {
                Some((total, fresh)) if total > 0 && fresh < total => check(
                    checks,
                    CAT,
                    "network.wireguard_peers",
                    CheckStatus::Warn,
                    format!(
                        "{peers} registered mesh peer(s); {fresh}/{total} local WireGuard peer(s) completed a handshake in the last 3 minutes"
                    ),
                    Some(
                        "check UDP 51820 reachability, peer endpoints, and clocks on peers without a recent handshake",
                    ),
                ),
                Some((total, fresh)) => check(
                    checks,
                    CAT,
                    "network.wireguard_peers",
                    CheckStatus::Pass,
                    format!(
                        "{peers} registered mesh peer(s); {fresh}/{total} local WireGuard peer(s) with a recent handshake"
                    ),
                    None,
                ),
                None => check(
                    checks,
                    CAT,
                    "network.wireguard_peers",
                    CheckStatus::Pass,
                    format!(
                        "{peers} registered mesh peer(s); local handshake state unavailable (no WireGuard interface or insufficient privileges)"
                    ),
                    None,
                ),
            }
        }
        Ok((404, _)) => check(
            checks,
            CAT,
            "network.wireguard_peers",
            CheckStatus::Skip,
            "WireGuard auto-mesh disabled on this control plane",
            None,
        ),
        Ok((status, _)) => check(
            checks,
            CAT,
            "network.wireguard_peers",
            CheckStatus::Warn,
            format!("WireGuard mesh peer registry returned HTTP {status}"),
            Some("the peer registry may require authentication; retry with --tls-cert/--tls-key"),
        ),
        Err(e) => check(
            checks,
            CAT,
            "network.wireguard_peers",
            CheckStatus::Warn,
            format!("WireGuard mesh peer registry unreachable: {e}"),
            Some("verify API reachability"),
        ),
    }
}

/// Counts local WireGuard peers and how many completed a handshake within 180 seconds.
///
/// Queries the kernel WireGuard generic netlink family (`WG_CMD_GET_DEVICE` dump).
/// Private and preshared keys returned by the kernel are never copied or reported.
/// Returns `None` when no WireGuard interface exists or the query is not permitted.
fn local_wireguard_handshakes() -> Option<(usize, usize)> {
    #[cfg(target_os = "linux")]
    {
        wireguard_netlink::handshake_summary()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
mod wireguard_netlink {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const NETLINK_GENERIC: libc::c_int = 16;
    const GENL_ID_CTRL: u16 = 0x10;
    const CTRL_CMD_GETFAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const WG_CMD_GET_DEVICE: u8 = 0;
    const WGDEVICE_A_IFNAME: u16 = 2;
    const WGDEVICE_A_PEERS: u16 = 8;
    const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
    const NLA_TYPE_MASK: u16 = 0x3fff;
    const RECENT_HANDSHAKE_SECS: i64 = 180;

    fn align4(n: usize) -> usize {
        (n + 3) & !3
    }

    fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = 4 + payload.len();
        let mut out = Vec::with_capacity(align4(len));
        out.extend_from_slice(&(len as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        out.resize(align4(len), 0);
        out
    }

    fn message(kind: u16, flags: u16, seq: u32, cmd: u8, attrs: &[u8]) -> Vec<u8> {
        let len = 16 + 4 + attrs.len();
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&(len as u32).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&flags.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.push(cmd);
        out.push(1);
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(attrs);
        out
    }

    fn parse_attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
        let mut out = Vec::new();
        while buf.len() >= 4 {
            let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
            let kind = u16::from_ne_bytes([buf[2], buf[3]]) & NLA_TYPE_MASK;
            if len < 4 || len > buf.len() {
                break;
            }
            out.push((kind, &buf[4..len]));
            let step = align4(len).min(buf.len());
            buf = &buf[step..];
        }
        out
    }

    struct Socket {
        fd: OwnedFd,
    }

    impl Socket {
        fn open() -> Option<Self> {
            // SAFETY: plain socket syscall.
            let raw = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    NETLINK_GENERIC,
                )
            };
            if raw < 0 {
                return None;
            }
            // SAFETY: raw is a fresh owned descriptor.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let timeout = libc::timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            // SAFETY: timeout is a valid timeval of the right size.
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const timeout).cast(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
            }
            Some(Self { fd })
        }

        fn send(&self, msg: &[u8]) -> bool {
            // SAFETY: msg is a valid buffer.
            let n = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
            n == msg.len() as isize
        }

        /// Receives netlink messages until NLMSG_DONE or an error.
        fn recv_all(&self) -> Option<Vec<(u16, Vec<u8>)>> {
            let mut out = Vec::new();
            let mut buf = vec![0u8; 1 << 16];
            loop {
                // SAFETY: buf is a valid writable buffer.
                let n = unsafe {
                    libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
                };
                if n <= 0 {
                    return None;
                }
                let mut data = &buf[..n as usize];
                while data.len() >= 16 {
                    let len = u32::from_ne_bytes(data[0..4].try_into().ok()?) as usize;
                    let kind = u16::from_ne_bytes([data[4], data[5]]);
                    if len < 16 || len > data.len() {
                        return None;
                    }
                    if kind == NLMSG_DONE {
                        return Some(out);
                    }
                    if kind == NLMSG_ERROR {
                        let code = i32::from_ne_bytes(data.get(16..20)?.try_into().ok()?);
                        if code != 0 {
                            return None;
                        }
                        data = &data[align4(len).min(data.len())..];
                        continue;
                    }
                    out.push((kind, data[16..len].to_vec()));
                    data = &data[align4(len).min(data.len())..];
                }
                if out.len() > 100_000 {
                    return Some(out);
                }
            }
        }
    }

    fn family_id(sock: &Socket) -> Option<u16> {
        let mut name = b"wireguard".to_vec();
        name.push(0);
        let msg = message(
            GENL_ID_CTRL,
            NLM_F_REQUEST,
            1,
            CTRL_CMD_GETFAMILY,
            &attr(CTRL_ATTR_FAMILY_NAME, &name),
        );
        if !sock.send(&msg) {
            return None;
        }
        // Single reply (no dump): read one datagram.
        let mut buf = vec![0u8; 8192];
        // SAFETY: buf is writable.
        let n = unsafe { libc::recv(sock.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 20 {
            return None;
        }
        let data = &buf[..n as usize];
        let kind = u16::from_ne_bytes([data[4], data[5]]);
        if kind == NLMSG_ERROR {
            return None;
        }
        let len = (u32::from_ne_bytes(data[0..4].try_into().ok()?) as usize).min(data.len());
        for (k, v) in parse_attrs(data.get(20..len)?) {
            if k == CTRL_ATTR_FAMILY_ID && v.len() >= 2 {
                return Some(u16::from_ne_bytes([v[0], v[1]]));
            }
        }
        None
    }

    pub fn handshake_summary() -> Option<(usize, usize)> {
        let sock = Socket::open()?;
        let family = family_id(&sock)?;
        let msg = message(
            family,
            NLM_F_REQUEST | NLM_F_DUMP,
            2,
            WG_CMD_GET_DEVICE,
            &[],
        );
        if !sock.send(&msg) {
            return None;
        }
        let replies = sock.recv_all()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut devices = 0usize;
        let mut total = 0usize;
        let mut fresh = 0usize;
        for (_, payload) in replies {
            if payload.len() < 4 {
                continue;
            }
            let attrs = parse_attrs(&payload[4..]);
            if !attrs.iter().any(|(k, _)| *k == WGDEVICE_A_IFNAME) {
                continue;
            }
            devices += 1;
            for (k, peers) in &attrs {
                if *k != WGDEVICE_A_PEERS {
                    continue;
                }
                for (_, peer) in parse_attrs(peers) {
                    total += 1;
                    let mut handshake = 0i64;
                    for (pk, pv) in parse_attrs(peer) {
                        if pk == WGPEER_A_LAST_HANDSHAKE_TIME && pv.len() >= 8 {
                            handshake = i64::from_ne_bytes(pv[..8].try_into().unwrap_or([0; 8]));
                        }
                    }
                    if handshake > 0 && now - handshake <= RECENT_HANDSHAKE_SECS {
                        fresh += 1;
                    }
                }
            }
        }
        if devices == 0 {
            return None;
        }
        Some((total, fresh))
    }
}

fn api_host(base: &str) -> Option<String> {
    let rest = base.split("://").nth(1)?;
    let host_port = rest.split('/').next()?;
    if let Some(stripped) = host_port.strip_prefix('[') {
        return stripped.split(']').next().map(str::to_string);
    }
    Some(
        host_port
            .rsplit_once(':')
            .map_or(host_port, |(h, _)| h)
            .to_string(),
    )
}

fn build_dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    q
}

async fn dns_query(server: SocketAddr, name: &str) -> Result<(u8, u16), String> {
    let bind: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| e.to_string())?;
    let id = 0x7a6b;
    sock.send_to(&build_dns_query(id, name), server)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if n < 12 || buf[0..2] != id.to_be_bytes() {
        return Err("invalid DNS response".to_string());
    }
    let rcode = buf[3] & 0x0f;
    let answers = u16::from_be_bytes([buf[6], buf[7]]);
    Ok((rcode, answers))
}

async fn dns_check(checks: &mut Vec<Check>, base: &str) {
    const CAT: &str = "network";
    const NAME: &str = "kubernetes.default.svc.cluster.local";
    let mut servers: Vec<SocketAddr> = Vec::new();
    if let Some(host) = api_host(base)
        && let Ok(addrs) = (host.as_str(), 53u16).to_socket_addrs()
    {
        servers.extend(addrs);
    }
    servers.push("127.0.0.1:53".parse().unwrap());
    servers.dedup();
    let mut failures = Vec::new();
    for server in servers {
        match dns_query(server, NAME).await {
            Ok((0, answers)) if answers > 0 => {
                check(
                    checks,
                    CAT,
                    "network.cluster_dns",
                    CheckStatus::Pass,
                    format!("{NAME} resolved via {server} ({answers} answer(s))"),
                    None,
                );
                return;
            }
            Ok((rcode, answers)) => {
                failures.push(format!("{server}: rcode={rcode} answers={answers}"))
            }
            Err(e) => failures.push(format!("{server}: {e}")),
        }
    }
    check(
        checks,
        CAT,
        "network.cluster_dns",
        CheckStatus::Warn,
        format!(
            "cluster DNS lookup for {NAME} failed ({})",
            failures.join("; ")
        ),
        Some(
            "ensure the internal DNS server (CoreDNS or the built-in tachyk DNS) listens on UDP 53 and that cluster.local is delegated to it",
        ),
    );
}

// ---------------------------------------------------------------------------
// Report assembly and rendering
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Pod MTU check
// ---------------------------------------------------------------------------

/// Reads the MTU of a host interface from sysfs.
fn iface_mtu(name: &str) -> Option<u16> {
    read_trim(&format!("/sys/class/net/{name}/mtu")).and_then(|v| v.parse().ok())
}

/// Extracts overlay settings relevant to the MTU check from agent command lines
/// (`/proc/<pid>/cmdline` contents) and the current process environment.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct MtuAgentConfig {
    mode: Option<String>,
    interface: Option<String>,
    pod_mtu: Option<u16>,
    overlay_mtu: Option<u16>,
    wg_auto_mesh: bool,
    node_ip: Option<String>,
}

fn parse_agent_args(args: &[String], cfg: &mut MtuAgentConfig) {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let (key, inline) = match a.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        let value = || inline.clone().or_else(|| args.get(i + 1).cloned());
        match key {
            "--overlay-mode" => cfg.mode = value(),
            "--overlay-interface" => cfg.interface = value(),
            "--pod-mtu" => cfg.pod_mtu = value().and_then(|v| v.trim().parse().ok()),
            "--overlay-mtu" => cfg.overlay_mtu = value().and_then(|v| v.trim().parse().ok()),
            "--node-ip" => cfg.node_ip = value(),
            "--wg-auto-mesh" => cfg.wg_auto_mesh = true,
            _ => {}
        }
        i += 1;
    }
}

fn detect_agent_mtu_config() -> MtuAgentConfig {
    let mut cfg = MtuAgentConfig::default();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str() else { continue };
            if !pid.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            let args: Vec<String> = raw
                .split(|b| *b == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect();
            let is_agent = args.iter().take(3).any(|a| a == "agent" || a == "join")
                && args
                    .first()
                    .is_some_and(|a| a.rsplit('/').next() == Some("tachyk"));
            if is_agent {
                parse_agent_args(&args[1..], &mut cfg);
                // Environment of the agent process (readable as root).
                if let Ok(env) = fs::read(entry.path().join("environ")) {
                    for kv in env.split(|b| *b == 0) {
                        let kv = String::from_utf8_lossy(kv);
                        if let Some((k, v)) = kv.split_once('=') {
                            apply_mtu_env(&mut cfg, k, v);
                        }
                    }
                }
                break;
            }
        }
    }
    for key in [
        "TACHYK_OVERLAY_MODE",
        "TACHYK_OVERLAY_INTERFACE",
        "TACHYK_POD_MTU",
        "TACHYK_OVERLAY_MTU",
        "TACHYK_WG_AUTO_MESH",
        "TACHYK_NODE_IP",
    ] {
        if let Ok(v) = std::env::var(key) {
            apply_mtu_env(&mut cfg, key, &v);
        }
    }
    cfg
}

fn apply_mtu_env(cfg: &mut MtuAgentConfig, key: &str, value: &str) {
    let v = value.trim();
    if v.is_empty() {
        return;
    }
    match key {
        "TACHYK_OVERLAY_MODE" if cfg.mode.is_none() => cfg.mode = Some(v.to_string()),
        "TACHYK_OVERLAY_INTERFACE" if cfg.interface.is_none() => {
            cfg.interface = Some(v.to_string())
        }
        "TACHYK_POD_MTU" if cfg.pod_mtu.is_none() => cfg.pod_mtu = v.parse().ok(),
        "TACHYK_OVERLAY_MTU" if cfg.overlay_mtu.is_none() => cfg.overlay_mtu = v.parse().ok(),
        "TACHYK_WG_AUTO_MESH"
            if matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on") =>
        {
            cfg.wg_auto_mesh = true
        }
        "TACHYK_NODE_IP" if cfg.node_ip.is_none() => cfg.node_ip = Some(v.to_string()),
        _ => {}
    }
}

/// Largest MTU among the pod bridge and the interfaces of running pods.
fn largest_live_pod_mtu() -> Option<u16> {
    let mut values: Vec<u16> = iface_mtu("tachyk-br0").into_iter().collect();
    if let Ok(entries) = fs::read_dir("/var/run/netns") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("tachyk-") {
                continue;
            }
            let Ok(out) = std::process::Command::new("ip")
                .args(["-n", &name, "-o", "link", "show", "dev", "eth0"])
                .output()
            else {
                continue;
            };
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let cols: Vec<&str> = text.split_whitespace().collect();
                for pair in cols.windows(2) {
                    if pair[0] == "mtu"
                        && let Ok(mtu) = pair[1].parse::<u16>()
                    {
                        values.push(mtu);
                    }
                }
            }
        }
    }
    values.into_iter().max()
}

/// Reads the addresses of the peers currently configured on the overlay device.
fn live_overlay_peers(mode: tachyk_net::mtu::MtuOverlayMode) -> Vec<std::net::IpAddr> {
    use tachyk_net::mtu::MtuOverlayMode;
    let (bin, args): (&str, &[&str]) = match mode {
        MtuOverlayMode::Vxlan => ("bridge", &["fdb", "show", "dev", "tachyk-vxlan0"]),
        MtuOverlayMode::Wireguard => ("wg", &["show", "tachyk-wg0", "endpoints"]),
        MtuOverlayMode::None => return Vec::new(),
    };
    let Ok(out) = std::process::Command::new(bin).args(args).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_overlay_peers(mode, &String::from_utf8_lossy(&out.stdout))
}

fn parse_overlay_peers(
    mode: tachyk_net::mtu::MtuOverlayMode,
    output: &str,
) -> Vec<std::net::IpAddr> {
    use tachyk_net::mtu::MtuOverlayMode;
    let mut peers = std::collections::BTreeSet::new();
    for line in output.lines() {
        if mode == MtuOverlayMode::Vxlan {
            let cols: Vec<&str> = line.split_whitespace().collect();
            for pair in cols.windows(2) {
                if pair[0] == "dst"
                    && let Ok(ip) = pair[1].parse()
                {
                    peers.insert(ip);
                }
            }
        } else if let Some(endpoint) = line.split_whitespace().nth(1)
            && let Ok(addr) = endpoint.parse::<std::net::SocketAddr>()
        {
            peers.insert(addr.ip());
        }
    }
    peers.into_iter().collect()
}

/// Warns when the pod or overlay MTU plus the encapsulation overhead exceeds
/// the MTU of the uplink that carries overlay traffic.
fn mtu_checks(checks: &mut Vec<Check>) {
    use tachyk_net::mtu::{MtuInputs, MtuOverlayMode, decide_mtu, detect_uplink_mtu};
    const CAT: &str = "network";
    const ID: &str = "network.pod_mtu";
    if !cfg!(target_os = "linux") {
        check(
            checks,
            CAT,
            ID,
            CheckStatus::Skip,
            "MTU checks require Linux",
            None,
        );
        return;
    }
    let cfg = detect_agent_mtu_config();
    let vxlan_dev = iface_mtu("tachyk-vxlan0");
    let wg_dev = iface_mtu("tachyk-wg0");
    let mode = match (vxlan_dev, wg_dev) {
        (Some(_), _) => MtuOverlayMode::Vxlan,
        (_, Some(_)) => MtuOverlayMode::Wireguard,
        _ => match cfg.mode.as_deref().map(|m| m.trim().to_ascii_lowercase()) {
            Some(m) if m == "vxlan" => MtuOverlayMode::Vxlan,
            Some(m) if m == "wireguard" || m == "wg" => MtuOverlayMode::Wireguard,
            _ if cfg.wg_auto_mesh => MtuOverlayMode::Wireguard,
            _ => MtuOverlayMode::None,
        },
    };
    if mode == MtuOverlayMode::None {
        check(
            checks,
            CAT,
            ID,
            CheckStatus::Skip,
            "built-in pod overlay is not enabled on this host",
            None,
        );
        return;
    }
    let node_ip: Option<std::net::IpAddr> = cfg.node_ip.as_deref().and_then(|v| v.parse().ok());
    let peers = live_overlay_peers(mode);
    let mut uplink = detect_uplink_mtu(cfg.interface.as_deref(), node_ip);
    let mut underlay_ipv6 = node_ip.is_some_and(|ip| ip.is_ipv6());
    if let Some((peer_uplink, ipv6)) =
        tachyk_net::mtu::detect_peer_uplink(cfg.interface.as_deref(), mode, &peers)
    {
        uplink = peer_uplink;
        underlay_ipv6 = ipv6;
    }
    let decision = decide_mtu(&MtuInputs {
        mode,
        underlay_ipv6,
        uplink_mtu: uplink.mtu,
        pod_mtu: cfg.pod_mtu,
        overlay_mtu: cfg.overlay_mtu,
    });
    // Prefer the MTU actually programmed on the live devices.
    let live_pod = largest_live_pod_mtu();
    let live_overlay = vxlan_dev.or(wg_dev);
    let pod_mtu = live_pod.unwrap_or(decision.pod_mtu);
    let overlay_mtu = live_overlay.unwrap_or(decision.overlay_mtu);
    let overhead = decision.overhead;
    let uplink_name = uplink.interface.as_deref().unwrap_or("unknown");
    let detail = format!(
        "{} overlay: pod MTU {}{}, overlay MTU {}{}, overhead {}, uplink {} MTU {}",
        mode.as_str(),
        pod_mtu,
        if live_pod.is_some() { " (live)" } else { "" },
        overlay_mtu,
        if live_overlay.is_some() {
            " (device)"
        } else {
            ""
        },
        overhead,
        uplink_name,
        uplink.mtu
    );
    let pod_excess = u32::from(pod_mtu) + u32::from(overhead) > u32::from(uplink.mtu);
    let overlay_excess = u32::from(overlay_mtu) + u32::from(overhead) > u32::from(uplink.mtu);
    if pod_excess || overlay_excess {
        check(
            checks,
            CAT,
            ID,
            CheckStatus::Warn,
            format!(
                "{detail}: MTU plus overhead exceeds the uplink MTU; large pod-to-pod packets across nodes may be dropped"
            ),
            Some(&format!(
                "set the pod and overlay MTU to at most {} (uplink MTU minus {} bytes overhead), or remove --pod-mtu/--overlay-mtu overrides and restart the agent",
                uplink.mtu.saturating_sub(overhead),
                overhead
            )),
        );
    } else {
        check(
            checks,
            CAT,
            ID,
            CheckStatus::Pass,
            format!("{detail}: fits the uplink"),
            None,
        );
    }
}

fn secret_memory_check(checks: &mut Vec<Check>) {
    let status = tachyk_wal::secret_memory::secret_memory_status();
    check(
        checks,
        "host",
        "host.secret_memory",
        if status.fallback {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        },
        status.detail,
        Some(
            "use Linux 5.14 or newer built with CONFIG_SECRETMEM=y, do not boot with secretmem.enable=0, allow memfd_secret in seccomp policies, and raise RLIMIT_MEMLOCK; to intentionally use the fallback, start with --secret-memory mmap",
        ),
    );
}

fn kernel_security_checks(checks: &mut Vec<Check>) {
    const CAT: &str = "kernel-security";
    let inv = tachyk_api::KernelSecurityInventory::probe();
    for feat in inv.checks {
        let status = match feat.status {
            tachyk_api::FeatureStatus::Enforced | tachyk_api::FeatureStatus::Available => {
                CheckStatus::Pass
            }
            tachyk_api::FeatureStatus::NotConfigured => CheckStatus::Warn,
            tachyk_api::FeatureStatus::Unsupported => CheckStatus::Skip,
        };
        check(
            checks,
            CAT,
            &format!("kernel.{}", feat.id),
            status,
            format!("{} (min kernel {})", feat.summary, feat.min_kernel),
            feat.remediation.as_deref(),
        );
    }
}

/// Runs all diagnostic checks and builds the report.
pub async fn run_checks(opts: &DoctorOptions) -> DoctorReport {
    let mut checks = Vec::new();
    let disk_probe = opts
        .data_dir
        .clone()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")));
    host_checks(&mut checks, &disk_probe);
    secret_memory_check(&mut checks);
    kernel_security_checks(&mut checks);
    mtu_checks(&mut checks);
    if let Some(dir) = &opts.data_dir {
        data_dir_checks(&mut checks, dir);
    }
    if let Some(api) = &opts.api {
        api_checks(&mut checks, opts, api).await;
    }
    failure_domain_check(&mut checks, opts).await;
    let mut summary = Summary::default();
    for c in &checks {
        match c.status {
            CheckStatus::Pass => summary.pass += 1,
            CheckStatus::Warn => summary.warn += 1,
            CheckStatus::Fail => summary.fail += 1,
            CheckStatus::Skip => summary.skip += 1,
        }
    }
    let healthy = summary.fail == 0 && (!opts.strict || summary.warn == 0);
    DoctorReport {
        schema_version: 1,
        tachyk_version: env!("CARGO_PKG_VERSION").to_string(),
        strict: opts.strict,
        healthy,
        summary,
        checks,
    }
}

/// Warns when Raft voters are concentrated in one failure domain.
async fn failure_domain_check(checks: &mut Vec<Check>, opts: &DoctorOptions) {
    use crate::failure_domain as fd;
    const CAT: &str = "cluster";
    const ID: &str = "cluster.failure_domains";
    let view = if let Some(addr) = &opts.addr {
        let tls = crate::sec_cli::ClientTlsOpts {
            ca: opts.tls_ca.clone(),
            cert: opts.tls_cert.clone(),
            key: opts.tls_key.clone(),
            server_name: opts
                .tls_server_name
                .clone()
                .unwrap_or_else(|| "localhost".to_string()),
        };
        match fd::collect_remote(addr, Some(&tls)).await {
            Ok(v) => v,
            Err(e) => {
                check(
                    checks,
                    CAT,
                    ID,
                    CheckStatus::Skip,
                    format!("cannot read Raft member metadata from {addr}: {e}"),
                    None,
                );
                return;
            }
        }
    } else if let Some(dir) = &opts.data_dir {
        match fd::collect_local(dir) {
            Ok(v) => v,
            Err(_) => return,
        }
    } else {
        return;
    };
    let voters = fd::voters_from_view(&view);
    if voters.is_empty() {
        if opts.addr.is_some() {
            check(
                checks,
                CAT,
                ID,
                CheckStatus::Skip,
                "server runs in single-node mode; failure-domain spread applies to Raft HA clusters",
                None,
            );
        }
        return;
    }
    let eval = fd::evaluate_spread(&voters);
    let (status, remediation) = match eval.state {
        fd::SpreadState::Spread | fd::SpreadState::NotApplicable => (CheckStatus::Pass, None),
        fd::SpreadState::AllInOneDomain | fd::SpreadState::DomainHoldsQuorum => {
            (CheckStatus::Warn, eval.suggestion.as_deref())
        }
        fd::SpreadState::Incomplete => (CheckStatus::Skip, eval.suggestion.as_deref()),
    };
    check(checks, CAT, ID, status, eval.message.clone(), remediation);
}

/// Renders the report as a text table.
pub fn render_text(report: &DoctorReport, color: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "tachyk doctor {} - host and cluster diagnostics\n\n",
        report.tachyk_version
    ));
    let width = report
        .checks
        .iter()
        .map(|c| c.id.len())
        .max()
        .unwrap_or(10)
        .max(5);
    out.push_str(&format!(
        "{:<6}  {:<width$}  {}\n",
        "STATUS", "CHECK", "DETAILS"
    ));
    for c in &report.checks {
        let label = c.status.label();
        let status = if color {
            format!("{}{:<6}\x1b[0m", c.status.color(), label)
        } else {
            format!("{label:<6}")
        };
        out.push_str(&format!("{status}  {:<width$}  {}\n", c.id, c.summary));
        if let Some(hint) = &c.remediation {
            out.push_str(&format!("{:<6}  {:<width$}  hint: {hint}\n", "", ""));
        }
    }
    out.push_str(&format!(
        "\nSummary: {} pass, {} warn, {} fail, {} skip{}\n",
        report.summary.pass,
        report.summary.warn,
        report.summary.fail,
        report.summary.skip,
        if report.strict { " (strict mode)" } else { "" }
    ));
    out
}

/// Entry point for `tachyk doctor`.
pub async fn run_doctor(opts: DoctorOptions) -> Result<(), Box<dyn std::error::Error>> {
    if opts.format != "text" && opts.format != "json" {
        return Err(format!(
            "unsupported --format '{}' (expected 'text' or 'json')",
            opts.format
        )
        .into());
    }
    let report = run_checks(&opts).await;
    if opts.format == "json" {
        let value = serde_json::to_value(&report)?;
        println!(
            "{}",
            redact_json_to_string(&value, RedactionOptions::default())
        );
    } else {
        let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        print!("{}", render_text(&report, color));
    }
    if !report.healthy {
        std::process::exit(if report.summary.fail > 0 { 1 } else { 2 });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_versions() {
        assert_eq!(parse_kernel_version("6.12.115+"), Some((6, 12)));
        assert_eq!(parse_kernel_version("5.4.0-generic"), Some((5, 4)));
    }

    #[test]
    fn normalizes_api_urls() {
        assert_eq!(
            normalize_api_url("127.0.0.1:6443"),
            "https://127.0.0.1:6443"
        );
        assert_eq!(
            normalize_api_url("http://localhost:6443/"),
            "http://localhost:6443"
        );
        assert_eq!(
            api_host("https://10.0.0.1:6443").as_deref(),
            Some("10.0.0.1")
        );
    }

    #[test]
    fn detects_raft_log_corruption() {
        let payload = b"hello";
        let mut log = Vec::new();
        log.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        log.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
        log.extend_from_slice(payload);
        assert_eq!(verify_raft_log(&log), (1, 0, false));
        log[8] ^= 0xff;
        assert!(verify_raft_log(&log).2);
    }

    #[test]
    fn parses_generated_certificate_metadata() {
        let issued = tachyk_security::issue_pod_certificate_pem(
            "test",
            "default",
            "pod",
            "sa",
            10 * 86_400,
            &Default::default(),
        )
        .expect("issue cert");
        let info = parse_certificate_pem("pod.crt", &issued.cert_chain_pem).expect("parse");
        assert!(
            info.subject.contains("CN=default/pod"),
            "parsed subject must contain the certificate common name"
        );
        assert!(
            (8..=10).contains(&info.days_remaining),
            "parsed certificate validity must be between 8 and 10 days"
        );
    }
}

#[cfg(test)]
mod mtu_doctor_tests {
    use super::*;
    use tachyk_net::mtu::MtuOverlayMode;

    #[test]
    fn reads_overlay_peer_addresses() {
        let vx = "00:00:00:00:00:00 dst 10.0.0.2 self permanent\n\
                  02:00:00:00:00:01 dst 10.0.0.2 self permanent\n\
                  02:00:00:00:00:02 dst 10.0.0.3 self permanent\n";
        assert_eq!(
            parse_overlay_peers(MtuOverlayMode::Vxlan, vx),
            vec![
                "10.0.0.2".parse::<std::net::IpAddr>().unwrap(),
                "10.0.0.3".parse::<std::net::IpAddr>().unwrap()
            ]
        );
        let wg = "key1\t192.0.2.1:51820\nkey2\t(none)\nkey3\t[2001:db8::1]:51820\n";
        assert_eq!(
            parse_overlay_peers(MtuOverlayMode::Wireguard, wg),
            vec![
                "192.0.2.1".parse::<std::net::IpAddr>().unwrap(),
                "2001:db8::1".parse::<std::net::IpAddr>().unwrap()
            ]
        );
        let mut cfg = MtuAgentConfig::default();
        let args: Vec<String> = ["join", "--overlay-mode=vxlan", "--pod-mtu", "1380"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        parse_agent_args(&args, &mut cfg);
        assert_eq!(cfg.mode.as_deref(), Some("vxlan"));
        assert_eq!(cfg.pod_mtu, Some(1380));
    }
}

#[cfg(target_os = "linux")]
fn has_plaintext_raft_flag(args: &[String]) -> bool {
    args.iter()
        .any(|a| a == "--insecure-raft-plaintext" || a == "--insecure-raft-plaintext=true")
}

/// Returns true when a local `tachyk serve` process was started with `--insecure-raft-plaintext`.
#[cfg(target_os = "linux")]
fn raft_plaintext_opt_in_running() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let args: Vec<String> = cmdline
            .split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let is_tachyk = args
            .first()
            .and_then(|a| std::path::Path::new(a).file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "tachyk");
        if is_tachyk && args.iter().any(|a| a == "serve") {
            if has_plaintext_raft_flag(&args) {
                return true;
            }
            let explicit_flag = args
                .iter()
                .any(|a| a.starts_with("--insecure-raft-plaintext="));
            if !explicit_flag
                && fs::read(entry.path().join("environ"))
                    .is_ok_and(|env| crate::doctor_security::raft_plaintext_env(&env))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn raft_plaintext_opt_in_running() -> bool {
    false
}
