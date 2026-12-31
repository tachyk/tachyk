//! `tachyk doctor --security`: evaluates a running tachyk cluster against secure-default rules
//! and outputs a structured report with severities (`critical`, `high`, `medium`, `low`, `info`).

use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

/// Finding severity for `tachyk doctor --security`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
#[allow(dead_code)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

/// Outcome status of a single security check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityStatus {
    Pass,
    Warn,
    Fail,
}

/// Single security diagnostic finding.
#[derive(Debug, Clone, Serialize)]
pub struct SecurityFinding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub status: SecurityStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Summary counts for `tachyk doctor --security`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SecuritySummary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub critical_failures: usize,
    pub high_failures: usize,
}

/// Complete report emitted by `tachyk doctor --security`.
#[derive(Debug, Clone, Serialize)]
pub struct SecurityReport {
    pub schema_version: u32,
    pub tachyk_version: String,
    pub healthy: bool,
    pub summary: SecuritySummary,
    pub findings: Vec<SecurityFinding>,
}

/// Input context for evaluating secure-default rules (collected from live host or injected in tests).
#[derive(Debug, Clone, Default)]
pub struct SecurityContext {
    /// Arguments of the running `tachyk serve` process, if detected.
    pub serve_args: Option<Vec<String>>,
    /// Configured or probed Kubernetes API URL (e.g. `https://127.0.0.1:6443`).
    pub api_url: Option<String>,
    /// Data directory to inspect for audit log, certificates, and encryption key material.
    pub data_dir: Option<PathBuf>,
    /// Explicit TLS cert path if provided via CLI.
    pub tls_cert: Option<PathBuf>,
}

impl SecurityContext {
    /// Discovers a running `tachyk serve` process from `/proc` on Linux.
    pub fn discover(
        data_dir: Option<PathBuf>,
        api_url: Option<String>,
        tls_cert: Option<PathBuf>,
    ) -> Self {
        Self {
            serve_args: detect_serve_cmdline(),
            api_url,
            data_dir,
            tls_cert,
        }
    }
}

fn detect_serve_cmdline() -> Option<Vec<String>> {
    #[cfg(target_os = "linux")]
    {
        let entries = fs::read_dir("/proc").ok()?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if !s.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let cmdline_path = entry.path().join("cmdline");
            let Ok(raw) = fs::read(cmdline_path) else {
                continue;
            };
            let args: Vec<String> = raw
                .split(|&b| b == 0)
                .filter(|p| !p.is_empty())
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect();
            if args.len() >= 2 && args[0].ends_with("tachyk") && args.iter().any(|a| a == "serve") {
                let mut args = args;
                if !has_flag(&args, "--insecure-raft-plaintext")
                    && fs::read(entry.path().join("environ"))
                        .is_ok_and(|env| raft_plaintext_env(&env))
                {
                    args.push("--insecure-raft-plaintext".to_string());
                }
                if fs::read(entry.path().join("environ")).is_ok_and(|env| {
                    env.split(|&b| b == 0).any(|kv| {
                        kv.strip_prefix(b"TACHYK_K8S_TOKENS=")
                            .is_some_and(|v| !v.iter().all(u8::is_ascii_whitespace))
                    })
                }) {
                    // Marker so checks see static tokens configured through the environment.
                    args.push("--k8s-tokens-env".to_string());
                }
                return Some(args);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Returns true only when the process environment enables plaintext Raft peer RPCs.
#[cfg(target_os = "linux")]
pub(crate) fn raft_plaintext_env(env: &[u8]) -> bool {
    env.split(|&b| b == 0)
        .any(|item| item == b"TACHYK_INSECURE_RAFT_PLAINTEXT=true")
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter()
        .any(|a| a == flag || a.starts_with(&format!("{flag}=")))
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let prefix = format!("{flag}=");
    for (i, a) in args.iter().enumerate() {
        if let Some(v) = a.strip_prefix(&prefix) {
            return Some(v);
        }
        if a == flag
            && let Some(next) = args.get(i + 1)
            && !next.starts_with("--")
        {
            return Some(next.as_str());
        }
    }
    None
}

/// Evaluates all tachyk secure-default rules against `ctx`.
pub fn evaluate(ctx: &SecurityContext) -> SecurityReport {
    let mut findings = Vec::new();
    let args = ctx.serve_args.as_deref().unwrap_or(&[]);
    let have_proc = ctx.serve_args.is_some();

    // 1. Insecure flags check
    let mut bad_flags = Vec::new();
    for flag in [
        "--insecure-cleartext-http",
        "--no-audit-log",
        "--allow-plaintext-raft",
        "--insecure-raft-plaintext",
        "--insecure-skip-verify",
        "--insecure-plaintext-secrets",
    ] {
        if flag == "--insecure-raft-plaintext" && flag_value(args, flag) == Some("false") {
            continue;
        }
        if has_flag(args, flag) {
            bad_flags.push(flag);
        }
    }
    if has_flag(args, "--k8s-trust-proxy-headers") && !has_flag(args, "--tls-client-ca") {
        bad_flags.push("--k8s-trust-proxy-headers (without --tls-client-ca)");
    }
    if bad_flags.is_empty() {
        findings.push(SecurityFinding {
            id: "sec.insecure-flags".to_string(),
            title: "No insecure override flags enabled".to_string(),
            severity: Severity::Critical,
            status: SecurityStatus::Pass,
            detail: if have_proc {
                "Running tachyk serve process has no insecure override flags.".to_string()
            } else {
                "No local tachyk serve process detected with insecure flags.".to_string()
            },
            remediation: None,
        });
    } else {
        findings.push(SecurityFinding {
            id: "sec.insecure-flags".to_string(),
            title: "Insecure override flags detected".to_string(),
            severity: Severity::Critical,
            status: SecurityStatus::Fail,
            detail: format!("Detected insecure flag(s): {}", bad_flags.join(", ")),
            remediation: Some(
                "Remove insecure override flags and configure TLS, RBAC, and audit logging."
                    .to_string(),
            ),
        });
    }

    // 2. Cleartext listeners & 3. --k8s-http without TLS
    let api_cleartext = ctx
        .api_url
        .as_deref()
        .is_some_and(|u| u.trim().to_ascii_lowercase().starts_with("http://"));
    let k8s_http_enabled = has_flag(args, "--k8s-http");
    let has_tls = has_flag(args, "--tls-cert") && has_flag(args, "--tls-key");
    let has_auth = has_flag(args, "--rbac")
        || has_flag(args, "--oidc-issuer-url")
        || has_flag(args, "--k8s-token")
        || has_flag(args, "--k8s-token-file")
        || has_flag(args, "--k8s-tokens-env");

    if api_cleartext || (k8s_http_enabled && (!has_tls || !has_auth)) {
        findings.push(SecurityFinding {
            id: "sec.k8s-http-tls".to_string(),
            title: "Kubernetes HTTP listener TLS and authentication".to_string(),
            severity: Severity::Critical,
            status: SecurityStatus::Fail,
            detail: "Kubernetes HTTP listener is exposed over cleartext http:// or without TLS and authentication.".to_string(),
            remediation: Some("Configure --tls-cert, --tls-key, --tls-client-ca, and --rbac (or OIDC) and remove --insecure-cleartext-http.".to_string()),
        });
    } else {
        findings.push(SecurityFinding {
            id: "sec.k8s-http-tls".to_string(),
            title: "Kubernetes HTTP listener TLS and authentication".to_string(),
            severity: Severity::Critical,
            status: SecurityStatus::Pass,
            detail: "No cleartext or unauthenticated --k8s-http listener detected.".to_string(),
            remediation: None,
        });
    }

    // 4. Pod Security Admission default level
    let psa_level = flag_value(args, "--pod-security-default-level").unwrap_or("restricted");
    if psa_level.eq_ignore_ascii_case("restricted") {
        findings.push(SecurityFinding {
            id: "sec.psa-level".to_string(),
            title: "Cluster-wide Pod Security Admission default level".to_string(),
            severity: Severity::High,
            status: SecurityStatus::Pass,
            detail: "Cluster-wide Pod Security Admission defaults to 'restricted'.".to_string(),
            remediation: None,
        });
    } else {
        findings.push(SecurityFinding {
            id: "sec.psa-level".to_string(),
            title: "Cluster-wide Pod Security Admission default level".to_string(),
            severity: Severity::High,
            status: SecurityStatus::Fail,
            detail: format!(
                "--pod-security-default-level is set to '{psa_level}' instead of 'restricted'."
            ),
            remediation: Some(
                "Set --pod-security-default-level=restricted and exempt only system namespaces."
                    .to_string(),
            ),
        });
    }

    // 5. Audit log enabled and 0600 permissions
    let audit_disabled = has_flag(args, "--no-audit-log")
        || flag_value(args, "--audit-policy-level")
            .is_some_and(|l| l.eq_ignore_ascii_case("none") || l.eq_ignore_ascii_case("off"));
    let audit_path = flag_value(args, "--audit-log")
        .map(PathBuf::from)
        .or_else(|| ctx.data_dir.as_ref().map(|d| d.join("audit.jsonl")));

    if audit_disabled {
        findings.push(SecurityFinding {
            id: "sec.audit-log".to_string(),
            title: "Security audit logging enabled".to_string(),
            severity: Severity::High,
            status: SecurityStatus::Fail,
            detail:
                "Security audit logging is explicitly disabled (--no-audit-log or policy=none)."
                    .to_string(),
            remediation: Some(
                "Remove --no-audit-log and keep --audit-policy-level=metadata or higher."
                    .to_string(),
            ),
        });
    } else if let Some(ref p) = audit_path
        && p.exists()
        && is_world_or_group_readable(p)
    {
        findings.push(SecurityFinding {
            id: "sec.audit-log".to_string(),
            title: "Security audit log file permissions".to_string(),
            severity: Severity::Medium,
            status: SecurityStatus::Warn,
            detail: format!("Audit log {} is readable by group/others.", p.display()),
            remediation: Some(format!("Run chmod 0600 {}", p.display())),
        });
    } else {
        findings.push(SecurityFinding {
            id: "sec.audit-log".to_string(),
            title: "Security audit logging enabled".to_string(),
            severity: Severity::High,
            status: SecurityStatus::Pass,
            detail: "Security audit logging is enabled by default.".to_string(),
            remediation: None,
        });
    }

    // 6. Secrets encryption at rest
    let has_enc_flag = has_flag(args, "--encryption-provider-config")
        || has_flag(args, "--secrets-encryption-key-file");
    let has_data_dir_key = ctx.data_dir.as_ref().is_some_and(|d| {
        d.join("secrets.key").exists()
            || d.join("secrets-encryption.key").exists()
            || d.join("encryption-config.yaml").exists()
    });
    if have_proc && !has_enc_flag && !has_data_dir_key {
        findings.push(SecurityFinding {
            id: "sec.secrets-encryption".to_string(),
            title: "Secrets encryption at rest".to_string(),
            severity: Severity::High,
            status: SecurityStatus::Fail,
            detail: "No secrets encryption provider config or KEK file detected for running tachyk serve.".to_string(),
            remediation: Some("Configure --secrets-encryption-key-file or --encryption-provider-config (or KMS v2 provider).".to_string()),
        });
    } else {
        findings.push(SecurityFinding {
            id: "sec.secrets-encryption".to_string(),
            title: "Secrets encryption at rest".to_string(),
            severity: Severity::High,
            status: SecurityStatus::Pass,
            detail: "Secrets encryption configuration verified (or no unencrypted local serve process detected).".to_string(),
            remediation: None,
        });
    }

    // 7. Raft transport mTLS
    let raft_enabled = has_flag(args, "--raft-addr");
    let raft_plaintext = has_flag(args, "--allow-plaintext-raft")
        || (has_flag(args, "--insecure-raft-plaintext")
            && flag_value(args, "--insecure-raft-plaintext") != Some("false")
            && !has_flag(args, "--tls-client-ca"))
        || (raft_enabled && !has_flag(args, "--raft-mtls") && !has_flag(args, "--tls-client-ca"));
    if raft_plaintext {
        findings.push(SecurityFinding {
            id: "sec.raft-mtls".to_string(),
            title: "Raft peer transport mTLS".to_string(),
            severity: Severity::Critical,
            status: SecurityStatus::Fail,
            detail: "Raft peer listener is configured without mTLS.".to_string(),
            remediation: Some(
                "Enable --raft-mtls with --tls-cert, --tls-key, and --tls-client-ca.".to_string(),
            ),
        });
    } else {
        findings.push(SecurityFinding {
            id: "sec.raft-mtls".to_string(),
            title: "Raft peer transport mTLS".to_string(),
            severity: Severity::Critical,
            status: SecurityStatus::Pass,
            detail: "Raft peer transport mTLS posture verified.".to_string(),
            remediation: None,
        });
    }

    // 8. Privileged Cells check
    let cell_insecure =
        has_flag(args, "--allow-privileged-cells") || has_flag(args, "--cell-no-mtls");
    if cell_insecure {
        findings.push(SecurityFinding {
            id: "sec.privileged-cells".to_string(),
            title: "Cell multi-tenant isolation".to_string(),
            severity: Severity::Critical,
            status: SecurityStatus::Fail,
            detail: "Cell isolation weakened via --allow-privileged-cells or --cell-no-mtls.".to_string(),
            remediation: Some("Remove insecure Cell flags so mirrored pods enforce Pod Security restricted and mTLS.".to_string()),
        });
    } else {
        findings.push(SecurityFinding {
            id: "sec.privileged-cells".to_string(),
            title: "Cell multi-tenant isolation".to_string(),
            severity: Severity::Critical,
            status: SecurityStatus::Pass,
            detail: "Cells enforce Pod Security restricted and mTLS + RBAC by default.".to_string(),
            remediation: None,
        });
    }

    // 9. Certificate & private key hygiene in data-dir / tls-cert
    let cert_finding = check_certs_and_keys(ctx.data_dir.as_deref(), ctx.tls_cert.as_deref());
    findings.push(cert_finding);

    let mut summary = SecuritySummary::default();
    for f in &findings {
        match f.status {
            SecurityStatus::Pass => summary.pass += 1,
            SecurityStatus::Warn => summary.warn += 1,
            SecurityStatus::Fail => {
                summary.fail += 1;
                if f.severity == Severity::Critical {
                    summary.critical_failures += 1;
                } else if f.severity == Severity::High {
                    summary.high_failures += 1;
                }
            }
        }
    }

    SecurityReport {
        schema_version: 1,
        tachyk_version: env!("CARGO_PKG_VERSION").to_string(),
        healthy: summary.fail == 0,
        summary,
        findings,
    }
}

fn is_world_or_group_readable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o077) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn check_certs_and_keys(data_dir: Option<&Path>, tls_cert: Option<&Path>) -> SecurityFinding {
    let mut bad_keys = Vec::new();
    let mut missing_cert = false;

    if let Some(cert) = tls_cert
        && !cert.exists()
    {
        missing_cert = true;
    }
    if let Some(dir) = data_dir
        && let Ok(entries) = fs::read_dir(dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|e| e == "key") && is_world_or_group_readable(&p) {
                bad_keys.push(p.display().to_string());
            }
        }
    }

    if missing_cert {
        SecurityFinding {
            id: "sec.certs-and-keys".to_string(),
            title: "TLS certificate and private key hygiene".to_string(),
            severity: Severity::High,
            status: SecurityStatus::Fail,
            detail: "Configured --tls-cert file does not exist.".to_string(),
            remediation: Some("Issue valid short-lived certificates with 'tachyk cert init' and enable auto-rotation.".to_string()),
        }
    } else if !bad_keys.is_empty() {
        SecurityFinding {
            id: "sec.certs-and-keys".to_string(),
            title: "TLS certificate and private key hygiene".to_string(),
            severity: Severity::High,
            status: SecurityStatus::Fail,
            detail: format!(
                "Private key(s) have overly permissive mode: {}",
                bad_keys.join(", ")
            ),
            remediation: Some(
                "Restrict private key files to mode 0600 (chmod 0600 *.key).".to_string(),
            ),
        }
    } else {
        SecurityFinding {
            id: "sec.certs-and-keys".to_string(),
            title: "TLS certificate and private key hygiene".to_string(),
            severity: Severity::High,
            status: SecurityStatus::Pass,
            detail: "TLS certificate and private key permissions are clean.".to_string(),
            remediation: None,
        }
    }
}

/// Renders a `SecurityReport` as human-readable text or JSON and returns process exit code.
pub fn run(
    ctx: &SecurityContext,
    format: &str,
    strict: bool,
) -> Result<i32, Box<dyn std::error::Error>> {
    let report = evaluate(ctx);
    match format.trim().to_ascii_lowercase().as_str() {
        "json" => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        _ => {
            println!(
                "tachyk doctor --security (v{}): {} pass, {} warn, {} fail ({} critical, {} high)",
                report.tachyk_version,
                report.summary.pass,
                report.summary.warn,
                report.summary.fail,
                report.summary.critical_failures,
                report.summary.high_failures,
            );
            for f in &report.findings {
                let status_str = match f.status {
                    SecurityStatus::Pass => "PASS",
                    SecurityStatus::Warn => "WARN",
                    SecurityStatus::Fail => "FAIL",
                };
                println!(
                    "[{status_str}] [{}] {} — {}",
                    f.severity.label(),
                    f.id,
                    f.detail
                );
                if let Some(rem) = &f.remediation {
                    println!("       remediation: {rem}");
                }
            }
        }
    }
    let failed = report.summary.fail > 0 || (strict && report.summary.warn > 0);
    Ok(if failed { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn compliant_serve_process_passes_all_security_checks() {
        let dir = TempDir::new().unwrap();
        let ctx = SecurityContext {
            serve_args: Some(vec![
                "tachyk".into(),
                "serve".into(),
                "--k8s-http".into(),
                "127.0.0.1:6443".into(),
                "--tls-cert".into(),
                "/etc/tachyk/server.crt".into(),
                "--tls-key".into(),
                "/etc/tachyk/server.key".into(),
                "--tls-client-ca".into(),
                "/etc/tachyk/ca.crt".into(),
                "--rbac".into(),
                "--raft-addr".into(),
                "10.0.0.1:7400".into(),
                "--raft-mtls".into(),
                "--secrets-encryption-key-file".into(),
                "/etc/tachyk/secrets.key".into(),
                "--pod-security-default-level".into(),
                "restricted".into(),
            ]),
            api_url: Some("https://127.0.0.1:6443".into()),
            data_dir: Some(dir.path().to_path_buf()),
            tls_cert: None,
        };
        let report = evaluate(&ctx);
        assert!(
            report.healthy,
            "expected healthy report, got: {:?}",
            report.findings
        );
        assert_eq!(report.summary.fail, 0);
    }

    #[test]
    fn insecure_cluster_flags_critical_and_high_failures() {
        let ctx = SecurityContext {
            serve_args: Some(vec![
                "tachyk".into(),
                "serve".into(),
                "--k8s-http".into(),
                "0.0.0.0:6443".into(),
                "--insecure-cleartext-http".into(),
                "--no-audit-log".into(),
                "--pod-security-default-level".into(),
                "privileged".into(),
                "--raft-addr".into(),
                "0.0.0.0:7400".into(),
                "--allow-plaintext-raft".into(),
            ]),
            api_url: Some("http://127.0.0.1:6443".into()),
            data_dir: None,
            tls_cert: None,
        };
        let report = evaluate(&ctx);
        assert!(!report.healthy);
        assert!(report.summary.critical_failures >= 3);
        assert!(report.summary.high_failures >= 3);
        let ids: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.status == SecurityStatus::Fail)
            .map(|f| f.id.as_str())
            .collect();
        assert!(ids.contains(&"sec.insecure-flags"));
        assert!(ids.contains(&"sec.k8s-http-tls"));
        assert!(ids.contains(&"sec.psa-level"));
        assert!(ids.contains(&"sec.audit-log"));
        assert!(ids.contains(&"sec.secrets-encryption"));
        assert!(ids.contains(&"sec.raft-mtls"));
    }
}
