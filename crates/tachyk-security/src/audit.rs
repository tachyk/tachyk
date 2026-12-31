use crossbeam_channel::{Sender, TrySendError, bounded};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default maximum audit log file size before rotation (100 MiB).
pub const DEFAULT_AUDIT_MAX_SIZE_MB: u64 = 100;
/// Default maximum number of rotated audit log backup files to retain.
pub const DEFAULT_AUDIT_MAX_BACKUPS: usize = 10;
/// Default maximum age in days for rotated audit log backup files.
pub const DEFAULT_AUDIT_MAX_AGE_DAYS: u64 = 30;

/// Audit policy verbosity level controlling which events are persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditPolicyLevel {
    /// Disable recording audit events.
    None,
    /// Record request metadata (timestamp, subject, verb, resource, decision) without payloads.
    #[default]
    Metadata,
    /// Record request metadata and request attributes (still redacting Secret payloads).
    Request,
    /// Record request and response metadata (still redacting Secret payloads).
    RequestResponse,
}

impl AuditPolicyLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Metadata => "metadata",
            Self::Request => "request",
            Self::RequestResponse => "request-response",
        }
    }

    /// Returns true if an event for `verb` on `resource` should be recorded under this policy.
    pub fn should_record(self, verb: &str, resource: &str) -> bool {
        if self == Self::None {
            return false;
        }
        // Skip noisy unauthenticated liveness/readiness/metrics scrape reads at Metadata level.
        if self == Self::Metadata
            && matches!(verb, "get" | "GET" | "read")
            && matches!(
                resource,
                "/healthz" | "/readyz" | "/livez" | "/metrics" | "healthz" | "readyz" | "livez"
            )
        {
            return false;
        }
        true
    }
}

impl FromStr for AuditPolicyLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Ok(Self::None),
            "metadata" => Ok(Self::Metadata),
            "request" => Ok(Self::Request),
            "request-response" | "requestresponse" => Ok(Self::RequestResponse),
            other => Err(format!(
                "invalid audit policy level '{other}' (expected none, metadata, request, or request-response)"
            )),
        }
    }
}

/// Configuration for the built-in JSONL security audit logger, including rotation and retention.
#[derive(Debug, Clone)]
pub struct AuditLogConfig {
    pub path: PathBuf,
    /// Maximum size of the active log file in bytes before rotating (0 disables size rotation).
    pub max_size_bytes: u64,
    /// Maximum number of rotated backup files (`<path>.1` .. `<path>.N`) to retain.
    pub max_backups: usize,
    /// Maximum age of rotated backup files in days (0 disables age pruning).
    pub max_age_days: u64,
    /// Audit policy level controlling recorded events.
    pub policy_level: AuditPolicyLevel,
}

impl AuditLogConfig {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_size_bytes: DEFAULT_AUDIT_MAX_SIZE_MB * 1024 * 1024,
            max_backups: DEFAULT_AUDIT_MAX_BACKUPS,
            max_age_days: DEFAULT_AUDIT_MAX_AGE_DAYS,
            policy_level: AuditPolicyLevel::Metadata,
        }
    }

    pub fn with_max_size_mb(mut self, mb: u64) -> Self {
        self.max_size_bytes = mb.saturating_mul(1024 * 1024);
        self
    }

    pub fn with_max_backups(mut self, backups: usize) -> Self {
        self.max_backups = backups;
        self
    }

    pub fn with_max_age_days(mut self, days: u64) -> Self {
        self.max_age_days = days;
        self
    }

    pub fn with_policy_level(mut self, level: AuditPolicyLevel) -> Self {
        self.policy_level = level;
        self
    }
}

struct AuditEntry {
    ts_ms: u64,
    subject: String,
    verb: &'static str,
    resource: String,
    allowed: bool,
    level: &'static str,
}

enum AuditMsg {
    Entry(AuditEntry),
    Flush(Sender<()>),
}

/// Non-blocking JSONL audit logger backed by a bounded channel + background writer thread
/// with automatic size-based rotation, backup retention, and `0600` file permissions.
pub struct AuditLogger {
    tx: Option<Sender<AuditMsg>>,
    worker: Option<JoinHandle<()>>,
    policy_level: AuditPolicyLevel,
    path: PathBuf,
}

impl AuditLogger {
    pub fn open(path: &Path) -> std::io::Result<Arc<Self>> {
        Self::open_with_config(AuditLogConfig::new(path))
    }

    pub fn open_with_config(cfg: AuditLogConfig) -> std::io::Result<Arc<Self>> {
        if let Some(parent) = cfg.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = open_audit_file(&cfg.path)?;
        let initial_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let policy_level = cfg.policy_level;
        let path_copy = cfg.path.clone();

        let (tx, rx) = bounded::<AuditMsg>(16_384);
        let worker = thread::Builder::new()
            .name("tachyk-audit".to_string())
            .spawn(move || {
                let mut writer = Some(BufWriter::with_capacity(64 * 1024, file));
                let mut current_bytes = initial_len;
                while let Ok(msg) = rx.recv() {
                    match msg {
                        AuditMsg::Entry(ev) => {
                            let decision = if ev.allowed { "allow" } else { "deny" };
                            let line = format!(
                                r#"{{"ts_ms":{},"level":"{}","subject":"{}","verb":"{}","resource":"{}","decision":"{}"}}"#,
                                ev.ts_ms,
                                ev.level,
                                escape_json(&ev.subject),
                                ev.verb,
                                escape_json(&ev.resource),
                                decision
                            );
                            if cfg.max_size_bytes > 0
                                && current_bytes > 0
                                && current_bytes.saturating_add(line.len() as u64 + 1)
                                    > cfg.max_size_bytes
                            {
                                if let Some(mut w) = writer.take() {
                                    let _ = w.flush();
                                }
                                rotate_audit_files(&cfg.path, cfg.max_backups, cfg.max_age_days);
                                match open_audit_file(&cfg.path) {
                                    Ok(fresh) => {
                                        writer = Some(BufWriter::with_capacity(64 * 1024, fresh));
                                        current_bytes = 0;
                                    }
                                    Err(_) => break,
                                }
                            }
                            if let Some(w) = writer.as_mut() {
                                if writeln!(w, "{line}").is_ok() {
                                    current_bytes =
                                        current_bytes.saturating_add(line.len() as u64 + 1);
                                }
                                if rx.is_empty() {
                                    let _ = w.flush();
                                }
                            }
                        }
                        AuditMsg::Flush(ack) => {
                            if let Some(w) = writer.as_mut() {
                                let _ = w.flush();
                            }
                            let _ = ack.send(());
                        }
                    }
                }
                if let Some(w) = writer.as_mut() { let _ = w.flush(); }
            })?;

        Ok(Arc::new(Self {
            tx: Some(tx),
            worker: Some(worker),
            policy_level,
            path: path_copy,
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub const fn policy_level(&self) -> AuditPolicyLevel {
        self.policy_level
    }

    #[inline]
    pub fn record(&self, subject: &str, verb: &'static str, resource: &str, allowed: bool) {
        if !self.policy_level.should_record(verb, resource) {
            return;
        }
        if let Some(tx) = &self.tx {
            let ts_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64);
            let ev = AuditEntry {
                ts_ms,
                subject: subject.to_string(),
                verb,
                resource: resource.to_string(),
                allowed,
                level: self.policy_level.as_str(),
            };
            match tx.try_send(AuditMsg::Entry(ev)) {
                Ok(()) | Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {}
            }
        }
    }

    /// Waits until all previously queued audit entries have been written and flushed to disk.
    pub fn flush(&self) {
        if let Some(tx) = &self.tx {
            let (ack_tx, ack_rx) = bounded::<()>(1);
            if tx.send(AuditMsg::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }
}

impl Drop for AuditLogger {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

fn open_audit_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn backup_path(base: &Path, idx: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}

fn rotate_audit_files(path: &Path, max_backups: usize, max_age_days: u64) {
    if max_backups == 0 {
        let _ = fs::remove_file(path);
        return;
    }
    // Remove oldest backup if it exceeds max_backups
    let oldest = backup_path(path, max_backups);
    if oldest.exists() {
        let _ = fs::remove_file(&oldest);
    }
    // Shift .(N-1) -> .N
    for i in (1..max_backups).rev() {
        let src = backup_path(path, i);
        let dst = backup_path(path, i + 1);
        if src.exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    // Move active log -> .1
    if path.exists() {
        let _ = fs::rename(path, backup_path(path, 1));
    }
    // Prune rotated backups older than max_age_days
    if max_age_days > 0 {
        let cutoff =
            SystemTime::now().checked_sub(Duration::from_secs(max_age_days.saturating_mul(86_400)));
        if let Some(cutoff_ts) = cutoff {
            for i in 1..=max_backups {
                let p = backup_path(path, i);
                if let Ok(meta) = fs::metadata(&p)
                    && let Ok(modified) = meta.modified()
                    && modified < cutoff_ts
                {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn audit_logger_rotates_and_caps_backups() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let cfg = AuditLogConfig {
            path: path.clone(),
            max_size_bytes: 200,
            max_backups: 2,
            max_age_days: 30,
            policy_level: AuditPolicyLevel::Metadata,
        };
        let logger = AuditLogger::open_with_config(cfg).unwrap();
        for i in 0..12 {
            logger.record(
                "admin",
                "create",
                &format!("k8s/v1/pods/default/p-{i}"),
                true,
            );
        }
        logger.flush();
        drop(logger);

        assert!(path.exists(), "active audit log must exist");
        assert!(
            backup_path(&path, 1).exists(),
            "first rotated backup must exist"
        );
        assert!(
            backup_path(&path, 2).exists(),
            "second rotated backup must exist"
        );
        assert!(
            !backup_path(&path, 3).exists(),
            "backups beyond max_backups must be pruned"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "audit log must be 0600");
        }
    }

    #[test]
    fn audit_policy_filters_healthz_noise_at_metadata_level() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let logger = AuditLogger::open_with_config(AuditLogConfig::new(&path)).unwrap();
        logger.record("anonymous", "get", "/healthz", true);
        logger.record("admin", "create", "k8s/v1/secrets/default/s1", true);
        logger.flush();
        drop(logger);

        let content = fs::read_to_string(&path).unwrap();
        assert!(
            !content.contains("/healthz"),
            "healthz reads skipped at metadata level"
        );
        assert!(content.contains("k8s/v1/secrets/default/s1"));
    }

    #[test]
    fn audit_policy_none_records_nothing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let cfg = AuditLogConfig::new(&path).with_policy_level(AuditPolicyLevel::None);
        let logger = AuditLogger::open_with_config(cfg).unwrap();
        logger.record("admin", "delete", "k8s/v1/pods/default/p1", true);
        logger.flush();
        drop(logger);

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.is_empty());
    }
}
