use crossbeam_channel::{Sender, TrySendError, bounded};
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

struct AuditEntry {
    ts_ms: u64,
    subject: String,
    verb: &'static str,
    resource: String,
    allowed: bool,
}

enum AuditMsg {
    Entry(AuditEntry),
    Flush(Sender<()>),
}

/// Non-blocking JSONL audit logger backed by a bounded channel + background writer thread.
pub struct AuditLogger {
    tx: Option<Sender<AuditMsg>>,
    worker: Option<JoinHandle<()>>,
}

impl AuditLogger {
    pub fn open(path: &Path) -> std::io::Result<Arc<Self>> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let (tx, rx) = bounded::<AuditMsg>(16_384);
        let worker = thread::Builder::new()
            .name("tachyk-audit".to_string())
            .spawn(move || {
                let mut writer = BufWriter::with_capacity(64 * 1024, file);
                while let Ok(msg) = rx.recv() {
                    match msg {
                        AuditMsg::Entry(ev) => {
                            let decision = if ev.allowed { "allow" } else { "deny" };
                            let _ = writeln!(
                                writer,
                                r#"{{"ts_ms":{},"subject":"{}","verb":"{}","resource":"{}","decision":"{}"}}"#,
                                ev.ts_ms,
                                escape_json(&ev.subject),
                                ev.verb,
                                escape_json(&ev.resource),
                                decision
                            );
                            if rx.is_empty() {
                                let _ = writer.flush();
                            }
                        }
                        AuditMsg::Flush(ack) => {
                            let _ = writer.flush();
                            let _ = ack.send(());
                        }
                    }
                }
                let _ = writer.flush();
            })?;

        Ok(Arc::new(Self {
            tx: Some(tx),
            worker: Some(worker),
        }))
    }

    #[inline]
    pub fn record(&self, subject: &str, verb: &'static str, resource: &str, allowed: bool) {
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
