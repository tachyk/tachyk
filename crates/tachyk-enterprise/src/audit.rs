use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum AuditChainError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error at line {0}: {1}")]
    Json(usize, serde_json::Error),
    #[error("hash chain broken at entry {line}: expected prev_hash={expected}, got {actual}")]
    BrokenLink {
        line: usize,
        expected: String,
        actual: String,
    },
    #[error("entry digest mismatch at line {line}: expected {expected}, got {actual}")]
    TamperedEntry {
        line: usize,
        expected: String,
        actual: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRecord {
    pub timestamp_ms: u64,
    pub actor: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub prev_hash: String,
    pub hash: String,
}

fn compute_hash(
    prev_hash: &str,
    timestamp_ms: u64,
    actor: &str,
    action: &str,
    resource: &str,
    outcome: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(timestamp_ms.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(actor.as_bytes());
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    hasher.update(resource.as_bytes());
    hasher.update(b"|");
    hasher.update(outcome.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Append-only SHA-256 hash-chained NDJSON audit log.
pub struct TamperEvidentAuditLog {
    path: PathBuf,
    last_hash: Mutex<String>,
}

impl TamperEvidentAuditLog {
    pub fn open(path: &Path) -> Result<Self, AuditChainError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let last = if path.exists() {
            let f = File::open(path)?;
            let mut tip = GENESIS_HASH.to_string();
            for (idx, line_res) in BufReader::new(f).lines().enumerate() {
                let line = line_res?;
                if line.trim().is_empty() {
                    continue;
                }
                let rec: AuditRecord =
                    serde_json::from_str(&line).map_err(|e| AuditChainError::Json(idx + 1, e))?;
                tip = rec.hash;
            }
            tip
        } else {
            GENESIS_HASH.to_string()
        };
        Ok(Self {
            path: path.to_path_buf(),
            last_hash: Mutex::new(last),
        })
    }

    pub fn append(
        &self,
        actor: &str,
        action: &str,
        resource: &str,
        outcome: &str,
    ) -> Result<AuditRecord, AuditChainError> {
        let mut tip = self.last_hash.lock();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let hash = compute_hash(&tip, ts, actor, action, resource, outcome);
        let rec = AuditRecord {
            timestamp_ms: ts,
            actor: actor.to_string(),
            action: action.to_string(),
            resource: resource.to_string(),
            outcome: outcome.to_string(),
            prev_hash: tip.clone(),
            hash: hash.clone(),
        };
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let line = serde_json::to_string(&rec).map_err(|e| AuditChainError::Json(0, e))?;
        writeln!(file, "{line}")?;
        file.flush()?;
        *tip = hash;
        Ok(rec)
    }
}

/// Verifies every SHA-256 link in an NDJSON audit log file, returning the number of verified records.
pub fn verify_chain(path: &Path) -> Result<usize, AuditChainError> {
    let f = File::open(path)?;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut count = 0usize;
    for (idx, line_res) in BufReader::new(f).lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let rec: AuditRecord =
            serde_json::from_str(&line).map_err(|e| AuditChainError::Json(line_no, e))?;
        if rec.prev_hash != expected_prev {
            return Err(AuditChainError::BrokenLink {
                line: line_no,
                expected: expected_prev,
                actual: rec.prev_hash,
            });
        }
        let recomputed = compute_hash(
            &rec.prev_hash,
            rec.timestamp_ms,
            &rec.actor,
            &rec.action,
            &rec.resource,
            &rec.outcome,
        );
        if rec.hash != recomputed {
            return Err(AuditChainError::TamperedEntry {
                line: line_no,
                expected: recomputed,
                actual: rec.hash,
            });
        }
        expected_prev = rec.hash;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn audit_chain_verifies_and_detects_tampering() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("chain.ndjson");
        let log = TamperEvidentAuditLog::open(&path).unwrap();
        log.append("admin", "put", "pods/prod/api", "allow")
            .unwrap();
        log.append("viewer", "delete", "pods/prod/api", "deny")
            .unwrap();
        log.append("admin", "snapshot", "cluster", "allow").unwrap();

        assert_eq!(verify_chain(&path).unwrap(), 3);

        // Tamper with second entry outcome ("deny" -> "allow")
        let raw = std::fs::read_to_string(&path).unwrap();
        let tampered = raw.replacen(r#""deny""#, r#""allow""#, 1);
        std::fs::write(&path, tampered).unwrap();
        assert!(matches!(
            verify_chain(&path),
            Err(AuditChainError::TamperedEntry { line: 2, .. })
        ));
    }
}
