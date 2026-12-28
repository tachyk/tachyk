use crate::sec_cli::ClientTlsOpts;
use clap::Subcommand;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use tachyk_api::Endpoint;
use tachyk_store::{RollbackApplyOptions, Store, StoreConfig};

#[derive(Subcommand, Debug)]
pub enum RollbackCmd {
    /// Capture a consistent point-in-time snapshot of cluster state.
    Save {
        /// Unique snapshot name (allowed: A-Z, a-z, 0-9, '.', '_', '-').
        name: String,
        /// Optional key prefix filter (mutually exclusive with --namespace).
        #[arg(long)]
        prefix: Option<String>,
        /// Optional Kubernetes namespace scope (mutually exclusive with --prefix).
        #[arg(long, short = 'n')]
        namespace: Option<String>,
        /// Optional operator note attached to the snapshot.
        #[arg(long)]
        note: Option<String>,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// List saved cluster rollback snapshots.
    List {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect and verify (CRC32 + SHA-256) a saved rollback snapshot.
    Inspect {
        /// Snapshot name to inspect and verify.
        name: String,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show exact added, modified, and deleted keys compared to a saved snapshot.
    Diff {
        /// Snapshot name to diff live state against.
        name: String,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Atomically restore cluster state to a saved snapshot.
    #[command(visible_alias = "restore")]
    Apply {
        /// Snapshot name to restore.
        name: String,
        /// Show the exact delta without modifying live state.
        #[arg(long)]
        dry_run: bool,
        /// Skip creating an automatic pre-rollback safety snapshot.
        #[arg(long)]
        no_backup: bool,
        /// Skip interactive confirmation prompt.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Delete a saved rollback snapshot.
    Delete {
        /// Snapshot name to delete.
        name: String,
    },
}

fn format_scope(prefix: &str, namespace: &str) -> String {
    if !namespace.is_empty() {
        format!("ns:{namespace}")
    } else if !prefix.is_empty() {
        prefix.to_string()
    } else {
        "*".to_string()
    }
}

pub async fn run_rollback_cmd(
    cmd: RollbackCmd,
    addr: Option<&str>,
    data_dir: &Path,
    tls: &ClientTlsOpts,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        RollbackCmd::Save {
            name,
            prefix,
            namespace,
            note,
            json,
        } => {
            let meta = if let Some(addr) = addr {
                let ep = Endpoint::parse(addr)?;
                let mut client = tls.connect(&ep).await?;
                client
                    .rollback_save_scoped(
                        &name,
                        prefix.as_deref(),
                        namespace.as_deref(),
                        note.as_deref(),
                    )
                    .await?
            } else {
                let store = Store::open(data_dir, StoreConfig::default())?;
                store.save_named_snapshot_scoped(
                    &name,
                    prefix.as_deref(),
                    namespace.as_deref(),
                    note.as_deref(),
                )?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&meta)?);
                return Ok(());
            }
            let scope = format_scope(&meta.prefix, &meta.namespace);
            println!(
                "SAVED snapshot={} rev={} keys={} bytes={} scope={} crc32={:#010x} sha256={}",
                meta.name,
                meta.revision,
                meta.key_count,
                meta.total_bytes,
                scope,
                meta.crc32,
                meta.sha256
            );
            if !meta.note.is_empty() {
                println!("  note: {}", meta.note);
            }
        }
        RollbackCmd::List { json } => {
            let metas = if let Some(addr) = addr {
                let ep = Endpoint::parse(addr)?;
                let mut client = tls.connect(&ep).await?;
                client.rollback_list().await?
            } else {
                let store = Store::open(data_dir, StoreConfig::default())?;
                store.list_named_snapshots()?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&metas)?);
                return Ok(());
            }
            if metas.is_empty() {
                println!("No rollback snapshots found.");
                return Ok(());
            }
            println!(
                "{:<32} {:>8} {:>8} {:>10} {:<16} NOTE",
                "NAME", "REV", "KEYS", "BYTES", "SCOPE"
            );
            for m in &metas {
                let scope = format_scope(&m.prefix, &m.namespace);
                println!(
                    "{:<32} {:>8} {:>8} {:>10} {:<16} {}",
                    m.name, m.revision, m.key_count, m.total_bytes, scope, m.note
                );
            }
            println!("--- {} snapshots ---", metas.len());
        }
        RollbackCmd::Inspect { name, json } => {
            let meta = if let Some(addr) = addr {
                let ep = Endpoint::parse(addr)?;
                let mut client = tls.connect(&ep).await?;
                client.rollback_inspect(&name).await?
            } else {
                let store = Store::open(data_dir, StoreConfig::default())?;
                store.inspect_named_snapshot(&name)?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&meta)?);
                return Ok(());
            }
            let scope = format_scope(&meta.prefix, &meta.namespace);
            println!("SNAPSHOT {} (verified OK)", meta.name);
            println!("  revision:    {}", meta.revision);
            println!("  created_ms:  {}", meta.created_at_unix_ms);
            println!("  scope:       {scope}");
            println!("  keys:        {}", meta.key_count);
            println!("  bytes:       {}", meta.total_bytes);
            println!("  crc32:       {:#010x}", meta.crc32);
            println!("  sha256:      {}", meta.sha256);
            if !meta.note.is_empty() {
                println!("  note:        {}", meta.note);
            }
        }
        RollbackCmd::Diff { name, json } => {
            let diff = if let Some(addr) = addr {
                let ep = Endpoint::parse(addr)?;
                let mut client = tls.connect(&ep).await?;
                client.rollback_diff(&name).await?
            } else {
                let store = Store::open(data_dir, StoreConfig::default())?;
                store.diff_named_snapshot(&name)?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
                return Ok(());
            }
            let scope = format_scope(&diff.prefix, &diff.namespace);
            println!(
                "DIFF snapshot={} (snap_rev={} live_rev={} scope={})",
                diff.snapshot_name, diff.snapshot_revision, diff.current_revision, scope
            );
            println!(
                "summary: added={} modified={} deleted={} unchanged={}",
                diff.added.len(),
                diff.modified.len(),
                diff.deleted.len(),
                diff.unchanged_count
            );
            for k in &diff.added {
                println!("  + {k}  (added since snapshot; rollback will delete)");
            }
            for k in &diff.modified {
                println!("  ~ {k}  (modified since snapshot; rollback will restore)");
            }
            for k in &diff.deleted {
                println!("  - {k}  (deleted since snapshot; rollback will recreate)");
            }
        }
        RollbackCmd::Apply {
            name,
            dry_run,
            no_backup,
            yes,
            json,
        } => {
            if !dry_run && !yes && io::stdin().is_terminal() {
                print!("Apply rollback to snapshot '{name}'? [y/N] ");
                io::stdout().flush()?;
                let mut line = String::new();
                io::stdin().read_line(&mut line)?;
                let ans = line.trim().to_ascii_lowercase();
                if ans != "y" && ans != "yes" {
                    println!("Rollback cancelled.");
                    return Ok(());
                }
            }
            let opts = RollbackApplyOptions { dry_run, no_backup };
            let res = if let Some(addr) = addr {
                let ep = Endpoint::parse(addr)?;
                let mut client = tls.connect(&ep).await?;
                client.rollback_apply(&name, opts).await?
            } else {
                let store = Store::open(data_dir, StoreConfig::default())?;
                store.apply_named_snapshot(&name, opts)?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
                return Ok(());
            }
            let elapsed_ms = res.elapsed_us as f64 / 1000.0;
            if res.dry_run {
                println!(
                    "DRY-RUN rollback snapshot={} (snap_rev={} live_rev={})",
                    res.snapshot_name, res.snapshot_revision, res.revision_before
                );
                println!(
                    "  would restore: puts={} (modified={} recreated={}) deletes={} unchanged={} ({elapsed_ms:.3} ms)",
                    res.restored_puts,
                    res.modified_restored,
                    res.deleted_recreated,
                    res.restored_deletes,
                    res.unchanged_count
                );
            } else {
                println!(
                    "APPLIED rollback snapshot={} rev={}->{} puts={} (modified={} recreated={}) deletes={} unchanged={} elapsed_ms={elapsed_ms:.3}",
                    res.snapshot_name,
                    res.revision_before,
                    res.revision_after,
                    res.restored_puts,
                    res.modified_restored,
                    res.deleted_recreated,
                    res.restored_deletes,
                    res.unchanged_count
                );
                if let Some(backup) = &res.backup_snapshot {
                    println!("  safety_backup={backup}");
                }
            }
        }
        RollbackCmd::Delete { name } => {
            let deleted = if let Some(addr) = addr {
                let ep = Endpoint::parse(addr)?;
                let mut client = tls.connect(&ep).await?;
                client.rollback_delete(&name).await?
            } else {
                let store = Store::open(data_dir, StoreConfig::default())?;
                store.delete_named_snapshot(&name)?
            };
            if deleted {
                println!("DELETED snapshot={name}");
            } else {
                return Err(format!("snapshot '{name}' not found").into());
            }
        }
    }
    Ok(())
}
