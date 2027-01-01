//! Loading secrets for the CLI without exposing them in process arguments.
//!
//! Command-line arguments are visible to every local user through
//! `/proc/<pid>/cmdline` and `ps`. Secrets (bearer tokens, join tokens) are
//! therefore read from a file or an environment variable. Passing the secret
//! itself as an argument is rejected unless `--allow-insecure-token-arg` is
//! given, and even then a loud warning is printed.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Maximum size of a secret file, to bound memory use on untrusted paths.
const MAX_SECRET_FILE_BYTES: u64 = 1024 * 1024;

/// Where a secret may come from, in the order the CLI accepts it.
pub struct SecretSources<'a> {
    /// Name of the legacy argument that carries the secret value (for messages).
    pub arg_flag: &'a str,
    /// Name of the file argument (for messages).
    pub file_flag: &'a str,
    /// Name of the environment variable.
    pub env_var: &'a str,
    /// Values passed with the legacy argument.
    pub arg_values: &'a [String],
    /// Path passed with the file argument.
    pub file: Option<&'a Path>,
    /// Whether the legacy argument was explicitly allowed.
    pub allow_insecure_arg: bool,
    /// Whether a secret file readable by group or others is accepted.
    pub allow_insecure_file_permissions: bool,
}

/// Reads a secret file, refusing files that group or others can read unless
/// `allow_insecure_permissions` is set. The permission check runs on the opened
/// file descriptor, so the checked file is the file that is read. Trailing
/// newline characters are stripped.
pub fn read_secret_file(path: &Path, allow_insecure_permissions: bool) -> Result<String, String> {
    let file =
        File::open(path).map_err(|e| format!("cannot open secret file {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect secret file {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "secret file {} is not a regular file",
            path.display()
        ));
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 && !allow_insecure_permissions {
        return Err(format!(
            "secret file {} has mode {mode:04o} and is readable or writable by group or others; run chmod 0600 {} (or pass --allow-insecure-token-file-permissions to override)",
            path.display(),
            path.display()
        ));
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(format!(
            "secret file {} is larger than 1 MiB",
            path.display()
        ));
    }
    let mut content = String::new();
    file.take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_string(&mut content)
        .map_err(|e| format!("cannot read secret file {}: {e}", path.display()))?;
    Ok(strip_trailing_newlines(&content).to_string())
}

/// Removes trailing `\n` and `\r` characters.
pub fn strip_trailing_newlines(value: &str) -> &str {
    value.trim_end_matches(['\n', '\r'])
}

/// Resolves one secret from the legacy argument, a file, or the environment.
///
/// Returns `Ok(None)` when no source is set. Supplying more than one source is
/// an error, so it is always clear which secret is used.
pub fn resolve_secret(src: &SecretSources<'_>) -> Result<Option<String>, String> {
    let arg_set = !src.arg_values.is_empty();
    let env_value = std::env::var(src.env_var)
        .ok()
        .map(|v| strip_trailing_newlines(&v).to_string())
        .filter(|v| !v.is_empty());
    let sources =
        usize::from(arg_set) + usize::from(src.file.is_some()) + usize::from(env_value.is_some());
    if sources > 1 {
        return Err(format!(
            "configure the secret only once: use {} or {}, not several sources",
            src.file_flag, src.env_var
        ));
    }
    if arg_set {
        if !src.allow_insecure_arg {
            return Err(format!(
                "{} puts a secret in the process arguments, where every local user can read it via ps or /proc/<pid>/cmdline; use {} <path> or {} instead (or pass --allow-insecure-token-arg to accept the insecure argument)",
                src.arg_flag, src.file_flag, src.env_var
            ));
        }
        eprintln!(
            "WARNING: {} passes a secret on the command line, where every local user can read it via ps or /proc/<pid>/cmdline. This option is deprecated; use {} <path> or {}.",
            src.arg_flag, src.file_flag, src.env_var
        );
        return Ok(Some(src.arg_values.join(",")));
    }
    if let Some(path) = src.file {
        let value = read_secret_file(path, src.allow_insecure_file_permissions)?;
        if value.is_empty() {
            return Err(format!("secret file {} is empty", path.display()));
        }
        return Ok(Some(value));
    }
    Ok(env_value)
}

/// Resolves the static `token=subject` list for `tachyk serve`.
///
/// A token file holds one `token=subject` pair per line (comma-separated pairs
/// on one line are also accepted). `TACHYK_K8S_TOKENS` uses the comma-separated
/// form of the legacy argument.
pub fn resolve_k8s_tokens(
    arg_values: &[String],
    file: Option<&PathBuf>,
    allow_insecure_arg: bool,
    allow_insecure_file_permissions: bool,
) -> Result<Vec<String>, String> {
    let resolved = resolve_secret(&SecretSources {
        arg_flag: "--k8s-token",
        file_flag: "--k8s-token-file",
        env_var: "TACHYK_K8S_TOKENS",
        arg_values,
        file: file.map(PathBuf::as_path),
        allow_insecure_arg,
        allow_insecure_file_permissions,
    })?;
    let Some(value) = resolved else {
        return Ok(Vec::new());
    };
    let pairs: Vec<String> = value
        .split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    for pair in &pairs {
        match pair.split_once('=') {
            Some((tok, subj)) if !tok.trim().is_empty() && !subj.trim().is_empty() => {}
            _ => {
                return Err(
                    "invalid static token entry: expected token=subject (the entry itself is not shown)"
                        .to_string(),
                );
            }
        }
    }
    if pairs.is_empty() {
        return Err(
            "no token=subject entries found for --k8s-token-file or TACHYK_K8S_TOKENS".to_string(),
        );
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn write_file(dir: &Path, name: &str, content: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        let mut f = File::create(&path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn secret_file_strips_trailing_newlines() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_file(dir.path(), "t", "abc=admin\r\n\n", 0o600);
        assert_eq!(read_secret_file(&p, false).unwrap(), "abc=admin");
    }

    #[test]
    fn secret_file_readable_by_group_or_others_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o640, 0o604, 0o644, 0o660] {
            let p = write_file(dir.path(), &format!("t{mode:o}"), "abc=admin\n", mode);
            let err = read_secret_file(&p, false).unwrap_err();
            assert!(err.contains("group or others"), "{err}");
            assert_eq!(read_secret_file(&p, true).unwrap(), "abc=admin");
        }
        let p = write_file(dir.path(), "ok", "abc=admin", 0o400);
        assert_eq!(read_secret_file(&p, false).unwrap(), "abc=admin");
    }

    #[test]
    fn argv_secret_is_rejected_without_override() {
        let args = vec!["s3cret=admin".to_string()];
        let err = resolve_secret(&SecretSources {
            arg_flag: "--k8s-token",
            file_flag: "--k8s-token-file",
            env_var: "TACHYK_TEST_UNSET_SECRET_ENV",
            arg_values: &args,
            file: None,
            allow_insecure_arg: false,
            allow_insecure_file_permissions: false,
        })
        .unwrap_err();
        assert!(err.contains("--k8s-token-file"), "{err}");
        assert!(!err.contains("s3cret"), "error must not echo the secret");
        let ok = resolve_secret(&SecretSources {
            arg_flag: "--k8s-token",
            file_flag: "--k8s-token-file",
            env_var: "TACHYK_TEST_UNSET_SECRET_ENV",
            arg_values: &args,
            file: None,
            allow_insecure_arg: true,
            allow_insecure_file_permissions: false,
        })
        .unwrap();
        assert_eq!(ok.as_deref(), Some("s3cret=admin"));
    }

    #[test]
    fn k8s_token_file_accepts_one_pair_per_line() {
        let dir = tempfile::tempdir().unwrap();
        let p = write_file(dir.path(), "tokens", "a=admin\nb=viewer\n", 0o600);
        let pairs = resolve_k8s_tokens(&[], Some(&p), false, false).unwrap();
        assert_eq!(pairs, vec!["a=admin".to_string(), "b=viewer".to_string()]);
        let bad = write_file(dir.path(), "bad", "no-separator-secret\n", 0o600);
        let err = resolve_k8s_tokens(&[], Some(&bad), false, false).unwrap_err();
        assert!(!err.contains("no-separator-secret"));
    }
}
