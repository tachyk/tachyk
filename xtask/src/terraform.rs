//! Pure-Rust Terraform/OpenTofu CLI feature manifest generator and drift gate.
//!
//! Parses `crates/tachyk-cli/src/main.rs` directly (zero external dependencies)
//! to extract the canonical set of global CLI flags, subcommands, and subcommand
//! flags into a deterministic JSON manifest (`docs/terraform-feature-manifest.json`).
//! CI dispatches this manifest to `tachyk/terraform-null-tachyk` whenever CLI or
//! runtime features merge into `main`.

use std::fs;
use std::path::Path;

pub const CLI_SOURCE_REL: &str = "crates/tachyk-cli/src/main.rs";
pub const MANIFEST_REL: &str = "docs/terraform-feature-manifest.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlagSpec {
    pub flag: String,
    pub doc: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub name: String,
    pub doc: String,
    pub flags: Vec<FlagSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliManifest {
    pub global_flags: Vec<FlagSpec>,
    pub commands: Vec<CommandSpec>,
}

/// Generates the deterministic JSON manifest from `crates/tachyk-cli/src/main.rs`.
pub fn generate(root: &Path) -> Result<String, String> {
    let path = root.join(CLI_SOURCE_REL);
    let src =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let manifest = parse_cli_source(&src)?;
    Ok(render_json(&manifest))
}

/// Verifies that `docs/terraform-feature-manifest.json` exists and matches the
/// freshly extracted CLI manifest with zero drift.
pub fn check(root: &Path) -> Vec<String> {
    let expected = match generate(root) {
        Ok(json) => json,
        Err(err) => return vec![format!("terraform-manifest: {err}")],
    };
    let manifest_path = root.join(MANIFEST_REL);
    let actual = match fs::read_to_string(&manifest_path) {
        Ok(s) => s,
        Err(e) => {
            return vec![format!(
                "{MANIFEST_REL}: missing or unreadable ({e}); run `cargo xtask terraform-manifest --out {MANIFEST_REL}`"
            )];
        }
    };
    if actual != expected {
        vec![format!(
            "{MANIFEST_REL}: out of sync with {CLI_SOURCE_REL}; run `cargo xtask terraform-manifest --out {MANIFEST_REL}`"
        )]
    } else {
        Vec::new()
    }
}

pub fn parse_cli_source(src: &str) -> Result<CliManifest, String> {
    let lines: Vec<&str> = src.lines().collect();
    let global_flags = parse_struct_flags(&lines, "struct Cli {")?;
    let commands = parse_enum_commands(&lines, "enum Commands {")?;
    if commands.is_empty() {
        return Err("no subcommands found in enum Commands".into());
    }
    Ok(CliManifest {
        global_flags,
        commands,
    })
}

fn parse_struct_flags(lines: &[&str], marker: &str) -> Result<Vec<FlagSpec>, String> {
    let start = lines
        .iter()
        .position(|l| l.trim().starts_with(marker))
        .ok_or_else(|| format!("marker `{marker}` not found"))?;
    let mut depth: i32 = 0;
    let mut body = Vec::new();
    for line in &lines[start..] {
        for ch in line.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        body.push(*line);
        if depth <= 0 {
            break;
        }
    }
    Ok(extract_flags_from_block(&body, lines, 0))
}

fn parse_enum_commands(lines: &[&str], marker: &str) -> Result<Vec<CommandSpec>, String> {
    let start = lines
        .iter()
        .position(|l| l.trim().starts_with(marker))
        .ok_or_else(|| format!("marker `{marker}` not found"))?;

    let mut commands = Vec::new();
    let mut idx = start + 1;
    let mut depth: i32 = 1;
    let mut pending_docs: Vec<String> = Vec::new();

    while idx < lines.len() && depth > 0 {
        let trimmed = lines[idx].trim();
        if depth == 1 {
            if let Some(doc) = trimmed.strip_prefix("///") {
                pending_docs.push(doc.trim().to_string());
                idx += 1;
                continue;
            }
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                idx += 1;
                continue;
            }
            if trimmed == "}" {
                break;
            }
            // Variant starts here: either `Name {` or `Name,`
            if let Some(variant_name) = trimmed
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .filter(|s| {
                    !s.is_empty() && s.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                })
            {
                let doc = pending_docs.join(" ");
                pending_docs.clear();
                let cmd_name = to_kebab_case(variant_name);

                if trimmed.contains('{') {
                    let mut v_depth: i32 = 0;
                    let mut v_lines = Vec::new();
                    while idx < lines.len() {
                        let vl = lines[idx];
                        for ch in vl.chars() {
                            if ch == '{' {
                                v_depth += 1;
                            } else if ch == '}' {
                                v_depth -= 1;
                            }
                        }
                        v_lines.push(vl);
                        idx += 1;
                        if v_depth <= 0 {
                            break;
                        }
                    }
                    let flags = extract_flags_from_block(&v_lines, lines, 0);
                    commands.push(CommandSpec {
                        name: cmd_name,
                        doc,
                        flags,
                    });
                    continue;
                } else {
                    commands.push(CommandSpec {
                        name: cmd_name,
                        doc,
                        flags: Vec::new(),
                    });
                    idx += 1;
                    continue;
                }
            }
        }
        for ch in trimmed.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        idx += 1;
    }

    Ok(commands)
}

/// Collects `--long` flags from a struct or enum-variant body.
///
/// Fields marked `#[command(flatten)]` contribute the flags of the referenced
/// `clap::Args` struct (optionally wrapped in `Box<_>`), resolved from `all`.
fn extract_flags_from_block(lines: &[&str], all: &[&str], depth: usize) -> Vec<FlagSpec> {
    let mut flags = Vec::new();
    let mut flatten_next = false;
    let mut pending_docs: Vec<String> = Vec::new();
    let mut attr_buf = String::new();
    let mut in_attr = false;
    let mut has_arg_long = false;
    let mut explicit_long: Option<String> = None;

    for raw in lines {
        let t = raw.trim();
        if let Some(doc) = t.strip_prefix("///") {
            pending_docs.push(doc.trim().to_string());
            continue;
        }
        if t.starts_with("#[arg(") {
            in_attr = true;
            attr_buf.clear();
            attr_buf.push_str(t);
            if t.ends_with(")]") {
                in_attr = false;
                inspect_arg_attr(&attr_buf, &mut has_arg_long, &mut explicit_long);
            }
            continue;
        }
        if in_attr {
            attr_buf.push(' ');
            attr_buf.push_str(t);
            if t.ends_with(")]") {
                in_attr = false;
                inspect_arg_attr(&attr_buf, &mut has_arg_long, &mut explicit_long);
            }
            continue;
        }
        if t.starts_with("#[") || t.is_empty() || t.starts_with("//") {
            if t.starts_with("#[command(") && t.contains("flatten") {
                flatten_next = true;
            }
            continue;
        }
        // Field line: `field_name: Type,`
        if let Some((field_part, rest)) = t.split_once(':') {
            let field_name = field_part.trim().trim_start_matches("pub ").trim();
            if flatten_next {
                flatten_next = false;
                if depth < 4
                    && let Some(ty) = flattened_type_name(rest)
                    && let Some(body) = struct_body(all, &format!("struct {ty} {{"))
                {
                    flags.extend(extract_flags_from_block(&body, all, depth + 1));
                }
                pending_docs.clear();
                has_arg_long = false;
                explicit_long = None;
                continue;
            }
            if has_arg_long && is_ident(field_name) {
                let flag_name = explicit_long
                    .take()
                    .unwrap_or_else(|| field_name.replace('_', "-"));
                flags.push(FlagSpec {
                    flag: format!("--{flag_name}"),
                    doc: pending_docs.join(" "),
                });
            }
            pending_docs.clear();
            has_arg_long = false;
            explicit_long = None;
        }
    }

    flags
}

fn flattened_type_name(rest: &str) -> Option<String> {
    let mut ty = rest.trim().trim_end_matches(',').trim();
    if let Some(inner) = ty.strip_prefix("Box<").and_then(|s| s.strip_suffix('>')) {
        ty = inner.trim();
    }
    is_ident(ty).then(|| ty.to_string())
}

fn struct_body<'a>(lines: &[&'a str], marker: &str) -> Option<Vec<&'a str>> {
    let start = lines.iter().position(|l| {
        let t = l.trim();
        t.starts_with(marker)
            || t.strip_prefix("pub ")
                .is_some_and(|r| r.starts_with(marker))
    })?;
    let mut depth: i32 = 0;
    let mut body = Vec::new();
    for line in &lines[start..] {
        for ch in line.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        body.push(*line);
        if depth <= 0 {
            break;
        }
    }
    Some(body)
}

fn inspect_arg_attr(attr: &str, has_long: &mut bool, explicit_long: &mut Option<String>) {
    if let Some(idx) = attr.find(r#"long = ""#) {
        let rest = &attr[idx + 8..];
        if let Some(end) = rest.find('"') {
            *has_long = true;
            *explicit_long = Some(rest[..end].to_string());
            return;
        }
    }
    // Check standalone `long` token inside #[arg(...)]
    let inner = attr.trim_start_matches("#[arg(").trim_end_matches(")]");
    for part in inner.split(',') {
        if part.trim() == "long" {
            *has_long = true;
        }
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn to_kebab_case(pascal: &str) -> String {
    let mut out = String::with_capacity(pascal.len() + 4);
    for (i, ch) in pascal.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render_json(m: &CliManifest) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema_version\": 1,\n");
    out.push_str(&format!(
        "  \"source_file\": {},\n",
        json_escape(CLI_SOURCE_REL)
    ));
    out.push_str("  \"global_flags\": [\n");
    for (i, f) in m.global_flags.iter().enumerate() {
        let comma = if i + 1 < m.global_flags.len() {
            ","
        } else {
            ""
        };
        out.push_str(&format!(
            "    {{ \"flag\": {}, \"doc\": {} }}{comma}\n",
            json_escape(&f.flag),
            json_escape(&f.doc)
        ));
    }
    out.push_str("  ],\n");
    out.push_str("  \"commands\": [\n");
    for (ci, c) in m.commands.iter().enumerate() {
        let c_comma = if ci + 1 < m.commands.len() { "," } else { "" };
        out.push_str("    {\n");
        out.push_str(&format!("      \"name\": {},\n", json_escape(&c.name)));
        out.push_str(&format!("      \"doc\": {},\n", json_escape(&c.doc)));
        if c.flags.is_empty() {
            out.push_str("      \"flags\": []\n");
        } else {
            out.push_str("      \"flags\": [\n");
            for (fi, f) in c.flags.iter().enumerate() {
                let f_comma = if fi + 1 < c.flags.len() { "," } else { "" };
                out.push_str(&format!(
                    "        {{ \"flag\": {}, \"doc\": {} }}{f_comma}\n",
                    json_escape(&f.flag),
                    json_escape(&f.doc)
                ));
            }
            out.push_str("      ]\n");
        }
        out.push_str(&format!("    }}{c_comma}\n"));
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives directly under workspace root")
            .to_path_buf()
    }

    #[test]
    fn extracts_shipped_cli_commands_and_flags() {
        let root = repo_root();
        let src = fs::read_to_string(root.join(CLI_SOURCE_REL)).expect("read cli main.rs");
        let manifest = parse_cli_source(&src).expect("parse cli source");

        let find_cmd = |name: &str| {
            manifest
                .commands
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("missing command {name}"))
        };

        let serve = find_cmd("serve");
        for expected in [
            "--pin-cores",
            "--mlock",
            "--landlock",
            "--seccomp",
            "--disable-io-uring",
            "--durable-bindings",
            "--raft-addr",
            "--rbac",
            "--audit-log",
        ] {
            assert!(
                serve.flags.iter().any(|f| f.flag == expected),
                "serve missing {expected}"
            );
        }

        let agent = find_cmd("agent");
        for expected in [
            "--runtime",
            "--seccomp",
            "--overlay-mode",
            "--overlay-interface",
            "--overlay-port",
            "--overlay-wg-key-file",
        ] {
            assert!(
                agent.flags.iter().any(|f| f.flag == expected),
                "agent missing {expected}"
            );
        }

        let net = find_cmd("net");
        assert!(net.flags.iter().any(|f| f.flag == "--sockmap"));

        let join = find_cmd("join");
        assert!(join.flags.iter().any(|f| f.flag == "--url"));
        assert!(join.flags.iter().any(|f| f.flag == "--token"));
    }

    #[test]
    fn expands_flattened_args_structs() {
        let root = repo_root();
        let src = fs::read_to_string(root.join(CLI_SOURCE_REL)).expect("read cli main.rs");
        let manifest = parse_cli_source(&src).expect("parse cli source");
        let serve = manifest
            .commands
            .iter()
            .find(|c| c.name == "serve")
            .expect("serve command");
        for expected in [
            "--oidc-issuer-url",
            "--oidc-client-id",
            "--oidc-username-claim",
            "--oidc-username-prefix",
            "--oidc-groups-claim",
            "--oidc-groups-prefix",
            "--oidc-required-claim",
            "--oidc-ca-file",
        ] {
            assert!(
                serve.flags.iter().any(|f| f.flag == expected),
                "serve missing flattened {expected}"
            );
        }
        let issuer = serve
            .flags
            .iter()
            .position(|f| f.flag == "--oidc-issuer-url")
            .expect("issuer flag");
        let token = serve
            .flags
            .iter()
            .position(|f| f.flag == "--k8s-token")
            .expect("token flag");
        assert!(
            token < issuer,
            "flattened flags keep their declaration order"
        );
    }

    #[test]
    fn manifest_generation_is_deterministic() {
        let root = repo_root();
        let a = generate(&root).expect("first generate");
        let b = generate(&root).expect("second generate");
        assert_eq!(a, b);
        assert!(a.contains("\"schema_version\": 1"));
    }
}
