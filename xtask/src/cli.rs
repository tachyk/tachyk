// Command tree and flags extracted directly from the Clap definitions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Id(String),
    Str(String),
    P(char),
}

const BACKSLASH: char = '\u{5c}';

fn tokenize(src: &str) -> Vec<Tok> {
    let c: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && c.get(i + 1) == Some(&'*') {
            let mut depth = 1;
            i += 2;
            while i < c.len() && depth > 0 {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if ch == 'r' && raw_start(&c, i).is_some() {
            let (hashes, start) = raw_start(&c, i).unwrap();
            let mut j = start;
            let mut s = String::new();
            while j < c.len() {
                if c[j] == '"' && (0..hashes).all(|h| c.get(j + 1 + h) == Some(&'#')) {
                    break;
                }
                s.push(c[j]);
                j += 1;
            }
            out.push(Tok::Str(s));
            i = (j + 1 + hashes).min(c.len());
        } else if ch == '"' {
            let mut s = String::new();
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == BACKSLASH && i + 1 < c.len() {
                    i += 1;
                }
                s.push(c[i]);
                i += 1;
            }
            i += 1;
            out.push(Tok::Str(s));
        } else if ch == '\u{27}' {
            // Character literal or lifetime.
            if c.get(i + 1) == Some(&BACKSLASH) {
                i += 3;
                while i < c.len() && c[i] != '\u{27}' {
                    i += 1;
                }
                i += 1;
            } else if c.get(i + 2) == Some(&'\u{27}') {
                i += 3;
            } else {
                i += 1;
            }
        } else if ch.is_alphanumeric() || ch == '_' {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(Tok::Id(c[start..i].iter().collect()));
        } else {
            out.push(Tok::P(ch));
            i += 1;
        }
    }
    out
}

fn raw_start(c: &[char], i: usize) -> Option<(usize, usize)> {
    if i > 0 && (c[i - 1].is_alphanumeric() || c[i - 1] == '_') {
        return None;
    }
    let mut j = i + 1;
    while c.get(j) == Some(&'#') {
        j += 1;
    }
    if c.get(j) == Some(&'"') {
        Some((j - i - 1, j + 1))
    } else {
        None
    }
}

fn is_id(t: Option<&Tok>, s: &str) -> bool {
    matches!(t, Some(Tok::Id(x)) if x == s)
}

fn close(t: &[Tok], open: usize) -> usize {
    let mut depth = 0;
    for (i, tok) in t.iter().enumerate().skip(open) {
        match tok {
            Tok::P('(' | '[' | '{') => depth += 1,
            Tok::P(')' | ']' | '}') => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
    }
    t.len().saturating_sub(1)
}

pub fn kebab(s: &str) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if ch == '_' {
            out.push('-');
        } else if ch.is_uppercase() {
            if i > 0 {
                out.push('-');
            }
            out.extend(ch.to_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn attr_value(attr: &[Tok], key: &str) -> Option<String> {
    for i in 0..attr.len() {
        if is_id(attr.get(i), key)
            && attr.get(i + 1) == Some(&Tok::P('='))
            && let Some(Tok::Str(s)) = attr.get(i + 2)
        {
            return Some(s.clone());
        }
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct Command {
    pub name: String,
    pub names: BTreeSet<String>,
    pub children: Option<String>,
}

#[derive(Debug, Default)]
pub struct Cli {
    pub enums: BTreeMap<String, Vec<Command>>,
    pub flags: BTreeSet<String>,
}

pub fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if p.is_dir() {
            if name != "target" && name != "tests" && !name.starts_with('.') {
                rust_files(&p, out);
            }
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// Reads the attribute starting at t[i] == '#'.
fn attribute(t: &[Tok], i: usize) -> Option<(usize, &[Tok])> {
    if t.get(i) == Some(&Tok::P('#')) && t.get(i + 1) == Some(&Tok::P('[')) {
        let end = close(t, i + 1);
        Some((end, &t[i + 2..end]))
    } else {
        None
    }
}

impl Cli {
    pub fn parse(&mut self, src: &str) {
        let t = tokenize(src);
        let mut i = 0;
        while i < t.len() {
            if let Some((end, attr)) = attribute(&t, i) {
                if is_id(attr.first(), "derive")
                    && attr.iter().any(|a| is_id(Some(a), "Subcommand"))
                {
                    let mut j = end + 1;
                    while j < t.len() && !is_id(t.get(j), "enum") {
                        j += 1;
                    }
                    if let Some(Tok::Id(name)) = t.get(j + 1) {
                        let mut open = j + 2;
                        while open < t.len() && t[open] != Tok::P('{') {
                            open += 1;
                        }
                        if open < t.len() {
                            let end_enum = close(&t, open);
                            let commands = parse_variants(&t[open + 1..end_enum]);
                            self.enums.insert(name.clone(), commands);
                        }
                    }
                } else if (is_id(attr.first(), "arg") || is_id(attr.first(), "clap"))
                    && attr.iter().any(|a| is_id(Some(a), "long"))
                {
                    if let Some(name) = attr_value(attr, "long") {
                        self.flags.insert(name);
                    } else {
                        let mut j = end + 1;
                        while j < t.len() {
                            if let Some((e, _)) = attribute(&t, j) {
                                j = e + 1;
                                continue;
                            }
                            if let Tok::Id(field) = &t[j]
                                && t.get(j + 1) == Some(&Tok::P(':'))
                                && t.get(j + 2) != Some(&Tok::P(':'))
                            {
                                self.flags.insert(field.replace('_', "-"));
                                break;
                            }
                            if matches!(t[j], Tok::P(',' | ';' | '}')) {
                                break;
                            }
                            j += 1;
                        }
                    }
                    for k in 0..attr.len() {
                        if ["alias", "visible_alias", "aliases", "visible_aliases"]
                            .iter()
                            .any(|a| is_id(attr.get(k), a))
                            && attr.get(k + 1) == Some(&Tok::P('='))
                        {
                            match attr.get(k + 2) {
                                Some(Tok::Str(s)) => {
                                    self.flags.insert(s.clone());
                                }
                                Some(Tok::P('[')) => {
                                    let e = close(attr, k + 2);
                                    for a in &attr[k + 3..e] {
                                        if let Tok::Str(s) = a {
                                            self.flags.insert(s.clone());
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                i = end + 1;
                continue;
            }
            i += 1;
        }
    }

    pub fn load(root: &Path) -> Result<Cli, String> {
        let main = root.join("crates/tachyk-cli/src/main.rs");
        if !main.is_file() {
            return Err("crates/tachyk-cli/src/main.rs: file is missing".into());
        }
        let mut cli = Cli::default();
        let mut files = Vec::new();
        rust_files(&root.join("crates/tachyk-cli/src"), &mut files);
        for f in files {
            let src = fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
            cli.parse(&src);
        }
        cli.flags.insert("help".into());
        cli.flags.insert("version".into());
        if !cli.enums.contains_key("Commands") {
            return Err("crates/tachyk-cli/src: cannot find the Commands enum".into());
        }
        Ok(cli)
    }

    pub fn find(&self, en: &str, name: &str) -> Option<&Command> {
        self.enums.get(en)?.iter().find(|c| c.names.contains(name))
    }

    pub fn render(&self) -> String {
        let mut out = String::from(
            "# CLI Command Reference\n\n\
             This page is generated from the Clap definitions in `crates/tachyk-cli/src/`.\n\
             Run `cargo xtask docs-cli` after changing CLI commands. Run\n\
             `tachyk <command> --help` for the flags of a command.\n\n\
             | Command | Subcommands |\n| --- | --- |\n",
        );
        if let Some(top) = self.enums.get("Commands") {
            for c in top {
                let mut subs = Vec::new();
                self.collect(c.children.as_deref(), "", &mut subs, 0);
                let sub = if subs.is_empty() {
                    "None".to_string()
                } else {
                    subs.iter()
                        .map(|s| format!("`{s}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                out.push_str(&format!("| `tachyk {}` | {sub} |\n", c.name));
            }
        }
        out
    }

    fn collect(&self, en: Option<&str>, prefix: &str, out: &mut Vec<String>, depth: usize) {
        if depth > 5 {
            return;
        }
        let Some(commands) = en.and_then(|e| self.enums.get(e)) else {
            return;
        };
        for c in commands {
            let path = if prefix.is_empty() {
                c.name.clone()
            } else {
                format!("{prefix} {}", c.name)
            };
            if c.name.starts_with('_') {
                continue;
            }
            out.push(path.clone());
            self.collect(c.children.as_deref(), &path, out, depth + 1);
        }
    }
}

fn parse_variants(t: &[Tok]) -> Vec<Command> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        let mut attrs: Vec<&[Tok]> = Vec::new();
        while let Some((end, a)) = attribute(t, i) {
            attrs.push(a);
            i = end + 1;
        }
        let Some(Tok::Id(variant)) = t.get(i) else {
            i += 1;
            continue;
        };
        let mut cmd = Command::default();
        let mut name = kebab(variant);
        let mut aliases = BTreeSet::new();
        for a in &attrs {
            if is_id(a.first(), "command") {
                if let Some(n) = attr_value(a, "name") {
                    name = n;
                }
                for key in ["alias", "visible_alias"] {
                    if let Some(n) = attr_value(a, key) {
                        aliases.insert(n);
                    }
                }
            }
        }
        i += 1;
        if matches!(t.get(i), Some(Tok::P('{' | '('))) {
            let end = close(t, i);
            let body = &t[i + 1..end];
            if matches!(t[i], Tok::P('{')) {
                let mut j = 0;
                while j < body.len() {
                    if let Some((e, a)) = attribute(body, j) {
                        if is_id(a.first(), "command")
                            && a.iter().any(|x| is_id(Some(x), "subcommand"))
                        {
                            let mut k = e + 1;
                            while k < body.len() && body[k] != Tok::P(':') {
                                k += 1;
                            }
                            k = (k + 1).min(body.len());
                            let start = k;
                            while k < body.len() && body[k] != Tok::P(',') {
                                k += 1;
                            }
                            cmd.children = first_type(&body[start..k]);
                        }
                        j = e + 1;
                    } else {
                        j += 1;
                    }
                }
            }
            i = end + 1;
        }
        cmd.names.insert(name.clone());
        cmd.names.extend(aliases);
        cmd.name = name;
        out.push(cmd);
    }
    out
}

fn first_type(t: &[Tok]) -> Option<String> {
    for (i, tok) in t.iter().enumerate() {
        if let Tok::Id(s) = tok {
            if ["Option", "Box", "Vec"].contains(&s.as_str()) {
                continue;
            }
            let next_is_path =
                t.get(i + 1) == Some(&Tok::P(':')) && t.get(i + 2) == Some(&Tok::P(':'));
            if !next_is_path {
                return Some(s.clone());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands_aliases_and_flags() {
        let mut cli = Cli::default();
        cli.parse(
            r##"
            // enum Commands { Fake }
            #[derive(Subcommand, Debug)]
            enum Commands {
                Serve {
                    #[arg(
                        long,
                        alias = "http",
                        value_name = "URL{}"
                    )]
                    k8s_http: Option<String>,
                },
                #[command(name = "ls", visible_alias = "list")]
                List,
                #[command(name = "ca")]
                Cert { 
                    #[command(subcommand)]
                    cmd: cert::CertCmd,
                },
            }
            "##,
        );
        assert!(cli.find("Commands", "serve").is_some());
        assert!(cli.find("Commands", "list").is_some());
        assert!(cli.find("Commands", "fake").is_none());
        assert_eq!(
            cli.find("Commands", "ca").unwrap().children.as_deref(),
            Some("CertCmd")
        );
        assert!(cli.flags.contains("k8s-http"));
        assert!(cli.flags.contains("http"));

        let mut problems = Vec::new();
        super::super::drift::check_snippet(
            &cli,
            "README.md",
            3,
            "sudo tachyk serve --k8s-http 127.0.0.1:6443 | kubectl get pods --all-namespaces",
            true,
            &mut problems,
        );
        assert!(problems.is_empty(), "{problems:?}");
        super::super::drift::check_snippet(
            &cli,
            "README.md",
            4,
            "tachyk removed --missing",
            false,
            &mut problems,
        );
        assert_eq!(problems.len(), 2, "{problems:?}");
    }
}
