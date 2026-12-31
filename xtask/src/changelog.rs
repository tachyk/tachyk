//! Collect per-change changelog fragments into the Unreleased section.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SECTIONS: [&str; 7] = [
    "Breaking Changes",
    "Added",
    "Changed",
    "Deprecated",
    "Removed",
    "Fixed",
    "Security",
];

const USAGE: &str = "usage: cargo xtask changelog [--check | [--preview] [--release <version>]]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    pub name: String,
    section: String,
    body: String,
    original: String,
}

#[derive(Default)]
struct Fences {
    open: Option<(char, usize)>,
}

impl Fences {
    // Returns true for delimiter lines and for lines inside a code fence.
    fn is_code(&mut self, line: &str) -> bool {
        let t = line.trim_start();
        let marker = t.chars().next().filter(|c| *c == '\u{0060}' || *c == '~');
        if let Some(c) = marker {
            let len = t.chars().take_while(|x| *x == c).count();
            if len >= 3 {
                match self.open {
                    None => {
                        self.open = Some((c, len));
                        return true;
                    }
                    Some((current, minimum)) => {
                        if c == current && len >= minimum && t[len..].trim().is_empty() {
                            self.open = None;
                        }
                        return true;
                    }
                }
            }
        }
        self.open.is_some()
    }
}

fn heading_level(line: &str) -> Option<usize> {
    let t = line.trim_end_matches(['\r', '\n']);
    let indent = t.len() - t.trim_start_matches(' ').len();
    if indent > 3 {
        return None;
    }
    let t = &t[indent..];
    let level = t.bytes().take_while(|b| *b == b'#').count();
    if (1..=6).contains(&level)
        && (t.len() == level || t[level..].starts_with(' ') || t[level..].starts_with('\t'))
    {
        Some(level)
    } else {
        None
    }
}

fn valid_name(name: &str) -> bool {
    name.strip_suffix(".md").is_some_and(|slug| {
        !slug.is_empty()
            && slug.split('-').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
    })
}

fn is_bullet(line: &str) -> bool {
    let t = line.trim_start_matches(' ');
    t.strip_prefix("- ")
        .is_some_and(|rest| !rest.trim().is_empty())
}

fn parse(name: &str, content: &str) -> Result<Fragment, String> {
    if !valid_name(name) {
        return Err("invalid file name; use changelog.d/<short-slug>.md with lowercase letters, digits, and single hyphens".to_string());
    }
    let normalized = content.replace("\r\n", "\n");
    if normalized
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err("fragment contains unsupported control characters".into());
    }
    let mut lines = normalized.lines();
    let first = lines.next().unwrap_or("");
    let section = first
        .strip_prefix("section:")
        .map(str::trim)
        .ok_or_else(|| {
            format!(
                "first line must be 'section: <name>' (one of: {})",
                SECTIONS.join(", ")
            )
        })?;
    if !SECTIONS.contains(&section) {
        return Err(format!(
            "invalid section '{section}' (expected one of: {})",
            SECTIONS.join(", ")
        ));
    }
    let body_lines: Vec<&str> = lines.collect();
    let mut started = false;
    let mut fences = Fences::default();
    for (i, line) in body_lines.iter().enumerate() {
        let number = i + 2;
        if !started {
            if line.trim().is_empty() {
                continue;
            }
            if !is_bullet(line) {
                return Err(format!(
                    "line {number}: entry must start with a Markdown bullet ('- ')"
                ));
            }
            started = true;
            continue;
        }
        if line.trim().is_empty() && fences.open.is_none() {
            continue;
        }
        if fences.is_code(line) {
            continue;
        }
        if heading_level(line).is_some() {
            return Err(format!(
                "line {number}: headings are not allowed in an entry; use a separate fragment for another section"
            ));
        }
        if line.starts_with("<<<<<<<") || line.starts_with(">>>>>>>") {
            return Err(format!("line {number}: unresolved merge conflict"));
        }
        let t = line.trim_start_matches(' ');
        if t.trim_end() == "-" || t == "- " {
            return Err(format!("line {number}: empty Markdown bullet"));
        }
        if !is_bullet(line) && !line.starts_with(' ') && !line.starts_with('\t') {
            return Err(format!(
                "line {number}: expected a Markdown bullet ('- ') or an indented continuation line"
            ));
        }
    }
    if !started {
        return Err("fragment contains no entry; add at least one Markdown bullet".into());
    }
    if fences.open.is_some() {
        return Err("fragment contains an unclosed code fence".into());
    }
    let body = body_lines.join("\n");
    let mut body_slice = body.as_str();
    while let Some((line, rest)) = body_slice.split_once('\n') {
        if line.trim().is_empty() {
            body_slice = rest;
        } else {
            break;
        }
    }
    Ok(Fragment {
        name: name.to_owned(),
        section: section.to_owned(),
        body: body_slice.trim_end().to_owned(),
        original: content.to_owned(),
    })
}

pub fn load(root: &Path) -> Result<Vec<Fragment>, String> {
    let dir = root.join("changelog.d");
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err("changelog.d must be a directory, not a file or symbolic link".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read changelog.d: {e}")),
    }
    let entries = fs::read_dir(&dir).map_err(|e| format!("cannot read changelog.d: {e}"))?;
    let mut paths = BTreeMap::new();
    let mut errors = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read changelog.d: {e}"))?;
        match entry.file_name().into_string() {
            Ok(name) => {
                paths.insert(name, entry.path());
            }
            Err(name) => errors.push(format!(
                "changelog.d/{}: file name is not valid UTF-8",
                name.to_string_lossy()
            )),
        }
    }
    let mut fragments = Vec::new();
    for (name, path) in paths {
        let result = (|| {
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if !meta.is_file() {
                return Err("expected a regular file, not a directory or symbolic link".into());
            }
            if name == "README.md" {
                return Ok(None);
            }
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("cannot read fragment as UTF-8: {e}"))?;
            parse(&name, &content).map(Some)
        })();
        match result {
            Ok(Some(fragment)) => fragments.push(fragment),
            Ok(None) => {}
            Err(e) => errors.push(format!("changelog.d/{name}: {e}")),
        }
    }
    if errors.is_empty() {
        Ok(fragments)
    } else {
        Err(errors.join("\n"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Release {
    version: String,
    date: String,
}

fn validate_version(input: &str) -> Result<String, String> {
    let version = input.strip_prefix('v').unwrap_or(input);
    let invalid = || {
        format!("invalid release version '{input}'; expected a version such as 0.6.0 or 0.6.0-rc.1")
    };
    let (without_build, build) = match version.split_once('+') {
        Some((a, b)) => (a, Some(b)),
        None => (version, None),
    };
    let (core, pre) = match without_build.split_once('-') {
        Some((a, b)) => (a, Some(b)),
        None => (without_build, None),
    };
    let numeric = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s.len() == 1 || !s.starts_with('0'))
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || !parts.iter().all(|p| numeric(p)) {
        return Err(invalid());
    }
    let identifiers = |s: &str| {
        s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    };
    if let Some(pre) = pre
        && (!identifiers(pre)
            || pre
                .split('.')
                .any(|p| p.bytes().all(|b| b.is_ascii_digit()) && !numeric(p)))
    {
        return Err(invalid());
    }
    if let Some(build) = build
        && !identifiers(build)
    {
        return Err(invalid());
    }
    Ok(version.to_owned())
}

fn date_from_seconds(seconds: u64) -> String {
    let mut days = seconds / 86_400;
    let leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    let mut year = 1970;
    loop {
        let length = if leap(year) { 366 } else { 365 };
        if days < length {
            break;
        }
        days -= length;
        year += 1;
    }
    let months = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 0;
    while days >= months[month] {
        days -= months[month];
        month += 1;
    }
    format!("{year:04}-{:02}-{:02}", month + 1, days + 1)
}

fn today() -> Result<String, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| date_from_seconds(d.as_secs()))
        .map_err(|e| format!("cannot determine the current date: {e}"))
}

#[derive(Default)]
struct Section {
    name: String,
    parts: Vec<String>,
}

fn clean_part(lines: &[&str]) -> Option<String> {
    let start = lines.iter().position(|l| !l.trim().is_empty())?;
    let end = lines.iter().rposition(|l| !l.trim().is_empty())?;
    Some(
        lines[start..=end]
            .iter()
            .map(|l| l.trim_end_matches('\n').trim_end_matches('\r'))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

fn merge(
    changelog: &str,
    fragments: &[Fragment],
    release: Option<&Release>,
) -> Result<String, String> {
    let mut start = None;
    let mut body_start = changelog.len();
    let mut end = changelog.len();
    let mut offset = 0;
    let mut fences = Fences::default();
    let mut count = 0;
    let mut active = false;
    for line in changelog.split_inclusive('\n') {
        if !fences.is_code(line) {
            let t = line.trim();
            if let Some(release) = release
                && t.starts_with(&format!("## [{}]", release.version))
            {
                return Err(format!(
                    "CHANGELOG.md already contains release {}",
                    release.version
                ));
            }
            if t == "## [Unreleased]" {
                count += 1;
                if start.is_none() {
                    start = Some(offset);
                    body_start = offset + line.len();
                    active = true;
                }
            } else if active && heading_level(line).is_some_and(|l| l <= 2) {
                end = offset;
                active = false;
            }
        }
        offset += line.len();
    }
    let Some(start) = start else {
        return Err("CHANGELOG.md: missing '## [Unreleased]' section".into());
    };
    if count != 1 {
        return Err("CHANGELOG.md: multiple '## [Unreleased]' sections".into());
    }
    if fragments.is_empty() && release.is_none() {
        return Ok(changelog.to_owned());
    }

    let mut intro: Vec<&str> = Vec::new();
    let mut sections: Vec<Section> = Vec::new();
    let mut current: Option<(String, Vec<&str>)> = None;
    let flush = |current: &mut Option<(String, Vec<&str>)>, sections: &mut Vec<Section>| {
        if let Some((name, lines)) = current.take() {
            let part = clean_part(&lines);
            if let Some(existing) = sections.iter_mut().find(|s| s.name == name) {
                if let Some(part) = part {
                    existing.parts.push(part);
                }
            } else {
                sections.push(Section {
                    name,
                    parts: part.into_iter().collect(),
                });
            }
        }
    };
    let mut fences = Fences::default();
    for line in changelog[body_start..end].split_inclusive('\n') {
        if !fences.is_code(line) && heading_level(line) == Some(3) {
            flush(&mut current, &mut sections);
            let name = line.trim()[3..].trim().to_owned();
            current = Some((name, Vec::new()));
        } else if let Some((_, lines)) = current.as_mut() {
            lines.push(line);
        } else {
            intro.push(line);
        }
    }
    flush(&mut current, &mut sections);

    let mut ordered: Vec<&Fragment> = fragments.iter().collect();
    ordered.sort_by(|a, b| {
        let rank = |f: &Fragment| SECTIONS.iter().position(|s| *s == f.section);
        rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name))
    });
    for fragment in ordered {
        if let Some(section) = sections.iter_mut().find(|s| s.name == fragment.section) {
            section.parts.push(fragment.body.clone());
        } else {
            sections.push(Section {
                name: fragment.section.clone(),
                parts: vec![fragment.body.clone()],
            });
        }
    }
    sections.sort_by_key(|s| {
        SECTIONS
            .iter()
            .position(|name| *name == s.name)
            .unwrap_or(SECTIONS.len())
    });

    let intro = clean_part(&intro);
    if release.is_some() && intro.is_none() && sections.iter().all(|s| s.parts.is_empty()) {
        return Err("CHANGELOG.md: no unreleased changes to release".into());
    }

    let mut result = String::new();
    result.push_str("## [Unreleased]\n\n");
    if let Some(release) = release {
        result.push_str(&format!("## [{}] - {}\n\n", release.version, release.date));
    }
    if let Some(intro) = intro {
        result.push_str(&intro);
        result.push_str("\n\n");
    }
    for section in sections {
        result.push_str(&format!("### {}\n\n", section.name));
        if !section.parts.is_empty() {
            result.push_str(&section.parts.join("\n"));
            result.push_str("\n\n");
        }
    }
    let suffix = &changelog[end..];
    if suffix.is_empty() {
        result.truncate(result.trim_end_matches('\n').len());
        result.push('\n');
    }
    if changelog.contains("\r\n")
        && changelog
            .find('\n')
            .is_some_and(|i| i > 0 && changelog.as_bytes()[i - 1] == b'\r')
    {
        result = result.replace('\n', "\r\n");
    }
    let mut output = String::with_capacity(changelog.len() + result.len());
    output.push_str(&changelog[..start]);
    output.push_str(&result);
    output.push_str(suffix);
    Ok(output)
}

fn read_changelog(root: &Path) -> Result<String, String> {
    let path = root.join("CHANGELOG.md");
    let meta = fs::symlink_metadata(&path).map_err(|e| format!("cannot read CHANGELOG.md: {e}"))?;
    if !meta.is_file() {
        return Err("CHANGELOG.md must be a regular file".into());
    }
    fs::read_to_string(&path).map_err(|e| format!("cannot read CHANGELOG.md: {e}"))
}

pub fn validate(root: &Path) -> Result<usize, String> {
    let fragments = load(root)?;
    let changelog = read_changelog(root)?;
    merge(&changelog, &fragments, None)?;
    Ok(fragments.len())
}

fn replace_file(path: &Path, temp: &Path, content: &str) -> Result<(), String> {
    let permissions = fs::metadata(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?
        .permissions();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp)
        .map_err(|e| format!("cannot create {}: {e}", temp.display()))?;
    let result = (|| {
        file.write_all(content.as_bytes())?;
        file.set_permissions(permissions)?;
        file.sync_all()?;
        fs::rename(temp, path)
    })();
    result.map_err(|e| {
        let _ = fs::remove_file(temp);
        format!("cannot write {}: {e}", path.display())
    })
}

fn apply(root: &Path, original: &str, output: &str, fragments: &[Fragment]) -> Result<(), String> {
    if read_changelog(root)? != original {
        return Err(
            "CHANGELOG.md changed while collecting fragments; no files were written".into(),
        );
    }
    if load(root)? != fragments {
        return Err(
            "changelog fragments changed while collecting them; no files were written".into(),
        );
    }
    let path: PathBuf = root.join("CHANGELOG.md");
    let temp = root.join(format!(".CHANGELOG.md.{}.tmp", std::process::id()));
    replace_file(&path, &temp, output)?;
    let mut errors = Vec::new();
    for fragment in fragments {
        let path = root.join("changelog.d").join(&fragment.name);
        match fs::read_to_string(&path) {
            Ok(content) if content == fragment.original => {
                if let Err(e) = fs::remove_file(&path) {
                    errors.push(format!("changelog.d/{}: {e}", fragment.name));
                }
            }
            Ok(_) => errors.push(format!(
                "changelog.d/{}: changed after the merge and was kept",
                fragment.name
            )),
            Err(e) => errors.push(format!("changelog.d/{}: {e}", fragment.name)),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "CHANGELOG.md was updated, but some fragments were not deleted; review them before running the command again:\n{}",
            errors.join("\n")
        ))
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    check: bool,
    preview: bool,
    release: Option<String>,
    help: bool,
}

fn options(args: &[String]) -> Result<Options, String> {
    let mut out = Options::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--check" if !out.check => out.check = true,
            "--preview" if !out.preview => out.preview = true,
            "--help" | "-h" if args.len() == 1 => out.help = true,
            "--release" if out.release.is_none() => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--release requires a version".to_owned())?;
                out.release = Some(validate_version(value)?);
            }
            _ if arg.starts_with("--release=") && out.release.is_none() => {
                out.release = Some(validate_version(&arg["--release=".len()..])?);
            }
            _ => return Err(format!("unexpected argument '{arg}'")),
        }
        i += 1;
    }
    if out.check && (out.preview || out.release.is_some()) {
        return Err("--check cannot be combined with --preview or --release".into());
    }
    Ok(out)
}

pub fn check(root: &Path) -> bool {
    match validate(root) {
        Ok(count) => {
            println!("changelog: {count} valid fragment(s)");
            true
        }
        Err(e) => {
            eprintln!("changelog: {e}");
            false
        }
    }
}

fn execute(root: &Path, args: &[String]) -> Result<(), String> {
    let opts = options(args).map_err(|e| format!("{e}\n{USAGE}"))?;
    if opts.help {
        println!("{USAGE}");
        return Ok(());
    }
    if opts.check {
        return if check(root) {
            Ok(())
        } else {
            Err("fragment validation failed".into())
        };
    }
    let fragments = load(root)?;
    let original = read_changelog(root)?;
    let release = match opts.release {
        Some(version) => Some(Release {
            version,
            date: today()?,
        }),
        None => None,
    };
    let output = merge(&original, &fragments, release.as_ref())?;
    if opts.preview {
        print!("{output}");
        return Ok(());
    }
    if fragments.is_empty() && release.is_none() {
        println!("changelog: no fragments to merge");
        return Ok(());
    }
    apply(root, &original, &output, &fragments)?;
    match release {
        Some(release) => println!(
            "changelog: merged {} fragment(s) and prepared release {} ({})",
            fragments.len(),
            release.version,
            release.date
        ),
        None => println!(
            "changelog: merged {} fragment(s) into CHANGELOG.md",
            fragments.len()
        ),
    }
    Ok(())
}

pub fn run(root: &Path, args: &[String]) -> bool {
    match execute(root, args) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("changelog: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "# Changelog\n\nIntro.\n\n## [Unreleased]\n\n### Fixed\n\n- Existing fix.\n\n### Added\n- Existing feature.\n\n### Fixed\n\n- Another existing fix.\n\n## [0.5.0] - 2026-12-28\n\n### Added\n\n- Old feature.\n";

    fn frag(name: &str, section: &str, body: &str) -> Fragment {
        parse(name, &format!("section: {section}\n\n{body}")).unwrap()
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("xtask-changelog-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("changelog.d")).unwrap();
            fs::write(dir.join("CHANGELOG.md"), BASE).unwrap();
            fs::write(dir.join("changelog.d/README.md"), "# Changelog fragments\n").unwrap();
            Self(dir)
        }

        fn put(&self, name: &str, content: &str) {
            fs::write(self.0.join("changelog.d").join(name), content).unwrap();
        }

        fn changelog(&self) -> String {
            fs::read_to_string(self.0.join("CHANGELOG.md")).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_all_sections_and_multiline_entries() {
        for section in SECTIONS {
            let f = parse(
                "example-change.md",
                &format!("section: {section}\r\n\r\n- First.\r\n  Continued.\r\n  - Nested.\r\n- Second.\r\n"),
            )
            .unwrap();
            assert_eq!(f.section, section);
            assert_eq!(f.body, "- First.\n  Continued.\n  - Nested.\n- Second.");
        }
        let body = "- Example:\n\n  \u{60}\u{60}\u{60}\n  # comment\n  \u{60}\u{60}\u{60}";
        assert_eq!(frag("code.md", "Added", body).body, body);
    }

    #[test]
    fn rejects_invalid_sections_and_names_allowed_ones() {
        for section in ["Fixedd", "fixed", "", "Security issues"] {
            let e = parse("bad.md", &format!("section: {section}\n\n- Entry.\n")).unwrap_err();
            assert!(e.contains(&format!("invalid section '{section}'")), "{e}");
            assert!(e.contains(
                "Breaking Changes, Added, Changed, Deprecated, Removed, Fixed, Security"
            ));
        }
    }

    #[test]
    fn rejects_malformed_fragments() {
        for content in [
            "",
            "\nsection: Added\n- Entry.",
            "Added\n- Entry.",
            "section: Added",
            "section: Added\n\n",
            "section: Added\nNot a bullet.",
            "section: Added\n- ",
            "section: Added\n- Entry.\n- ",
            "section: Added\n- Entry.\n\n### Fixed\n- Other.",
            "section: Added\n- Entry.\n## [1.0.0]",
            "section: Added\n- Entry.\nUnindented paragraph.",
            "section: Added\n- Entry.\n  ~~~",
            "section: Added\n- Entry.\n<<<<<<< HEAD",
        ] {
            assert!(parse("bad.md", content).is_err(), "{content:?}");
        }
        for name in [
            "Bad.md",
            "bad.txt",
            ".md",
            "-bad.md",
            "bad-.md",
            "two--parts.md",
            "two_parts.md",
        ] {
            assert!(parse(name, "section: Added\n- Entry.").is_err(), "{name}");
        }
    }

    #[test]
    fn merges_into_ordered_sections_and_preserves_history() {
        let fragments = vec![
            frag("z-fix.md", "Fixed", "- Z fix."),
            frag("new.md", "Security", "- Security update."),
            frag("a-fix.md", "Fixed", "- A fix."),
            frag("feature.md", "Added", "- New feature."),
        ];
        let out = merge(BASE, &fragments, None).unwrap();
        let expected = "# Changelog\n\nIntro.\n\n## [Unreleased]\n\n### Added\n\n- Existing feature.\n- New feature.\n\n### Fixed\n\n- Existing fix.\n- Another existing fix.\n- A fix.\n- Z fix.\n\n### Security\n\n- Security update.\n\n## [0.5.0] - 2026-12-28\n\n### Added\n\n- Old feature.\n";
        assert_eq!(out, expected);
        let reversed: Vec<_> = fragments.into_iter().rev().collect();
        assert_eq!(merge(BASE, &reversed, None).unwrap(), expected);
    }

    #[test]
    fn preserves_legacy_sections_introductions_and_fenced_content() {
        let base = "# Changelog\n\n## [Unreleased]\n\nUpgrade notes.\n\n### Documentation\n\n- Legacy docs.\n\n### Changed\n\n- Change:\n\n  ~~~text\n  ## not a release\n  ### not a section\n  ~~~\n";
        let out = merge(base, &[frag("new.md", "Added", "- New.\n")], None).unwrap();
        assert!(out.contains("## [Unreleased]\n\nUpgrade notes.\n\n### Added\n\n- New."));
        assert!(out.contains("  ~~~\n\n"));
        assert!(out.contains("  ## not a release\n  ### not a section"));
        assert!(out.ends_with("### Documentation\n\n- Legacy docs.\n"));
    }

    #[test]
    fn no_fragments_leave_changelog_unchanged() {
        assert_eq!(merge(BASE, &[], None).unwrap(), BASE);
        let f = Fixture::new("empty");
        execute(&f.0, &[]).unwrap();
        assert_eq!(f.changelog(), BASE);
    }

    #[test]
    fn rejects_missing_or_duplicate_unreleased_sections() {
        let f = [frag("a.md", "Added", "- A.")];
        assert!(
            merge("# Changelog\n", &f, None)
                .unwrap_err()
                .contains("missing")
        );
        assert!(
            merge("## [Unreleased]\n\n## [Unreleased]\n", &f, None)
                .unwrap_err()
                .contains("multiple")
        );
    }

    #[test]
    fn creates_release_and_fresh_unreleased_section() {
        let release = Release {
            version: validate_version("v0.6.0").unwrap(),
            date: date_from_seconds(1_798_588_800),
        };
        assert_eq!(release.date, "2026-12-30");
        let out = merge(BASE, &[frag("a.md", "Added", "- New.")], Some(&release)).unwrap();
        assert!(out.contains(
            "## [Unreleased]\n\n## [0.6.0] - 2026-12-30\n\n### Added\n\n- Existing feature.\n- New."
        ));
        assert!(out.ends_with("## [0.5.0] - 2026-12-28\n\n### Added\n\n- Old feature.\n"));
        assert!(
            merge(&out, &[], Some(&release))
                .unwrap_err()
                .contains("already contains release")
        );
        let next = Release {
            version: "0.7.0".into(),
            date: "2027-01-01".into(),
        };
        assert!(
            merge(&out, &[], Some(&next))
                .unwrap_err()
                .contains("no unreleased changes")
        );
        assert!(
            merge(BASE, &[], Some(&next))
                .unwrap()
                .contains("## [0.7.0] - 2027-01-01")
        );
    }

    #[test]
    fn validates_versions_and_calculates_dates() {
        assert_eq!(validate_version("0.6.0").unwrap(), "0.6.0");
        assert_eq!(
            validate_version("1.0.0-rc.1+build.2").unwrap(),
            "1.0.0-rc.1+build.2"
        );
        for bad in [
            "", "1", "1.2", "1.2.3.4", "01.2.3", "1.2.x", "1.2.3-", "1.2.3-01", "1.2.3\n", "1.2.3+",
        ] {
            assert!(validate_version(bad).is_err(), "{bad:?}");
        }
        assert_eq!(date_from_seconds(0), "1970-01-01");
        assert_eq!(date_from_seconds(951_782_400), "2000-02-29");
        assert_eq!(date_from_seconds(1_798_502_400), "2026-12-29");
    }

    #[test]
    fn writes_changelog_then_removes_only_fragments() {
        let f = Fixture::new("write");
        f.put("fix-network.md", "section: Fixed\n\n- Fixed network.\n");
        execute(&f.0, &args(&["--check"])).unwrap();
        execute(&f.0, &args(&["--preview"])).unwrap();
        execute(&f.0, &args(&["--preview", "--release", "0.6.0"])).unwrap();
        assert_eq!(f.changelog(), BASE);
        assert!(f.0.join("changelog.d/fix-network.md").exists());

        execute(&f.0, &[]).unwrap();
        let written = f.changelog();
        assert!(written.contains("- Another existing fix.\n- Fixed network."));
        assert!(!f.0.join("changelog.d/fix-network.md").exists());
        assert!(f.0.join("changelog.d/README.md").exists());
        execute(&f.0, &[]).unwrap();
        assert_eq!(f.changelog(), written);

        f.put("next.md", "section: Added\n\n- Next.\n");
        execute(&f.0, &args(&["--release=0.6.0"])).unwrap();
        assert!(
            f.changelog()
                .contains(&format!("## [0.6.0] - {}", today().unwrap()))
        );
        assert!(!f.0.join("changelog.d/next.md").exists());
    }

    #[test]
    fn invalid_fragment_prevents_all_writes() {
        let f = Fixture::new("invalid");
        f.put("a.md", "section: Added\n\n- Good.\n");
        f.put("b.md", "section: Unknown\n\n- Bad.\n");
        f.put("notes.txt", "Unexpected.\n");
        let errors = load(&f.0).unwrap_err();
        assert!(errors.contains("changelog.d/b.md"));
        assert!(errors.contains("changelog.d/notes.txt"));
        assert!(execute(&f.0, &[]).is_err());
        assert_eq!(f.changelog(), BASE);
        assert!(f.0.join("changelog.d/a.md").exists());
    }

    #[test]
    fn detects_concurrent_changes_before_writing() {
        let f = Fixture::new("concurrent");
        f.put("a.md", "section: Added\n\n- Good.\n");
        let fragments = load(&f.0).unwrap();
        let output = merge(BASE, &fragments, None).unwrap();
        f.put("a.md", "section: Added\n\n- Edited.\n");
        assert!(apply(&f.0, BASE, &output, &fragments).is_err());
        assert_eq!(f.changelog(), BASE);
        assert!(f.0.join("changelog.d/a.md").exists());
    }

    #[test]
    fn parses_command_options() {
        assert_eq!(options(&[]).unwrap(), Options::default());
        assert!(options(&args(&["--check"])).unwrap().check);
        let o = options(&args(&["--release", "0.6.0", "--preview"])).unwrap();
        assert!(o.preview);
        assert_eq!(o.release.as_deref(), Some("0.6.0"));
        for bad in [
            vec!["--release"],
            vec!["--check", "--preview"],
            vec!["--check", "--release", "0.6.0"],
            vec!["--unknown"],
            vec!["--preview", "--preview"],
        ] {
            assert!(options(&args(&bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn handles_missing_directory_and_subdirectories() {
        let f = Fixture::new("directory");
        fs::create_dir(f.0.join("changelog.d/nested")).unwrap();
        assert!(load(&f.0).unwrap_err().contains("expected a regular file"));
        fs::remove_dir_all(f.0.join("changelog.d")).unwrap();
        assert!(load(&f.0).unwrap().is_empty());
    }
}
