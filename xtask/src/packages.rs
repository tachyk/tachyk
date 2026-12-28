//! Package-manager metadata generation and packaging checks.
//!
//! `cargo xtask render-packages --version <v> --checksums <file>` rewrites the
//! Homebrew formula, the Nix flake version, and the Debian and RPM metadata
//! from a release `SHA256SUMS` file.
//!
//! `cargo xtask packages-check` verifies that the committed packaging files
//! match `packaging/checksums.txt` and that the installer, systemd unit, and
//! package metadata are well formed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const FORMULA: &str = "packaging/homebrew/tachyk.rb";
const FLAKE: &str = "flake.nix";
const DEB_CONTROL: &str = "packaging/deb/control";
const RPM_SPEC: &str = "packaging/rpm/tachyk.spec";
const SYSTEMD: &str = "packaging/systemd/tachyk.service";
const INSTALL: &str = "packaging/install.sh";
const ROOT_INSTALL: &str = "install.sh";
const CHECKSUMS: &str = "packaging/checksums.txt";
const CLI_MANIFEST: &str = "crates/tachyk-cli/Cargo.toml";

const PLATFORMS: [(&str, &str); 4] = [
    ("darwin-aarch64", "darwin_arm"),
    ("darwin-x86_64", "darwin_intel"),
    ("linux-aarch64", "linux_arm"),
    ("linux-x86_64", "linux_intel"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseChecksums {
    pub version: String,
    pub sums: BTreeMap<String, String>,
}

/// Strips a leading `v` and rejects versions that are not safe in file names.
pub fn normalize_version(input: &str) -> Result<String, String> {
    let version = input.strip_prefix('v').unwrap_or(input);
    if version.is_empty() {
        return Err("version is empty".into());
    }
    if !version
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
    {
        return Err(format!("invalid version `{input}`"));
    }
    if !version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return Err(format!("invalid version `{input}`"));
    }
    Ok(version.to_string())
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// Parses `sha256sum` output and keeps the four release tarballs for `version`.
pub fn parse_checksums(text: &str, version: &str) -> Result<BTreeMap<String, String>, String> {
    let mut sums = BTreeMap::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next() else {
            return Err(format!("checksum line {} has no file name", lineno + 1));
        };
        if !is_sha256(hash) {
            return Err(format!(
                "checksum line {} is not a SHA-256 digest",
                lineno + 1
            ));
        }
        let name = name.trim_start_matches('*').trim_start_matches("./");
        let Some(file) = name.rsplit('/').next() else {
            continue;
        };
        for (platform, _) in PLATFORMS {
            let expected = format!("tachyk-v{version}-{platform}.tar.gz");
            let expected_bare = format!("tachyk-{version}-{platform}.tar.gz");
            if file == expected || file == expected_bare {
                sums.insert(platform.to_string(), hash.to_ascii_lowercase());
            }
        }
    }
    Ok(sums)
}

pub fn load_checksums(
    version: &str,
    checksums: &Path,
    darwin_checksums: Option<&Path>,
) -> Result<ReleaseChecksums, String> {
    let version = normalize_version(version)?;
    let mut text = fs::read_to_string(checksums)
        .map_err(|e| format!("cannot read {}: {e}", checksums.display()))?;
    let sibling = checksums
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("SHA256SUMS-darwin");
    let darwin = darwin_checksums.map(Path::to_path_buf).or_else(|| {
        if sibling.is_file() && sibling != checksums {
            Some(sibling)
        } else {
            None
        }
    });
    if let Some(path) = darwin {
        let extra = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        text.push('\n');
        text.push_str(&extra);
    }
    let sums = parse_checksums(&text, &version)?;
    for (platform, _) in PLATFORMS {
        if !sums.contains_key(platform) {
            return Err(format!(
                "missing checksum for tachyk-v{version}-{platform}.tar.gz"
            ));
        }
    }
    Ok(ReleaseChecksums { version, sums })
}

pub fn render_formula(release: &ReleaseChecksums) -> String {
    let v = &release.version;
    let sum = |platform: &str| release.sums.get(platform).map(String::as_str).unwrap_or("");
    format!(
        r##"class Tachyk < Formula
  desc "RAM-first, Kubernetes-compatible container orchestrator"
  homepage "https://tachyk.dev"
  version "{v}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/tachyk/tachyk/releases/download/v{v}/tachyk-v{v}-darwin-aarch64.tar.gz"
      sha256 "{darwin_arm}"
    end
    on_intel do
      url "https://github.com/tachyk/tachyk/releases/download/v{v}/tachyk-v{v}-darwin-x86_64.tar.gz"
      sha256 "{darwin_intel}"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/tachyk/tachyk/releases/download/v{v}/tachyk-v{v}-linux-aarch64.tar.gz"
      sha256 "{linux_arm}"
    end
    on_intel do
      url "https://github.com/tachyk/tachyk/releases/download/v{v}/tachyk-v{v}-linux-x86_64.tar.gz"
      sha256 "{linux_intel}"
    end
  end

  def install
    bin.install "tachyk"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/tachyk --version")
  end
end
"##,
        darwin_arm = sum("darwin-aarch64"),
        darwin_intel = sum("darwin-x86_64"),
        linux_arm = sum("linux-aarch64"),
        linux_intel = sum("linux-x86_64"),
    )
}

fn replace_prefixed_version(text: &str, prefix: &str, version: &str) -> Result<String, String> {
    let mut found = false;
    let mut out = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with(prefix) {
            let indent_len = line.len() - line.trim_start().len();
            let indent = &line[..indent_len];
            if prefix == "version = " {
                out.push_str(&format!(
                    "{indent}version = \"{version}\"; # tachyk-package-version\n"
                ));
            } else {
                out.push_str(&format!("{indent}{prefix}{version}\n"));
            }
            found = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !found {
        return Err(format!("no line starting with `{prefix}`"));
    }
    Ok(out)
}

pub fn render_flake(existing: &str, version: &str) -> Result<String, String> {
    let marker = "# tachyk-package-version";
    let mut found = false;
    let mut out = String::new();
    for line in existing.lines() {
        if line.contains(marker) {
            let indent_len = line.len() - line.trim_start().len();
            let indent = &line[..indent_len];
            out.push_str(&format!(
                "{indent}version = \"{version}\"; # tachyk-package-version\n"
            ));
            found = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !found {
        return Err("flake.nix has no tachyk-package-version marker".into());
    }
    Ok(out)
}

pub fn render_deb_control(existing: &str, version: &str) -> Result<String, String> {
    replace_prefixed_version(existing, "Version: ", version)
}

pub fn render_rpm_spec(existing: &str, version: &str) -> Result<String, String> {
    replace_prefixed_version(existing, "Version: ", version)
}

struct Rendered {
    formula: String,
    flake: String,
    deb: String,
    rpm: String,
}

fn render_all(root: &Path, release: &ReleaseChecksums) -> Result<Rendered, String> {
    let flake =
        fs::read_to_string(root.join(FLAKE)).map_err(|e| format!("cannot read {FLAKE}: {e}"))?;
    let deb = fs::read_to_string(root.join(DEB_CONTROL))
        .map_err(|e| format!("cannot read {DEB_CONTROL}: {e}"))?;
    let rpm = fs::read_to_string(root.join(RPM_SPEC))
        .map_err(|e| format!("cannot read {RPM_SPEC}: {e}"))?;
    Ok(Rendered {
        formula: render_formula(release),
        flake: render_flake(&flake, &release.version)?,
        deb: render_deb_control(&deb, &release.version)?,
        rpm: render_rpm_spec(&rpm, &release.version)?,
    })
}

fn write_rendered(root: &Path, rendered: &Rendered) -> Result<(), String> {
    for (rel, contents) in [
        (FORMULA, rendered.formula.as_str()),
        (FLAKE, rendered.flake.as_str()),
        (DEB_CONTROL, rendered.deb.as_str()),
        (RPM_SPEC, rendered.rpm.as_str()),
    ] {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        fs::write(&path, contents).map_err(|e| format!("cannot write {rel}: {e}"))?;
        println!("render-packages: wrote {rel}");
    }
    Ok(())
}

fn check_rendered(root: &Path, rendered: &Rendered) -> Vec<String> {
    let mut problems = Vec::new();
    for (rel, contents) in [
        (FORMULA, rendered.formula.as_str()),
        (FLAKE, rendered.flake.as_str()),
        (DEB_CONTROL, rendered.deb.as_str()),
        (RPM_SPEC, rendered.rpm.as_str()),
    ] {
        match fs::read_to_string(root.join(rel)) {
            Ok(actual) if actual == contents => {}
            Ok(_) => problems.push(format!(
                "{rel} does not match the output of render-packages"
            )),
            Err(e) => problems.push(format!("cannot read {rel}: {e}")),
        }
    }
    problems
}

fn arg_value<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args
                .get(i + 1)
                .map(|v| Some(v.as_str()))
                .ok_or_else(|| format!("{name} requires a value"));
        }
        if let Some(rest) = args[i].strip_prefix(&format!("{name}=")) {
            return Ok(Some(rest));
        }
        i += 1;
    }
    Ok(None)
}

pub fn render_packages(root: &Path, args: &[String]) -> bool {
    let version = match arg_value(args, "--version") {
        Ok(Some(v)) => v.to_string(),
        Ok(None) => {
            eprintln!("render-packages: --version <v> is required");
            return false;
        }
        Err(e) => {
            eprintln!("render-packages: {e}");
            return false;
        }
    };
    let checksums = match arg_value(args, "--checksums") {
        Ok(Some(v)) => PathBuf::from(v),
        Ok(None) => {
            eprintln!("render-packages: --checksums <file> is required");
            return false;
        }
        Err(e) => {
            eprintln!("render-packages: {e}");
            return false;
        }
    };
    let darwin = match arg_value(args, "--darwin-checksums") {
        Ok(v) => v.map(PathBuf::from),
        Err(e) => {
            eprintln!("render-packages: {e}");
            return false;
        }
    };
    let check_only = args.iter().any(|a| a == "--check");
    let checksums = if checksums.is_absolute() {
        checksums
    } else {
        root.join(checksums)
    };
    let darwin = darwin.map(|p| if p.is_absolute() { p } else { root.join(p) });
    let release = match load_checksums(&version, &checksums, darwin.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("render-packages: {e}");
            return false;
        }
    };
    let rendered = match render_all(root, &release) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("render-packages: {e}");
            return false;
        }
    };
    if check_only {
        let problems = check_rendered(root, &rendered);
        for p in &problems {
            eprintln!("render-packages: {p}");
        }
        if problems.is_empty() {
            println!(
                "render-packages: packaging metadata matches v{}",
                release.version
            );
            true
        } else {
            false
        }
    } else {
        match write_rendered(root, &rendered) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("render-packages: {e}");
                false
            }
        }
    }
}

fn command_ok(program: &str, args: &[&str]) -> Option<bool> {
    match Command::new(program).args(args).output() {
        Ok(out) => Some(out.status.success()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(false),
    }
}

fn validate_formula(text: &str, problems: &mut Vec<String>) {
    for needle in [
        "class Tachyk < Formula",
        "def install",
        "bin.install \"tachyk\"",
        "test do",
        "tachyk --version",
        "on_macos do",
        "on_linux do",
        "on_arm do",
        "on_intel do",
    ] {
        if !text.contains(needle) {
            problems.push(format!("{FORMULA}: missing `{needle}`"));
        }
    }
    let hashes = text
        .lines()
        .filter(|l| l.trim_start().starts_with("sha256 "))
        .count();
    if hashes != 4 {
        problems.push(format!(
            "{FORMULA}: expected 4 sha256 lines, found {hashes}"
        ));
    }
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("sha256 ") {
            let hash = rest.trim().trim_matches('"');
            if !is_sha256(hash) {
                problems.push(format!("{FORMULA}: invalid sha256 `{hash}`"));
            }
        }
    }
    if !text.trim_end().ends_with("end") {
        problems.push(format!("{FORMULA}: formula does not end with `end`"));
    }
}

fn validate_flake(text: &str, problems: &mut Vec<String>) {
    for system in [
        "x86_64-linux",
        "aarch64-linux",
        "x86_64-darwin",
        "aarch64-darwin",
    ] {
        if !text.contains(system) {
            problems.push(format!("{FLAKE}: missing system {system}"));
        }
    }
    if !text.contains("rustPlatform.buildRustPackage") {
        problems.push(format!("{FLAKE}: missing rustPlatform.buildRustPackage"));
    }
    if !text.contains("cargoLock.lockFile") {
        problems.push(format!("{FLAKE}: missing cargoLock.lockFile"));
    }
    let opens = text.chars().filter(|c| *c == '{').count();
    let closes = text.chars().filter(|c| *c == '}').count();
    if opens != closes {
        problems.push(format!(
            "{FLAKE}: unbalanced braces ({opens} open, {closes} close)"
        ));
    }
}

fn validate_deb(text: &str, problems: &mut Vec<String>) {
    for field in [
        "Package: tachyk",
        "Version: ",
        "Maintainer: ",
        "Architecture: ",
        "Description: ",
    ] {
        if !text.lines().any(|l| l.starts_with(field)) {
            problems.push(format!("{DEB_CONTROL}: missing `{field}`"));
        }
    }
}

fn validate_rpm(text: &str, problems: &mut Vec<String>) {
    for field in [
        "Name: tachyk",
        "Version: ",
        "Release: ",
        "License: ",
        "%files",
    ] {
        if !text.lines().any(|l| l.starts_with(field)) {
            problems.push(format!("{RPM_SPEC}: missing `{field}`"));
        }
    }
    if !text.contains("/usr/bin/tachyk") {
        problems.push(format!("{RPM_SPEC}: missing /usr/bin/tachyk"));
    }
}

fn validate_systemd(text: &str, problems: &mut Vec<String>) {
    for needle in [
        "[Unit]",
        "[Service]",
        "[Install]",
        "ExecStart=/usr/bin/tachyk serve",
        "WantedBy=multi-user.target",
    ] {
        if !text.contains(needle) {
            problems.push(format!("{SYSTEMD}: missing `{needle}`"));
        }
    }
}

fn validate_install(root: &Path, problems: &mut Vec<String>) {
    let path = root.join(INSTALL);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            problems.push(format!("cannot read {INSTALL}: {e}"));
            return;
        }
    };
    if !text.starts_with("#!/bin/sh\n") {
        problems.push(format!("{INSTALL}: missing POSIX shebang"));
    }
    for needle in [
        "--version",
        "--verify-cosign",
        "--install-dir",
        "certificate-identity-regexp",
        "https://token.actions.githubusercontent.com",
        "tachyk/tachyk",
        "release\\.yml",
    ] {
        if !text.contains(needle) {
            problems.push(format!("{INSTALL}: missing `{needle}`"));
        }
    }
    if text.contains("eval ") {
        problems.push(format!("{INSTALL}: contains eval"));
    }
    match fs::read_to_string(root.join(ROOT_INSTALL)) {
        Ok(root_text) if root_text == text => {}
        Ok(_) => problems.push(format!(
            "{ROOT_INSTALL} differs from {INSTALL}; keep the two installers identical"
        )),
        Err(e) => problems.push(format!("cannot read {ROOT_INSTALL}: {e}")),
    }
    match command_ok("sh", &["-n", path.to_str().unwrap_or(INSTALL)]) {
        Some(true) => {}
        Some(false) => problems.push(format!("{INSTALL}: sh -n failed")),
        None => problems.push("sh is not available".into()),
    }
    match command_ok(
        "shellcheck",
        &["-s", "sh", path.to_str().unwrap_or(INSTALL)],
    ) {
        Some(true) | None => {}
        Some(false) => problems.push(format!("{INSTALL}: shellcheck failed")),
    }
}

fn validate_cargo_metadata(root: &Path, problems: &mut Vec<String>) {
    let text = match fs::read_to_string(root.join(CLI_MANIFEST)) {
        Ok(t) => t,
        Err(e) => {
            problems.push(format!("cannot read {CLI_MANIFEST}: {e}"));
            return;
        }
    };
    if !text.contains("[package.metadata.deb]") {
        problems.push(format!("{CLI_MANIFEST}: missing [package.metadata.deb]"));
    }
    if !text.contains("[package.metadata.generate-rpm]") {
        problems.push(format!(
            "{CLI_MANIFEST}: missing [package.metadata.generate-rpm]"
        ));
    }
    if !text.contains("packaging/systemd/tachyk.service") {
        problems.push(format!(
            "{CLI_MANIFEST}: package metadata does not install the systemd unit"
        ));
    }
}

fn external_syntax(root: &Path, problems: &mut Vec<String>) {
    let formula = root.join(FORMULA);
    match command_ok("ruby", &["-c", formula.to_str().unwrap_or(FORMULA)]) {
        Some(true) | None => {}
        Some(false) => problems.push(format!("{FORMULA}: ruby -c failed")),
    }
    let flake = root.join(FLAKE);
    match command_ok(
        "nix-instantiate",
        &["--parse", flake.to_str().unwrap_or(FLAKE)],
    ) {
        Some(true) | None => {}
        Some(false) => problems.push(format!("{FLAKE}: nix-instantiate --parse failed")),
    }
}

pub fn check(root: &Path) -> bool {
    let mut problems = Vec::new();
    let checksums = root.join(CHECKSUMS);
    match fs::read_to_string(&checksums) {
        Ok(text) => {
            let version = text.lines().find_map(|line| {
                let name = line.split_whitespace().nth(1)?;
                let name = name.trim_start_matches('*').trim_start_matches("./");
                let file = name.rsplit('/').next()?;
                let rest = file
                    .strip_prefix("tachyk-v")
                    .or_else(|| file.strip_prefix("tachyk-"))?;
                let version = rest
                    .split("-linux-")
                    .next()
                    .filter(|v| *v != rest)
                    .or_else(|| rest.split("-darwin-").next().filter(|v| *v != rest))?;
                Some(version.to_string())
            });
            match version {
                Some(version) => match load_checksums(&version, &checksums, None) {
                    Ok(release) => match render_all(root, &release) {
                        Ok(rendered) => problems.extend(check_rendered(root, &rendered)),
                        Err(e) => problems.push(e),
                    },
                    Err(e) => problems.push(e),
                },
                None => problems.push(format!("{CHECKSUMS}: cannot determine release version")),
            }
        }
        Err(e) => problems.push(format!("cannot read {CHECKSUMS}: {e}")),
    }

    if let Ok(text) = fs::read_to_string(root.join(FORMULA)) {
        validate_formula(&text, &mut problems);
    } else {
        problems.push(format!("{FORMULA}: missing"));
    }
    if let Ok(text) = fs::read_to_string(root.join(FLAKE)) {
        validate_flake(&text, &mut problems);
    } else {
        problems.push(format!("{FLAKE}: missing"));
    }
    if let Ok(text) = fs::read_to_string(root.join(DEB_CONTROL)) {
        validate_deb(&text, &mut problems);
    } else {
        problems.push(format!("{DEB_CONTROL}: missing"));
    }
    if let Ok(text) = fs::read_to_string(root.join(RPM_SPEC)) {
        validate_rpm(&text, &mut problems);
    } else {
        problems.push(format!("{RPM_SPEC}: missing"));
    }
    if let Ok(text) = fs::read_to_string(root.join(SYSTEMD)) {
        validate_systemd(&text, &mut problems);
    } else {
        problems.push(format!("{SYSTEMD}: missing"));
    }
    validate_install(root, &mut problems);
    validate_cargo_metadata(root, &mut problems);
    external_syntax(root, &mut problems);

    for p in &problems {
        eprintln!("packages-check: {p}");
    }
    if problems.is_empty() {
        println!("packages-check: ok");
        true
    } else {
        eprintln!("packages-check: {} problem(s)", problems.len());
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ReleaseChecksums {
        let mut sums = BTreeMap::new();
        sums.insert(
            "darwin-aarch64".into(),
            "bf04644ec4891b6401bbc5fe7eae382babd26a0d7e0791ec4e78a728355007ea".into(),
        );
        sums.insert(
            "darwin-x86_64".into(),
            "21bb131cfe23b50994988ec7c3e53651e42da9d2200566df0793a3d239ebb00e".into(),
        );
        sums.insert(
            "linux-aarch64".into(),
            "1aba9f0fa75c34bd0545640a8514b5000f4ccb571be733c25736a729cbcd8230".into(),
        );
        sums.insert(
            "linux-x86_64".into(),
            "072c76b6669dd05603f89fe700ee3d70016e83372abf14fcdffddf1930cc5035".into(),
        );
        ReleaseChecksums {
            version: "0.3.0".into(),
            sums,
        }
    }

    #[test]
    fn normalizes_version_prefix() {
        assert_eq!(normalize_version("v0.3.0").unwrap(), "0.3.0");
        assert_eq!(normalize_version("0.3.0").unwrap(), "0.3.0");
        assert!(normalize_version("v0.3.0/evil").is_err());
        assert!(normalize_version("").is_err());
    }

    #[test]
    fn parses_release_checksums() {
        let text = "\
1aba9f0fa75c34bd0545640a8514b5000f4ccb571be733c25736a729cbcd8230  tachyk-v0.3.0-linux-aarch64.tar.gz\n072c76b6669dd05603f89fe700ee3d70016e83372abf14fcdffddf1930cc5035 *./tachyk-v0.3.0-linux-x86_64.tar.gz\nbf04644ec4891b6401bbc5fe7eae382babd26a0d7e0791ec4e78a728355007ea  ./tachyk-v0.3.0-darwin-aarch64.tar.gz\n21bb131cfe23b50994988ec7c3e53651e42da9d2200566df0793a3d239ebb00e  tachyk-v0.3.0-darwin-x86_64.tar.gz\n";
        let sums = parse_checksums(text, "0.3.0").unwrap();
        assert_eq!(sums.len(), 4);
        assert_eq!(
            sums.get("linux-x86_64").unwrap(),
            "072c76b6669dd05603f89fe700ee3d70016e83372abf14fcdffddf1930cc5035"
        );
    }

    #[test]
    fn formula_contains_platform_urls_and_test_block() {
        let formula = render_formula(&sample());
        let mut problems = Vec::new();
        validate_formula(&formula, &mut problems);
        assert!(problems.is_empty(), "{problems:?}");
        assert!(formula.contains("tachyk-v0.3.0-darwin-aarch64.tar.gz"));
        assert!(formula.contains("tachyk-v0.3.0-linux-x86_64.tar.gz"));
        assert!(formula.contains("#{bin}/tachyk --version"));
    }

    #[test]
    fn updates_flake_and_package_versions() {
        let flake =
            "pname = \"tachyk\";\n            version = \"0.3.0\"; # tachyk-package-version\n";
        let updated = render_flake(flake, "0.4.0").unwrap();
        assert!(updated.contains("version = \"0.4.0\"; # tachyk-package-version"));
        let deb = render_deb_control("Package: tachyk\nVersion: 0.3.0\n", "0.4.0").unwrap();
        assert!(deb.contains("Version: 0.4.0"));
        let rpm = render_rpm_spec("Name: tachyk\nVersion: 0.3.0\n", "0.4.0").unwrap();
        assert!(rpm.contains("Version: 0.4.0"));
    }

    #[test]
    fn committed_packaging_files_are_consistent() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        assert!(check(root), "packaging files failed packages-check");
    }
}
