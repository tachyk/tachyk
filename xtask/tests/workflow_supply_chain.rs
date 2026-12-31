use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn workflow(name: &str) -> Value {
    let path = root().join(".github/workflows").join(name);
    let text = fs::read_to_string(&path).unwrap();
    serde_saphyr::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn steps(job: &Value) -> &Vec<Value> {
    job["steps"].as_array().unwrap()
}

fn uses(step: &Value) -> &str {
    step["uses"].as_str().unwrap_or("")
}

fn assert_unconditional(step: &Value) {
    assert!(step.get("if").is_none(), "{step}");
    assert!(step.get("continue-on-error").is_none(), "{step}");
}

#[test]
fn release_checkouts_do_not_persist_credentials() {
    let wf = workflow("release.yml");
    let mut count = 0;
    for (name, job) in wf["jobs"].as_object().unwrap() {
        for step in steps(job) {
            if uses(step).split('@').next() == Some("actions/checkout") {
                count += 1;
                assert_eq!(
                    step["with"]["persist-credentials"], false,
                    "release job {name} must not persist checkout credentials"
                );
            }
        }
    }
    assert_eq!(count, wf["jobs"].as_object().unwrap().len());
}

#[test]
fn release_publishing_uses_commit_bound_repository_actions() {
    let wf = workflow("release.yml");
    for (job, expected) in [
        ("publish", vec!["install-cosign", "install-gh"]),
        ("publish-macos", vec!["install-cosign", "install-gh"]),
        ("publish-packages", vec!["install-gh"]),
    ] {
        for action in expected {
            let reference = format!("$/.github/actions/{action}");
            let step = steps(&wf["jobs"][job])
                .iter()
                .find(|s| uses(s) == reference)
                .unwrap_or_else(|| panic!("{job}: missing {reference}"));
            assert_unconditional(step);
            assert!(
                root()
                    .join(".github/actions")
                    .join(action)
                    .join("action.yml")
                    .is_file()
            );
        }
    }
}

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "tachyk-workflow-supply-chain-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("bin")).unwrap();
        Self(path)
    }

    fn executable(&self, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let path = self.0.join("bin").join(name);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
#[test]
fn release_publishing_installs_only_the_pinned_project_toolchain() {
    let wf = workflow("release.yml");
    for name in ["publish-macos", "publish-packages"] {
        let job_steps = steps(&wf["jobs"][name]);
        assert!(
            !job_steps
                .iter()
                .any(|s| uses(s).starts_with("dtolnay/rust-toolchain@"))
        );
        let step = job_steps
            .iter()
            .find(|s| s["name"] == "Install pinned Rust toolchain")
            .unwrap_or_else(|| panic!("{name}: missing pinned Rust setup"));
        assert_unconditional(step);
        assert_eq!(step["shell"], "bash");
        let script = step["run"].as_str().unwrap();

        for (toolchain, fail, success) in [
            (Some("1.100.1"), false, true),
            (Some("1.99.0"), false, true),
            (Some("stable"), false, false),
            (Some("nightly"), false, false),
            (None, false, false),
            (Some("1.100.1"), true, false),
        ] {
            let temp = Temp::new();
            let config = match toolchain {
                Some(t) => format!("[toolchain]\nchannel = \"{t}\"\n"),
                None => "[toolchain]\nprofile = \"minimal\"\n".to_string(),
            };
            fs::write(temp.0.join("rust-toolchain.toml"), config).unwrap();
            fs::write(temp.0.join("env"), "").unwrap();
            temp.executable(
                "rustup",
                r#"#!/bin/sh
if [ "$1" = --version ]; then exit 0; fi
echo "$*" >> "$TEST_ROOT/calls"
if [ "$FAIL_INSTALL" = 1 ]; then exit 42; fi
"#,
            );
            for tool in ["rustc", "cargo"] {
                temp.executable(
                    tool,
                    "#!/bin/sh\necho \"$RUSTUP_TOOLCHAIN\" >> \"$TEST_ROOT/selected\"\n",
                );
            }
            let output = Command::new("bash")
                .args([
                    "--noprofile",
                    "--norc",
                    "-e",
                    "-o",
                    "pipefail",
                    "-c",
                    script,
                ])
                .current_dir(&temp.0)
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        temp.0.join("bin").display(),
                        std::env::var("PATH").unwrap()
                    ),
                )
                .env("TEST_ROOT", &temp.0)
                .env("FAIL_INSTALL", if fail { "1" } else { "0" })
                .env("GITHUB_ENV", temp.0.join("env"))
                .env("GITHUB_PATH", temp.0.join("path"))
                .env("GITHUB_WORKSPACE", &temp.0)
                .env("RUNNER_TEMP", &temp.0)
                .env_remove("RUSTUP_TOOLCHAIN")
                .output()
                .unwrap();
            assert_eq!(
                output.status.success(),
                success,
                "{name} {toolchain:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let env = fs::read_to_string(temp.0.join("env")).unwrap();
            let calls = fs::read_to_string(temp.0.join("calls")).unwrap_or_default();
            if success {
                let t = toolchain.unwrap();
                assert_eq!(
                    calls,
                    format!("toolchain install {t} --profile minimal --no-self-update\n")
                );
                assert!(env.lines().any(|l| l == format!("RUSTUP_TOOLCHAIN={t}")));
                assert_eq!(
                    fs::read_to_string(temp.0.join("path")).unwrap().trim(),
                    temp.0.join("bin").to_str().unwrap()
                );
                assert_eq!(
                    fs::read_to_string(temp.0.join("selected")).unwrap(),
                    format!("{t}\n{t}\n")
                );
            } else {
                assert!(
                    env.is_empty(),
                    "{name}: failed setup changed the environment"
                );
                if !fail {
                    assert!(calls.is_empty(), "{name}: unpinned toolchain was installed");
                }
            }
        }
    }
}

#[test]
fn semgrep_and_all_dependencies_require_hashes() {
    let wf = workflow("security-gates.yml");
    let job_steps = steps(&wf["jobs"]["semgrep-rules"]);
    let index = job_steps
        .iter()
        .position(|s| s["name"] == "Install pinned Semgrep")
        .unwrap();
    let step = &job_steps[index];
    assert_unconditional(step);
    let script = step["run"].as_str().unwrap();
    let installs: Vec<_> = script
        .lines()
        .map(str::trim)
        .filter(|l| l.contains("pip install"))
        .collect();
    assert_eq!(
        installs,
        vec![
            r#""$venv/bin/python" -m pip install --disable-pip-version-check --require-hashes -r .github/workflows/semgrep-requirements.txt"#
        ]
    );
    assert!(script.contains("set -euo pipefail"));
    assert!(script.contains(r#"python3 -m venv "$venv""#));
    assert!(!script.contains("--system-site-packages"));
    let scan = job_steps
        .iter()
        .position(|s| s["name"] == "Verify Semgrep rule unit tests")
        .unwrap();
    assert!(index < scan);

    let lock =
        fs::read_to_string(root().join(".github/workflows/semgrep-requirements.txt")).unwrap();
    let mut packages = BTreeSet::new();
    let mut current: Option<(String, usize)> = None;
    for line in lock.lines().chain(std::iter::once("end==0")) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(hash) = line.strip_prefix("--hash=sha256:") {
            let hash = hash.trim_end_matches(" \\").trim();
            assert_eq!(hash.len(), 64, "{line}");
            assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()), "{line}");
            current.as_mut().expect("hash without a package").1 += 1;
            continue;
        }
        if let Some((package, hashes)) = current.take() {
            assert!(hashes > 0, "{package} has no hashes");
        }
        if line == "end==0" {
            break;
        }
        let requirement = line.trim_end_matches(" \\").trim();
        let (name, version) = requirement
            .split_once("==")
            .unwrap_or_else(|| panic!("unpinned requirement: {line}"));
        assert!(!name.is_empty() && !version.is_empty(), "{line}");
        assert!(
            version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.'),
            "{line}"
        );
        assert!(packages.insert(name.to_string()), "duplicate {name}");
        current = Some((name.to_string(), 0));
    }
    assert!(packages.contains("semgrep"));
    assert!(packages.len() > 1);
}

#[cfg(unix)]
#[test]
fn semgrep_installation_fails_closed() {
    let wf = workflow("security-gates.yml");
    let script = steps(&wf["jobs"]["semgrep-rules"])
        .iter()
        .find(|s| s["name"] == "Install pinned Semgrep")
        .unwrap()["run"]
        .as_str()
        .unwrap();

    for fail in [false, true] {
        let temp = Temp::new();
        temp.executable(
            "python3",
            r#"#!/bin/sh
set -eu
[ "$1" = -m ] && [ "$2" = venv ]
mkdir -p "$3/bin"
cat > "$3/bin/python" <<'PY'
#!/bin/sh
echo "$*" >> "$TEST_ROOT/calls"
exit "$FAIL_INSTALL"
PY
chmod +x "$3/bin/python"
"#,
        );
        fs::write(temp.0.join("path"), "").unwrap();
        let output = Command::new("bash")
            .args([
                "--noprofile",
                "--norc",
                "-e",
                "-o",
                "pipefail",
                "-c",
                script,
            ])
            .current_dir(root())
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    temp.0.join("bin").display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("TEST_ROOT", &temp.0)
            .env("RUNNER_TEMP", &temp.0)
            .env("GITHUB_PATH", temp.0.join("path"))
            .env("FAIL_INSTALL", if fail { "1" } else { "0" })
            .output()
            .unwrap();
        assert_eq!(output.status.success(), !fail);
        let path = fs::read_to_string(temp.0.join("path")).unwrap();
        if fail {
            assert!(path.is_empty());
        } else {
            assert_eq!(
                path.trim(),
                temp.0.join("semgrep-venv/bin").to_str().unwrap()
            );
        }
        let calls = fs::read_to_string(temp.0.join("calls")).unwrap();
        assert!(calls.contains("--require-hashes -r .github/workflows/semgrep-requirements.txt"));
    }
}

#[cfg(unix)]
#[test]
fn actionlint_wrapper_preserves_validation_and_rejects_missing_actions() {
    let temp = Temp::new();
    fs::create_dir_all(temp.0.join("scripts")).unwrap();
    fs::create_dir_all(temp.0.join(".github/workflows")).unwrap();
    fs::create_dir_all(temp.0.join(".github/actions/install-gh")).unwrap();
    fs::copy(
        root().join("scripts/actionlint-workflows.py"),
        temp.0.join("scripts/actionlint-workflows.py"),
    )
    .unwrap();
    fs::write(
        temp.0.join(".github/actions/install-gh/action.yml"),
        "name: test\n",
    )
    .unwrap();
    fs::write(temp.0.join(".github/workflows/other.yml"), "name: other\n").unwrap();
    temp.executable(
        "actionlint",
        r#"#!/bin/sh
echo "$*" >> "$TEST_ROOT/calls"
case " $* " in
  *" - "*) cat >> "$TEST_ROOT/calls" ;;
esac
exit "$LINT_STATUS"
"#,
    );
    let wf = temp.0.join(".github/workflows/release.yml");
    for (reference, lint_status, success) in [
        ("$/.github/actions/install-gh", "0", true),
        ("$/.github/actions/install-gh", "1", false),
        ("$/.github/actions/missing", "0", false),
        ("$/.github/actions/../../outside", "0", false),
        ("$/.github/actions/install-gh@main", "0", false),
    ] {
        let original = format!("      - uses: {reference}\n");
        fs::write(&wf, &original).unwrap();
        fs::write(temp.0.join("calls"), "").unwrap();
        let output = Command::new("python3")
            .arg("-B")
            .arg(temp.0.join("scripts/actionlint-workflows.py"))
            .env("ACTIONLINT", temp.0.join("bin/actionlint"))
            .env("TEST_ROOT", &temp.0)
            .env("LINT_STATUS", lint_status)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            success,
            "{reference}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let calls = fs::read_to_string(temp.0.join("calls")).unwrap();
        if reference == "$/.github/actions/install-gh" {
            assert!(calls.contains(".github/workflows/other.yml"));
            assert!(calls.contains("uses: ./.github/actions/install-gh"));
        } else {
            assert!(calls.is_empty());
        }
        assert_eq!(fs::read_to_string(&wf).unwrap(), original);
    }

    let gate = workflow("security-gates.yml");
    let lint = steps(&gate["jobs"]["workflow-lint"])
        .iter()
        .find(|s| s["name"] == "Run actionlint with ShellCheck")
        .unwrap();
    assert_unconditional(lint);
    let lint_steps = steps(&gate["jobs"]["workflow-lint"]);
    let lint_index = lint_steps
        .iter()
        .position(|s| s["name"] == "Run actionlint with ShellCheck")
        .unwrap();
    let python = lint_steps[..lint_index]
        .iter()
        .find(|s| uses(s).starts_with("actions/setup-python@"))
        .expect("workflow linting must set up Python before running the wrapper");
    assert_unconditional(python);
    assert_eq!(python["with"]["python-version"], "3.12");
    assert!(
        lint["run"]
            .as_str()
            .unwrap()
            .contains("python3 -B scripts/actionlint-workflows.py")
    );
}
