use serde_json::Value;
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
fn semgrep_runs_from_the_digest_pinned_official_image() {
    let wf = workflow("security-gates.yml");
    let job_steps = steps(&wf["jobs"]["semgrep-rules"]);
    let runs: Vec<&str> = job_steps.iter().filter_map(|s| s["run"].as_str()).collect();
    assert!(
        !runs.iter().any(|r| r.contains("pip install")),
        "Semgrep must not be installed with pip"
    );
    assert!(
        !root()
            .join(".github/workflows/semgrep-requirements.txt")
            .exists(),
        "the pip hash lock for Semgrep must stay removed"
    );
    let image_steps: Vec<usize> = job_steps
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s["run"]
                .as_str()
                .is_some_and(|r| r.contains("scripts/run-semgrep-image.sh"))
        })
        .map(|(i, _)| i)
        .collect();
    assert_eq!(image_steps.len(), 2, "rule tests and blocking scan");
    for i in &image_steps {
        assert_unconditional(&job_steps[*i]);
    }
    assert!(
        job_steps[image_steps[0]]["run"]
            .as_str()
            .unwrap()
            .contains("--test .semgrep")
    );
    let scan = job_steps[image_steps[1]]["run"].as_str().unwrap();
    for flag in [
        "--config .semgrep/blocking",
        "--sarif",
        "--output /out/semgrep-custom.sarif",
        "--error",
        "crates templates",
    ] {
        assert!(scan.contains(flag), "missing {flag}");
    }
    assert_eq!(
        job_steps[image_steps[1]]["env"]["SEMGREP_OUTPUT_DIR"],
        "${{ runner.temp }}"
    );

    let script = fs::read_to_string(root().join("scripts/run-semgrep-image.sh")).unwrap();
    assert!(script.contains("set -euo pipefail"));
    assert!(script.contains("sha256sum -c -"));
    assert!(script.contains("crane export --platform linux/amd64"));
    assert!(script.contains("proot_sha256="));
    assert!(!script.contains("unshare"));
    assert!(script.contains("@sha256:[0-9a-f]{64}$"));
    assert!(!script.contains("pip install"));

    let image = fs::read_to_string(root().join("ci/semgrep-image/Dockerfile")).unwrap();
    let from: Vec<&str> = image.lines().filter(|l| l.starts_with("FROM ")).collect();
    assert_eq!(from.len(), 1);
    let reference = from[0].trim_start_matches("FROM ").trim();
    let (name, digest) = reference
        .split_once("@sha256:")
        .expect("Semgrep image must be pinned by digest");
    assert!(
        name.starts_with("docker.io/semgrep/semgrep:") && name.ends_with("-nonroot"),
        "{name}"
    );
    assert_eq!(digest.len(), 64, "{digest}");
    assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()), "{digest}");

    let dependabot = fs::read_to_string(root().join(".github/dependabot.yml")).unwrap();
    assert!(!dependabot.contains("package-ecosystem: pip"));
    assert!(dependabot.contains("/ci/semgrep-image"));
}

#[test]
fn semgrep_image_is_updatable_by_dependabot() {
    let dependabot = fs::read_to_string(root().join(".github/dependabot.yml")).unwrap();
    let config: Value = serde_saphyr::from_str(&dependabot).unwrap();
    let docker = config["updates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["package-ecosystem"] == "docker")
        .expect("Dependabot must monitor Docker images");
    let mut directories: Vec<&str> = Vec::new();
    if let Some(dir) = docker["directory"].as_str() {
        directories.push(dir);
    }
    if let Some(dirs) = docker["directories"].as_array() {
        directories.extend(dirs.iter().map(|d| d.as_str().unwrap()));
    }
    assert!(
        directories.contains(&"/ci/semgrep-image"),
        "{directories:?}"
    );

    // GitHub refuses Dependabot Docker updates to files under .github/.
    for dir in &directories {
        let normalized = dir.trim_start_matches('/');
        assert!(
            normalized != ".github" && !normalized.starts_with(".github/"),
            "Dependabot cannot update Docker images in {dir}"
        );
    }

    let script = fs::read_to_string(root().join("scripts/run-semgrep-image.sh")).unwrap();
    assert!(script.contains(r#"image_file="${repo_root}/ci/semgrep-image/Dockerfile""#));
    assert!(root().join("ci/semgrep-image/Dockerfile").is_file());
    assert!(
        !root().join(".github/semgrep-image/Dockerfile").exists(),
        "the Semgrep image pin must stay outside .github/"
    );

    let owners = fs::read_to_string(root().join(".github/CODEOWNERS")).unwrap();
    assert!(owners.lines().any(|l| l == "/ci/ @jhelbling"));
}

#[cfg(unix)]
#[test]
fn actionlint_wrapper_preserves_validation_and_rejects_missing_actions() {
    let temp = Temp::new();
    fs::create_dir_all(temp.0.join("scripts")).unwrap();
    fs::create_dir_all(temp.0.join(".github/workflows")).unwrap();
    fs::create_dir_all(temp.0.join(".github/actions/install-gh")).unwrap();
    fs::copy(
        root().join("scripts/actionlint-workflows.sh"),
        temp.0.join("scripts/actionlint-workflows.sh"),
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
        let output = Command::new("bash")
            .arg(temp.0.join("scripts/actionlint-workflows.sh"))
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
    assert!(
        lint["run"]
            .as_str()
            .unwrap()
            .contains("bash scripts/actionlint-workflows.sh")
    );
    assert!(
        !lint_steps
            .iter()
            .any(|s| uses(s).starts_with("actions/setup-python@")),
        "workflow linting must not depend on a host or downloaded Python interpreter"
    );
}
