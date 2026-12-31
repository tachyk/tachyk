use serde_json::Value;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const ACTION: &str = "./.github/actions/isolate-cargo-home";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn yaml(path: &Path) -> Value {
    let text = fs::read_to_string(path).unwrap();
    serde_saphyr::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn validate(file: &str, name: &str, workflow: &Value) -> Result<bool, String> {
    if file == "release.yml" && name == "build-macos" {
        return Ok(false);
    }
    let job = &workflow["jobs"][name];
    let Some(steps) = job["steps"].as_array() else {
        return Ok(false);
    };
    let uses = |s: &Value| s["uses"].as_str().unwrap_or("").to_string();
    let first_rust = steps.iter().position(|s| {
        let u = uses(s);
        u.starts_with("dtolnay/rust-toolchain@")
            || u.starts_with("Swatinem/rust-cache@")
            || (file == "codeql.yml" && u.starts_with("github/codeql-action/init@"))
    });
    let Some(first_rust) = first_rust else {
        return Ok(false);
    };
    let isolations: Vec<usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| uses(s) == ACTION)
        .map(|(i, _)| i)
        .collect();
    if isolations.len() != 1 {
        return Err(format!(
            "{file} job {name}: expected one Cargo home isolation step"
        ));
    }
    let index = isolations[0];
    if index > first_rust {
        return Err(format!(
            "{file} job {name}: Cargo home must be isolated before setting up Rust or restoring caches"
        ));
    }
    let checkout = steps
        .iter()
        .position(|s| uses(s).starts_with("actions/checkout@"))
        .ok_or_else(|| format!("{file} job {name}: missing checkout"))?;
    if checkout >= index {
        return Err(format!("{file} job {name}: isolation must follow checkout"));
    }
    let step = &steps[index];
    if file == "codeql.yml" {
        if step["if"] != "matrix.language == 'rust'" {
            return Err(format!(
                "{file} job {name}: Rust analysis must isolate its Cargo home"
            ));
        }
    } else if step.get("if").is_some() {
        return Err(format!(
            "{file} job {name}: isolation must be unconditional"
        ));
    }
    if step.get("continue-on-error").is_some() {
        return Err(format!("{file} job {name}: isolation must fail closed"));
    }
    for env in [&workflow["env"], &job["env"]]
        .into_iter()
        .chain(steps.iter().map(|s| &s["env"]))
    {
        if env.get("CARGO_HOME").is_some() {
            return Err(format!(
                "{file} job {name}: CARGO_HOME overrides the isolated directory"
            ));
        }
    }
    for s in steps {
        if s["run"]
            .as_str()
            .is_some_and(|run| run.contains("CARGO_HOME="))
        {
            return Err(format!(
                "{file} job {name}: a command overrides the isolated Cargo home"
            ));
        }
    }
    Ok(true)
}

#[test]
fn linux_rust_jobs_isolate_cargo_before_setup_and_caching() {
    let mut checked = 0;
    for entry in fs::read_dir(root().join(".github/workflows")).unwrap() {
        let path = entry.unwrap().path();
        if !matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("yml" | "yaml")
        ) {
            continue;
        }
        let file = path.file_name().unwrap().to_str().unwrap();
        let workflow = yaml(&path);
        for name in workflow["jobs"].as_object().unwrap().keys() {
            if validate(file, name, &workflow).unwrap_or_else(|e| panic!("{e}")) {
                checked += 1;
                let mut changed = workflow.clone();
                changed["jobs"][name]["steps"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|s| s["uses"] != ACTION);
                assert!(
                    validate(file, name, &changed).is_err(),
                    "{file} job {name}: removing isolation must fail"
                );
            }
        }
    }
    assert!(checked >= 18, "only {checked} Rust jobs were checked");
}

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tachyk-cargo-home-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Runner {
    temp: PathBuf,
    env: PathBuf,
    path: PathBuf,
}

fn action_script() -> String {
    let action = yaml(&root().join(".github/actions/isolate-cargo-home/action.yml"));
    assert_eq!(action["runs"]["using"], "composite");
    let steps = action["runs"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0]["shell"], "bash");
    assert_eq!(steps[0]["if"], "runner.os == 'Linux'");
    steps[0]["run"].as_str().unwrap().to_string()
}

fn run(base: &Path, runner: &Runner, temp: Option<&Path>, cargo_home: Option<&Path>) -> Output {
    fs::write(&runner.env, "").unwrap();
    fs::write(&runner.path, "").unwrap();
    let mut command = Command::new("bash");
    command
        .args(["--noprofile", "--norc", "-e", "-o", "pipefail", "-c"])
        .arg(action_script())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", base.join("home"))
        .env("GITHUB_ENV", &runner.env)
        .env("GITHUB_PATH", &runner.path);
    if let Some(temp) = temp {
        command.env("RUNNER_TEMP", temp);
    }
    if let Some(home) = cargo_home {
        command.env("CARGO_HOME", home);
    }
    command.output().unwrap()
}

fn isolated_home(runner: &Runner) -> PathBuf {
    let env = fs::read_to_string(&runner.env).unwrap();
    let value = env
        .lines()
        .find_map(|l| l.strip_prefix("CARGO_HOME="))
        .unwrap_or_else(|| panic!("missing CARGO_HOME in {env:?}"));
    PathBuf::from(value)
}

#[test]
fn concurrent_jobs_get_private_fresh_cargo_homes() {
    let temp = Temp::new();
    let base = &temp.0;
    let shared = base.join("home/.cargo");
    fs::create_dir_all(shared.join("bin")).unwrap();
    fs::create_dir_all(shared.join("registry/src")).unwrap();
    fs::write(shared.join("registry/src/shared.rs"), "shared").unwrap();

    let runners: Vec<Runner> = ["one", "two"]
        .iter()
        .map(|name| {
            let dir = base.join(name);
            fs::create_dir(&dir).unwrap();
            Runner {
                env: dir.join("env"),
                path: dir.join("path"),
                temp: dir,
            }
        })
        .collect();

    for runner in &runners {
        let output = run(base, runner, Some(&runner.temp), None);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let first = isolated_home(&runners[0]);
    let second = isolated_home(&runners[1]);
    assert_ne!(first, second);
    for (runner, home) in runners.iter().zip([&first, &second]) {
        assert_eq!(home, &runner.temp.join("tachyk-cargo-home"));
        assert_eq!(
            fs::metadata(home).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let paths = fs::read_to_string(&runner.path).unwrap();
        assert_eq!(
            paths.lines().last(),
            Some(home.join("bin").to_str().unwrap())
        );
        fs::create_dir_all(home.join("registry/src")).unwrap();
        fs::write(home.join("registry/src/dependency.rs"), "dependency").unwrap();
    }

    // Removing cached dependencies at the end of one job leaves the other intact.
    fs::remove_dir_all(second.join("registry")).unwrap();
    assert!(first.join("registry/src/dependency.rs").exists());

    // The next job on the same runner starts empty, at the same stable path.
    let output = run(base, &runners[0], Some(&runners[0].temp), Some(&shared));
    assert!(output.status.success());
    assert_eq!(isolated_home(&runners[0]), first);
    assert!(!first.join("registry").exists());

    // A leftover symlink is removed without deleting its target.
    fs::remove_dir_all(&first).unwrap();
    symlink(&shared, &first).unwrap();
    let output = run(base, &runners[0], Some(&runners[0].temp), Some(&shared));
    assert!(output.status.success());
    assert!(
        !fs::symlink_metadata(&first)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    for invalid in [None, Some(Path::new("")), Some(Path::new("relative"))] {
        let output = run(base, &runners[0], invalid, Some(&shared));
        assert!(!output.status.success());
        assert_eq!(fs::read_to_string(&runners[0].env).unwrap(), "");
    }

    // Refuse to delete an existing Cargo home if it overlaps the target.
    fs::write(first.join("keep"), "keep").unwrap();
    let output = run(base, &runners[0], Some(&runners[0].temp), Some(&first));
    assert!(!output.status.success());
    assert!(first.join("keep").exists());

    assert_eq!(
        fs::read_to_string(shared.join("registry/src/shared.rs")).unwrap(),
        "shared"
    );
}

#[test]
fn defensive_servers_use_verified_job_specific_ports() {
    let workflow = yaml(&root().join(".github/workflows/defensive-security.yml"));
    for job in ["api-security", "cluster-posture"] {
        let steps = workflow["jobs"][job]["steps"].as_array().unwrap();
        let starts = steps
            .iter()
            .filter(|s| {
                s["run"]
                    .as_str()
                    .is_some_and(|r| r.contains("bash scripts/ci-start-test-server.sh"))
            })
            .count();
        assert_eq!(starts, 1, "{job}: expected one isolated test server");
        for step in steps {
            let run = step["run"].as_str().unwrap_or("");
            assert!(
                !run.contains("127.0.0.1:16443") && !run.contains("127.0.0.1:17443"),
                "{job}: fixed test server port"
            );
            if run.contains("http://127.0.0.1:") && !run.contains("ci-start-test-server.sh") {
                assert!(
                    run.contains("$TACHYK_CI_HTTP_PORT"),
                    "{job}: HTTP request does not use the job's test server port"
                );
            }
        }
    }
    let output = Command::new("python3")
        .arg(root().join("scripts/test-ci-start-test-server.py"))
        .output()
        .expect("run CI test-server regression tests");
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
