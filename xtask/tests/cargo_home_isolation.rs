use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

const ACTION: &str = "./.github/actions/isolate-cargo-home";
const FUZZ_TOOLCHAIN: &str = "nightly-2026-12-25";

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
        let run = s["run"].as_str().unwrap_or("");
        let direct = run
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .flat_map(|line| {
                line.split(|c: char| {
                    !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '/' || c == '.')
                })
            })
            .any(|word| matches!(word, "cargo" | "rustup" | "rustc"));
        direct
            || u.starts_with("dtolnay/rust-toolchain@")
            || u.starts_with("Swatinem/rust-cache@")
            || (file == "codeql.yml" && u.starts_with("github/codeql-action/init@"))
    });
    let Some(first_rust) = first_rust else {
        return Ok(false);
    };
    let checkout = steps
        .iter()
        .position(|s| uses(s).starts_with("actions/checkout@"))
        .ok_or_else(|| format!("{file} job {name}: missing checkout"))?;
    let expected_action = match steps[checkout]["with"]["path"].as_str() {
        Some(path) if !path.is_empty() && path != "." => {
            format!("./{path}/.github/actions/isolate-cargo-home")
        }
        _ => ACTION.to_string(),
    };
    let isolations: Vec<usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            let u = uses(s);
            u == expected_action
                || (expected_action == ACTION && u == "$/.github/actions/isolate-cargo-home")
        })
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
        for key in ["CARGO_HOME", "RUSTUP_HOME"] {
            if env.get(key).is_some() {
                return Err(format!(
                    "{file} job {name}: {key} overrides the isolated directory"
                ));
            }
        }
    }
    for s in steps {
        let run = s["run"].as_str().unwrap_or("");
        if run.contains("CARGO_HOME=") || run.contains("RUSTUP_HOME=") {
            return Err(format!(
                "{file} job {name}: a command overrides the isolated Cargo or Rustup home"
            ));
        }
        if run.contains("--remap-path-prefix=${HOME}/.cargo") {
            return Err(format!(
                "{file} job {name}: path remapping must use the isolated Cargo home"
            ));
        }
        for shared in [
            "$HOME/.cargo",
            "${HOME}/.cargo",
            "~/.cargo",
            "$HOME/.rustup",
            "${HOME}/.rustup",
            "~/.rustup",
        ] {
            let deleting = run.lines().any(|line| {
                let line = line.trim_start();
                line.contains(shared) && (line.starts_with("rm ") || line.contains(" rm "))
            });
            if deleting {
                return Err(format!(
                    "{file} job {name}: cleanup must not delete a shared Cargo or Rustup home"
                ));
            }
        }
        if uses(s).starts_with("dtolnay/rust-toolchain@") {
            let toolchain = s["with"]["toolchain"].as_str().unwrap_or("");
            let project = fs::read_to_string(root().join("rust-toolchain.toml")).unwrap();
            let pinned = project
                .lines()
                .find_map(|line| line.strip_prefix("channel = "))
                .unwrap()
                .trim_matches('"');
            if toolchain != pinned && toolchain != FUZZ_TOOLCHAIN {
                return Err(format!(
                    "{file} job {name}: Linux Rust setup must use a pinned toolchain, got {toolchain:?}"
                ));
            }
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
                    .retain(|s| {
                        !s["uses"]
                            .as_str()
                            .is_some_and(|u| u.ends_with(".github/actions/isolate-cargo-home"))
                    });
                assert!(
                    validate(file, name, &changed).is_err(),
                    "{file} job {name}: removing isolation must fail"
                );
            }
        }
    }
    assert!(checked >= 22, "only {checked} Rust jobs were checked");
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
    run_with_path(base, runner, temp, cargo_home, None)
}

fn write_executable(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn run_with_path(
    base: &Path,
    runner: &Runner,
    temp: Option<&Path>,
    cargo_home: Option<&Path>,
    path: Option<&Path>,
) -> Output {
    run_script(base, runner, temp, cargo_home, path, action_script())
}

fn run_script(
    base: &Path,
    runner: &Runner,
    temp: Option<&Path>,
    cargo_home: Option<&Path>,
    path: Option<&Path>,
    script: String,
) -> Output {
    fs::write(&runner.env, "").unwrap();
    fs::write(&runner.path, "").unwrap();
    let tools = base.join("fixture-tools");
    let search = if let Some(path) = path {
        format!("{}:/usr/bin:/bin", path.display())
    } else {
        fs::create_dir_all(&tools).unwrap();
        write_executable(&tools.join("rustup"), "#!/bin/sh\nexit 0\n");
        format!("{}:/usr/bin:/bin", tools.display())
    };
    let mut command = Command::new("bash");
    command
        .args(["--noprofile", "--norc", "-e", "-o", "pipefail", "-c"])
        .arg(script)
        .env_clear()
        .env("PATH", search)
        .env("HOME", base.join("home"))
        .env("GITHUB_ENV", &runner.env)
        .env("GITHUB_PATH", &runner.path)
        .env(
            "SOURCE_ROOT",
            root().join(".github/actions/isolate-cargo-home"),
        )
        .env("ADDITIONAL_TOOLCHAIN", FUZZ_TOOLCHAIN);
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
            paths.lines().collect::<Vec<_>>(),
            vec![
                home.join("bin").to_str().unwrap(),
                home.join("rustup-proxies").to_str().unwrap()
            ]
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
    run_ci_test_server_regression();
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> &'a str {
    let index = args
        .iter()
        .position(|arg| arg == flag)
        .unwrap_or_else(|| panic!("missing {flag} in {args:?}"));
    args.get(index + 1)
        .unwrap_or_else(|| panic!("missing value for {flag} in {args:?}"))
}

fn listen_port(address: &str) -> u16 {
    address
        .rsplit_once(':')
        .unwrap_or_else(|| panic!("listen address {address:?} has no port"))
        .1
        .parse()
        .unwrap_or_else(|_| panic!("listen address {address:?} has an invalid port"))
}

fn serve_http(mut stream: TcpStream) {
    let mut buf = [0_u8; 1024];
    let _ = stream.read(&mut buf);
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

fn hold_listener(listener: TcpListener) {
    thread::spawn(move || {
        for stream in listener.incoming() {
            drop(stream);
        }
    });
}

/// Fake `tachyk serve` used only by the CI test-server regression checks.
/// The helper is a no-op unless the regression harness starts it.
#[test]
fn ci_test_server_fake_process() {
    if std::env::var_os("TACHYK_CI_FAKE_SERVER").is_none() {
        return;
    }
    let args: Vec<String> = std::env::var("TACHYK_CI_FAKE_ARGV")
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect();
    let native = listen_port(flag_value(&args, "--listen"));
    let http = listen_port(flag_value(&args, "--k8s-http"));
    if std::env::var("FAKE_SERVER_MODE").ok().as_deref() == Some("fail") {
        println!("simulated startup failure");
        println!("k8s-http server error: simulated");
        std::process::exit(1);
    }
    if let Ok(counter) = std::env::var("FAKE_SERVER_COUNTER") {
        let first = !Path::new(&counter).exists();
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&counter)
            .unwrap();
        writeln!(file, "1").unwrap();
        if first {
            println!("k8s-http server error: Address already in use (os error 98)");
            thread::sleep(Duration::from_secs(60));
            std::process::exit(1);
        }
    }

    let native_listener = TcpListener::bind(("127.0.0.1", native)).unwrap();
    hold_listener(native_listener);
    let http_listener = TcpListener::bind(("127.0.0.1", http)).unwrap();
    let extra = args.get(6..).unwrap_or(&[]);
    println!("arguments: {}", extra.join(" "));
    for stream in http_listener.incoming().flatten() {
        thread::spawn(move || serve_http(stream));
    }
}

fn write_fake_tachyk(path: &Path) {
    let helper = std::env::current_exe().unwrap();
    let script = format!(
        "#!/bin/sh\nset -eu\nexport TACHYK_CI_FAKE_SERVER=1\nargv_file=$(mktemp)\nfor arg in \"$@\"; do\n  printf '%s\\n' \"$arg\" >> \"$argv_file\"\ndone\nexport TACHYK_CI_FAKE_ARGV=\"$(cat \"$argv_file\")\"\nrm -f \"$argv_file\"\nexec \"{}\" --exact ci_test_server_fake_process --nocapture\n",
        helper.display()
    );
    write_executable(path, &script);
}

fn stop_fake_servers(base: &Path) {
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let pidfile = entry.path().join("serve.pid");
        let Ok(pid) = fs::read_to_string(&pidfile) else {
            continue;
        };
        let pid = pid.trim();
        if pid.is_empty() {
            continue;
        }
        let _ = Command::new("kill").args(["-TERM", pid]).status();
    }
}

fn run_start_script(base: &Path, name: &str, extra: &[(&str, &str)]) -> Output {
    let env_file = base.join(format!("{name}.env"));
    fs::write(&env_file, "").unwrap();
    let mut command = Command::new("bash");
    command
        .arg(root().join("scripts/ci-start-test-server.sh"))
        .arg(base.join(name))
        .args(["--insecure-cleartext-http", "--rbac"])
        .current_dir(base)
        .env("GITHUB_ENV", &env_file);
    for (key, value) in extra {
        command.env(key, value);
    }
    command.output().expect("run CI test-server startup script")
}

fn run_ci_test_server_regression() {
    let temp = Temp::new();
    let base = &temp.0;
    fs::create_dir_all(base.join("target/debug")).unwrap();
    write_fake_tachyk(&base.join("target/debug/tachyk"));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let counter = base.join("counter");
        let first = run_start_script(
            base,
            "first",
            &[("FAKE_SERVER_COUNTER", counter.to_str().unwrap())],
        );
        assert!(
            first.status.success(),
            "{}{}",
            String::from_utf8_lossy(&first.stdout),
            String::from_utf8_lossy(&first.stderr)
        );
        assert_eq!(
            fs::read_to_string(&counter).unwrap().lines().count(),
            2,
            "{}{}",
            String::from_utf8_lossy(&first.stdout),
            String::from_utf8_lossy(&first.stderr)
        );

        let second = run_start_script(base, "second", &[]);
        assert!(
            second.status.success(),
            "{}{}",
            String::from_utf8_lossy(&second.stdout),
            String::from_utf8_lossy(&second.stderr)
        );

        let mut ports = Vec::new();
        for name in ["first", "second"] {
            let state = base.join(name);
            let port: u16 = fs::read_to_string(state.join("http-port"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            ports.push(port);
            assert!((20000..30000).contains(&port), "{name}: port {port}");
            assert_eq!(
                fs::read_to_string(base.join(format!("{name}.env"))).unwrap(),
                format!("TACHYK_CI_HTTP_PORT={port}\n")
            );
            let pid = fs::read_to_string(state.join("serve.pid")).unwrap();
            assert!(
                Command::new("kill")
                    .args(["-0", pid.trim()])
                    .status()
                    .unwrap()
                    .success(),
                "{name}: server process is not running"
            );
            let log = fs::read_to_string(state.join("serve.log")).unwrap();
            assert!(
                log.contains("--insecure-cleartext-http --rbac"),
                "{name}: {log}"
            );
        }
        assert_ne!(ports[0], ports[1]);

        let failed = run_start_script(base, "failed", &[("FAKE_SERVER_MODE", "fail")]);
        assert!(!failed.status.success());
        assert_eq!(fs::read_to_string(base.join("failed.env")).unwrap(), "");
        assert!(!base.join("failed/serve.pid").exists());
        for name in ["first", "second"] {
            let pid = fs::read_to_string(base.join(name).join("serve.pid")).unwrap();
            assert!(
                Command::new("kill")
                    .args(["-0", pid.trim()])
                    .status()
                    .unwrap()
                    .success(),
                "{name}: a failed startup stopped another job's server"
            );
        }
    }));
    stop_fake_servers(base);
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn ci_test_server_regression_runs_without_python() {
    let tmp = Temp::new();
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("python") {
                continue;
            }
            let dest = tmp.0.join(&name);
            if dest.symlink_metadata().is_err() && entry.path().is_file() {
                symlink(entry.path(), &dest).unwrap();
            }
        }
    }
    assert!(tmp.0.join("bash").is_file(), "bash is required");
    assert!(tmp.0.join("python3").symlink_metadata().is_err());
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "defensive_servers_use_verified_job_specific_ports",
            "--exact",
            "--nocapture",
        ])
        .env("PATH", &tmp.0)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rustup_homes_contain_independent_complete_pinned_toolchains() {
    let temp = Temp::new();
    let base = &temp.0;
    let shared = base.join("home/.rustup/toolchains");
    let names = [
        "1.100.1-x86_64-unknown-linux-gnu",
        "nightly-2026-12-25-x86_64-unknown-linux-gnu",
        "nightly-x86_64-unknown-linux-gnu",
        "stable-x86_64-unknown-linux-gnu",
    ];
    for name in names {
        let dir = shared.join(name);
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("lib/rustlib")).unwrap();
        for binary in ["rustc", "cargo"] {
            let path = dir.join("bin").join(binary);
            fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(
            dir.join("lib/rustlib/multirust-channel-manifest.toml"),
            "manifest",
        )
        .unwrap();
    }

    let dir = base.join("runner");
    fs::create_dir(&dir).unwrap();
    let runner = Runner {
        env: dir.join("env"),
        path: dir.join("path"),
        temp: dir.clone(),
    };
    let private = dir.join("tachyk-rustup-home");
    let output = run(base, &runner, Some(&dir), None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let env = fs::read_to_string(&runner.env).unwrap();
    assert!(
        env.lines()
            .any(|line| line == format!("RUSTUP_HOME={}", private.display()))
    );
    assert_eq!(
        fs::metadata(&private).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let mut copied: Vec<String> = fs::read_dir(private.join("toolchains"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    copied.sort();
    assert_eq!(copied, vec![names[0].to_string(), names[1].to_string()]);

    // Removing a private compiler does not modify the host's compiler.
    fs::remove_file(private.join("toolchains").join(names[0]).join("bin/rustc")).unwrap();
    assert!(shared.join(names[0]).join("bin/rustc").exists());

    // An interrupted host installation is not copied into the next job.
    fs::remove_file(
        shared
            .join(names[1])
            .join("lib/rustlib/multirust-channel-manifest.toml"),
    )
    .unwrap();
    let output = run(base, &runner, Some(&dir), None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        private
            .join("toolchains")
            .join(names[0])
            .join("bin/rustc")
            .exists()
    );
    assert!(!private.join("toolchains").join(names[1]).exists());

    // A leftover symlink must not cause the shared Rustup home to be deleted.
    fs::remove_dir_all(&private).unwrap();
    symlink(base.join("home/.rustup"), &private).unwrap();
    let output = run(base, &runner, Some(&dir), None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !fs::symlink_metadata(&private)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(shared.join(names[0]).join("bin/rustc").exists());
}

#[test]
fn fuzz_lockfile_audits_use_the_pinned_project_compiler() {
    let workflow = yaml(&root().join(".github/workflows/defensive-security.yml"));
    assert!(workflow["jobs"].get("dependency-audit").is_none());

    let gates = yaml(&root().join(".github/workflows/security-gates.yml"));
    let gate_audits: Vec<&Value> = gates["jobs"]["dependency-audit-gate"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["working-directory"] == "fuzz")
        .collect();
    assert_eq!(gate_audits.len(), 2);
    for step in gate_audits {
        assert_eq!(step["env"]["RUSTUP_TOOLCHAIN"], "1.100.1");
    }
}

#[test]
fn private_proxies_survive_removal_of_shared_rustup() {
    for on_path in [false, true] {
        let temp = Temp::new();
        let base = &temp.0;
        let shared = base.join("home/.cargo/bin");
        let empty = base.join("empty");
        let download = base.join("download");
        fs::create_dir_all(&shared).unwrap();
        fs::create_dir(&empty).unwrap();
        fs::create_dir(&download).unwrap();
        let rustup = "#!/bin/sh\nexit 0\n";
        write_executable(&shared.join("rustup"), rustup);
        symlink("rustup", shared.join("cargo")).unwrap();
        symlink("rustup", shared.join("rustc")).unwrap();

        let dir = base.join("runner");
        fs::create_dir(&dir).unwrap();
        let runner = Runner {
            env: dir.join("env"),
            path: dir.join("path"),
            temp: dir.clone(),
        };
        let search = if on_path { &shared } else { &empty };
        let output = run_with_path(base, &runner, Some(&dir), None, Some(search));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let home = isolated_home(&runner);
        let proxies = home.join("rustup-proxies");

        // Cache cleanup removed the shared regular Rustup binary.
        fs::remove_file(shared.join("rustup")).unwrap();
        assert!(!shared.join("cargo").exists());
        let paths = fs::read_to_string(&runner.path).unwrap();
        assert!(!paths.lines().any(|p| Path::new(p) == shared));
        assert_eq!(paths.lines().last(), proxies.to_str());
        assert!(
            !fs::symlink_metadata(proxies.join("rustup"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        for proxy in ["rustup", "cargo", "rustc", "cargo-clippy", "rustfmt"] {
            assert!(
                Command::new(proxies.join(proxy))
                    .arg("--version")
                    .status()
                    .unwrap()
                    .success(),
                "{proxy} must remain available"
            );
        }

        // If Rustup is already absent, reject a downloaded binary whose
        // checksum does not match the pinned release.
        write_executable(
            &download.join("curl"),
            r#"#!/bin/sh
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output)
      shift
      out="$1"
      ;;
    https://*) url="$1" ;;
  esac
  shift
done
case "$url" in
  https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-unknown-linux-gnu/rustup-init|https://static.rust-lang.org/rustup/archive/1.29.4/aarch64-unknown-linux-gnu/rustup-init) ;;
  *) exit 1 ;;
esac
printf '#!/bin/sh\nexit 0\n' > "$out"
"#,
        );
        let output = run_with_path(base, &runner, Some(&dir), None, Some(&download));
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("does not match the pinned SHA-256 checksum")
        );
        assert_eq!(fs::read_to_string(&runner.env).unwrap(), "");
        assert_eq!(fs::read_to_string(&runner.path).unwrap(), "");
        assert!(!proxies.join("rustup").exists());
        assert!(!dir.join("tachyk-cargo-home/rustup-init").exists());

        // Substitute the fixture's checksum to test a verified installation.
        let fixture = base.join("rustup-fixture");
        fs::write(&fixture, "#!/bin/sh\nexit 0\n").unwrap();
        let hash = Command::new("sha256sum").arg(&fixture).output().unwrap();
        assert!(hash.status.success());
        let hash = String::from_utf8(hash.stdout).unwrap();
        let hash = hash.split_whitespace().next().unwrap();
        let script = action_script()
            .replace(
                "dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13",
                hash,
            )
            .replace(
                "62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125",
                hash,
            );
        let output = run_script(base, &runner, Some(&dir), None, Some(&download), script);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(proxies.join("rustc").exists());
        assert!(!shared.join("rustup").exists());
        assert!(!home.join("rustup-init").exists());
        let settings = fs::read_to_string(dir.join("tachyk-rustup-home/settings.toml")).unwrap();
        assert!(settings.contains("default_toolchain = "));

        write_executable(&download.join("curl"), "#!/bin/sh\nexit 22\n");
        let output = run_with_path(base, &runner, Some(&dir), None, Some(&download));
        assert!(!output.status.success());
        assert_eq!(fs::read_to_string(&runner.env).unwrap(), "");
    }
}
