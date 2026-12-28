//! Top-20 Helm compatibility matrix (`cargo xtask helm-matrix`).
//!
//! For every chart pinned in `docs/helm-compatibility-matrix.json` the harness:
//! 1. downloads the chart archive and verifies its SHA-256,
//! 2. boots a fresh ephemeral `tachyk dev` API server,
//! 3. renders the chart with real `helm template`,
//! 4. installs it with real `helm install` and checks `helm list` / `helm status`,
//! 5. reads every rendered object back through `kubectl` and checks that CRDs are Established,
//! 6. uninstalls with `helm uninstall` and checks that the release and its objects are gone.
//!
//! Every result comes from those live commands; nothing is assumed.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MANIFEST: &str = "docs/helm-compatibility-matrix.json";
const DEFAULT_REPORT: &str = "target/helm-matrix/report.json";
const DEFAULT_DOC: &str = "docs/helm-compatibility.md";
const EXPECTED_CHARTS: usize = 20;

const USAGE: &str = "usage: cargo xtask helm-matrix [--report <path>] [--doc <path>] [--no-doc] [--chart <name>]... [--keep-going] [--tachyk-bin <path>] [--helm <path>] [--kubectl <path>]";

#[derive(Debug, Clone)]
struct ChartSpec {
    name: String,
    chart: String,
    repository: String,
    version: String,
    app_version: String,
    sha256: String,
    set: Vec<String>,
}

struct Options {
    report: PathBuf,
    doc: Option<PathBuf>,
    only: Vec<String>,
    keep_going: bool,
    tachyk_bin: Option<PathBuf>,
    helm: String,
    kubectl: String,
}

#[derive(Debug, Clone)]
struct ObjectRef {
    api_version: String,
    kind: String,
    name: String,
    namespace: Option<String>,
    keep: bool,
}

impl ObjectRef {
    fn resource(&self) -> String {
        match self.api_version.split_once('/') {
            Some((group, _)) => format!("{}.{group}", self.kind.to_ascii_lowercase()),
            None => self.kind.to_ascii_lowercase(),
        }
    }

    fn describe(&self) -> String {
        match &self.namespace {
            Some(ns) => format!("{} {}/{ns}/{}", self.api_version, self.kind, self.name),
            None => format!("{} {}/{}", self.api_version, self.kind, self.name),
        }
    }
}

#[derive(Default)]
struct ChartResult {
    name: String,
    chart: String,
    repository: String,
    version: String,
    app_version: String,
    sha256: String,
    status: String,
    objects_rendered: usize,
    objects_persisted: usize,
    crds_rendered: usize,
    crds_established: usize,
    kinds: BTreeMap<String, usize>,
    helm_template: bool,
    helm_install: bool,
    helm_list: bool,
    helm_status: bool,
    helm_uninstall: bool,
    release_status: String,
    duration_ms: u128,
    errors: Vec<String>,
}

struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn run(cmd: &mut Command) -> Output {
    match cmd.output() {
        Ok(o) => Output {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        },
        Err(e) => Output {
            ok: false,
            stdout: String::new(),
            stderr: format!("failed to execute {cmd:?}: {e}"),
        },
    }
}

fn tail(s: &str, lines: usize) -> String {
    let all: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = all.len().saturating_sub(lines);
    all[start..].join(" | ")
}

fn parse_options(root: &Path, args: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        report: root.join(DEFAULT_REPORT),
        doc: Some(root.join(DEFAULT_DOC)),
        only: Vec::new(),
        keep_going: false,
        tachyk_bin: None,
        helm: std::env::var("HELM").unwrap_or_else(|_| "helm".into()),
        kubectl: std::env::var("KUBECTL").unwrap_or_else(|_| "kubectl".into()),
    };
    let resolve = |p: &str| {
        let pb = PathBuf::from(p);
        if pb.is_absolute() { pb } else { root.join(pb) }
    };
    let mut i = 0;
    while i < args.len() {
        let need = |i: usize| -> Result<String, String> {
            args.get(i + 1)
                .cloned()
                .ok_or_else(|| format!("{} requires a value", args[i]))
        };
        match args[i].as_str() {
            "--report" => {
                opts.report = resolve(&need(i)?);
                i += 1;
            }
            "--doc" => {
                opts.doc = Some(resolve(&need(i)?));
                i += 1;
            }
            "--no-doc" => opts.doc = None,
            "--chart" => {
                opts.only.push(need(i)?);
                i += 1;
            }
            "--keep-going" => opts.keep_going = true,
            "--tachyk-bin" => {
                opts.tachyk_bin = Some(resolve(&need(i)?));
                i += 1;
            }
            "--helm" => {
                opts.helm = need(i)?;
                i += 1;
            }
            "--kubectl" => {
                opts.kubectl = need(i)?;
                i += 1;
            }
            "--help" | "-h" => return Err(USAGE.to_string()),
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
        i += 1;
    }
    Ok(opts)
}

fn load_manifest(root: &Path) -> Result<Vec<ChartSpec>, String> {
    let path = root.join(MANIFEST);
    let raw =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let doc: Value = serde_json::from_str(&raw).map_err(|e| format!("{MANIFEST}: {e}"))?;
    let charts = doc["charts"]
        .as_array()
        .ok_or_else(|| format!("{MANIFEST}: missing charts array"))?;
    let mut out = Vec::new();
    for c in charts {
        let s = |k: &str| c[k].as_str().unwrap_or_default().to_string();
        let spec = ChartSpec {
            name: s("name"),
            chart: s("chart"),
            repository: s("repository"),
            version: s("version"),
            app_version: s("app_version"),
            sha256: s("sha256"),
            set: c["set"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
        };
        if spec.name.is_empty()
            || spec.chart.is_empty()
            || spec.repository.is_empty()
            || spec.version.is_empty()
            || spec.sha256.len() != 64
        {
            return Err(format!(
                "{MANIFEST}: incomplete chart entry {:?}",
                spec.name
            ));
        }
        out.push(spec);
    }
    Ok(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn target_dir(root: &Path) -> PathBuf {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(d) => {
            let p = PathBuf::from(d);
            if p.is_absolute() { p } else { root.join(p) }
        }
        None => root.join("target"),
    }
}

fn ensure_tachyk(root: &Path, explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return if p.is_file() {
            Ok(p)
        } else {
            Err(format!("tachyk binary {} not found", p.display()))
        };
    }
    println!("$ cargo build --locked -p tachyk-cli");
    let ok = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .args(["build", "--locked", "-p", "tachyk-cli"])
        .current_dir(root)
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        return Err("cargo build -p tachyk-cli failed".into());
    }
    let bin = target_dir(root).join("debug").join("tachyk");
    if bin.is_file() {
        Ok(bin)
    } else {
        Err(format!(
            "tachyk binary {} not found after build",
            bin.display()
        ))
    }
}

fn tool_version(tool: &str, args: &[&str]) -> String {
    let o = run(Command::new(tool).args(args));
    if o.ok {
        o.stdout.trim().lines().next().unwrap_or("").to_string()
    } else {
        String::new()
    }
}

/// A fresh ephemeral `tachyk dev` cluster.
struct Cluster {
    tachyk: PathBuf,
    name: String,
    data_dir: PathBuf,
    kubeconfig: PathBuf,
}

impl Cluster {
    fn start(tachyk: &Path, work: &Path, name: &str) -> Result<Self, String> {
        let data_dir = work.join(format!("data-{name}"));
        let kubeconfig = work.join(format!("kubeconfig-{name}.yaml"));
        let _ = fs::create_dir_all(&data_dir);
        let c = Cluster {
            tachyk: tachyk.to_path_buf(),
            name: name.to_string(),
            data_dir,
            kubeconfig,
        };
        c.stop();
        let o = run(c.cmd().args([
            "dev",
            "up",
            "--name",
            &c.name,
            "--port",
            "0",
            "--detach",
            "--ephemeral",
            "--no-kubeconfig-merge",
        ]));
        if !o.ok {
            c.stop();
            return Err(format!("tachyk dev up failed: {}", tail(&o.stderr, 5)));
        }
        let kc = run(c.cmd().args(["dev", "kubeconfig", "--name", &c.name]));
        if !kc.ok || !kc.stdout.contains("server:") {
            c.stop();
            return Err(format!(
                "tachyk dev kubeconfig failed: {}",
                tail(&kc.stderr, 5)
            ));
        }
        fs::write(&c.kubeconfig, &kc.stdout).map_err(|e| e.to_string())?;
        Ok(c)
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(&self.tachyk);
        cmd.arg("--data-dir").arg(&self.data_dir);
        cmd
    }

    fn stop(&self) {
        let _ = run(self.cmd().args(["dev", "down", "--name", &self.name]));
        let _ = run(self.cmd().args(["dev", "reset", "--name", &self.name]));
    }
}

fn fetch_chart(helm: &str, cache: &Path, spec: &ChartSpec) -> Result<PathBuf, String> {
    fs::create_dir_all(cache).map_err(|e| e.to_string())?;
    let file = cache.join(format!("{}-{}.tgz", spec.chart, spec.version));
    let verify = |path: &Path| -> Result<bool, String> {
        let bytes = fs::read(path).map_err(|e| e.to_string())?;
        Ok(sha256_hex(&bytes) == spec.sha256)
    };
    if file.is_file() && verify(&file)? {
        return Ok(file);
    }
    let mut last = String::new();
    for _ in 0..3 {
        let o = run(Command::new(helm).args([
            "pull",
            &spec.chart,
            "--repo",
            &spec.repository,
            "--version",
            &spec.version,
            "--destination",
            &cache.to_string_lossy(),
        ]));
        if o.ok && file.is_file() {
            if verify(&file)? {
                return Ok(file);
            }
            let bytes = fs::read(&file).map_err(|e| e.to_string())?;
            return Err(format!(
                "sha256 mismatch for {}: expected {}, got {}",
                file.display(),
                spec.sha256,
                sha256_hex(&bytes)
            ));
        }
        last = tail(&o.stderr, 3);
    }
    Err(format!(
        "helm pull {} {} failed: {last}",
        spec.chart, spec.version
    ))
}

fn parse_objects(rendered: &str) -> Result<Vec<ObjectRef>, String> {
    let docs: Vec<Value> = serde_saphyr::from_str_multiple(rendered)
        .map_err(|e| format!("cannot parse rendered manifest: {e}"))?;
    let mut out = Vec::new();
    for d in docs {
        let kind = d["kind"].as_str().unwrap_or_default().to_string();
        if kind == "List" {
            if let Some(items) = d["items"].as_array() {
                for it in items {
                    push_object(&mut out, it);
                }
            }
            continue;
        }
        push_object(&mut out, &d);
    }
    Ok(out)
}

fn push_object(out: &mut Vec<ObjectRef>, d: &Value) {
    let kind = d["kind"].as_str().unwrap_or_default();
    let api_version = d["apiVersion"].as_str().unwrap_or_default();
    let name = d["metadata"]["name"].as_str().unwrap_or_default();
    if kind.is_empty() || api_version.is_empty() || name.is_empty() {
        return;
    }
    out.push(ObjectRef {
        api_version: api_version.to_string(),
        kind: kind.to_string(),
        name: name.to_string(),
        namespace: d["metadata"]["namespace"].as_str().map(str::to_string),
        keep: d["metadata"]["annotations"]["helm.sh/resource-policy"]
            .as_str()
            .is_some_and(|v| v.trim() == "keep"),
    });
}

fn kubectl(opts: &Options, cluster: &Cluster, args: &[&str]) -> Output {
    run(Command::new(&opts.kubectl)
        .arg("--kubeconfig")
        .arg(&cluster.kubeconfig)
        .args(args))
}

fn helm(opts: &Options, cluster: &Cluster, work: &Path, args: &[&str]) -> Output {
    run(Command::new(&opts.helm)
        .env("KUBECONFIG", &cluster.kubeconfig)
        .env("HELM_CACHE_HOME", work.join("helm-cache"))
        .env("HELM_CONFIG_HOME", work.join("helm-config"))
        .env("HELM_DATA_HOME", work.join("helm-data"))
        .args(args))
}

fn set_args(spec: &ChartSpec) -> Vec<String> {
    let mut v = Vec::new();
    for s in &spec.set {
        v.push("--set".to_string());
        v.push(s.clone());
    }
    v
}

fn release_status(json: &str, name: &str) -> Option<String> {
    let v: Value = serde_json::from_str(json).ok()?;
    let items = v.as_array()?;
    items
        .iter()
        .find(|i| i["name"].as_str() == Some(name))
        .and_then(|i| i["status"].as_str().map(str::to_string))
}

fn crd_established(obj: &Value) -> bool {
    obj["status"]["conditions"].as_array().is_some_and(|cs| {
        cs.iter()
            .any(|c| c["type"] == "Established" && c["status"] == "True")
    })
}

fn verify_chart(opts: &Options, tachyk: &Path, work: &Path, spec: &ChartSpec) -> ChartResult {
    let started = Instant::now();
    let mut r = ChartResult {
        name: spec.name.clone(),
        chart: spec.chart.clone(),
        repository: spec.repository.clone(),
        version: spec.version.clone(),
        app_version: spec.app_version.clone(),
        sha256: spec.sha256.clone(),
        status: "fail".into(),
        ..Default::default()
    };
    if let Err(e) = verify_chart_inner(opts, tachyk, work, spec, &mut r) {
        r.errors.push(e);
    }
    r.status = if r.errors.is_empty() { "pass" } else { "fail" }.into();
    r.duration_ms = started.elapsed().as_millis();
    r
}

fn verify_chart_inner(
    opts: &Options,
    tachyk: &Path,
    work: &Path,
    spec: &ChartSpec,
    r: &mut ChartResult,
) -> Result<(), String> {
    let archive = fetch_chart(&opts.helm, &work.join("charts"), spec)?;
    let archive = archive.to_string_lossy().into_owned();
    let cluster_name = format!("helm-matrix-{}", spec.name);
    let cluster = Cluster::start(tachyk, work, &cluster_name)?;
    let result = verify_on_cluster(opts, work, spec, r, &archive, &cluster);
    cluster.stop();
    result
}

fn verify_on_cluster(
    opts: &Options,
    work: &Path,
    spec: &ChartSpec,
    r: &mut ChartResult,
    archive: &str,
    cluster: &Cluster,
) -> Result<(), String> {
    let release = format!("hm-{}", spec.name);
    let namespace = format!("hm-{}", spec.name);
    let sets = set_args(spec);

    // 1. Real `helm template`.
    let mut args: Vec<String> = vec![
        "template".into(),
        release.clone(),
        archive.into(),
        "--namespace".into(),
        namespace.clone(),
        "--include-crds".into(),
        "--no-hooks".into(),
    ];
    args.extend(sets.iter().cloned());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let tpl = helm(opts, cluster, work, &refs);
    if !tpl.ok {
        return Err(format!("helm template failed: {}", tail(&tpl.stderr, 5)));
    }
    let objects = parse_objects(&tpl.stdout)?;
    if objects.is_empty() {
        return Err("helm template rendered no objects".into());
    }
    r.helm_template = true;
    r.objects_rendered = objects.len();
    for o in &objects {
        *r.kinds.entry(o.kind.clone()).or_default() += 1;
    }
    r.crds_rendered = objects
        .iter()
        .filter(|o| o.kind == "CustomResourceDefinition")
        .count();

    // 2. Real `helm install`. Hooks are disabled because hook Jobs wait for
    //    containers, and the dev API server runs no container runtime.
    let mut args: Vec<String> = vec![
        "install".into(),
        release.clone(),
        archive.into(),
        "--namespace".into(),
        namespace.clone(),
        "--create-namespace".into(),
        "--no-hooks".into(),
        "--timeout".into(),
        "5m".into(),
    ];
    args.extend(sets.iter().cloned());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let inst = helm(opts, cluster, work, &refs);
    if !inst.ok {
        return Err(format!("helm install failed: {}", tail(&inst.stderr, 6)));
    }
    r.helm_install = true;

    // 3. `helm list` and `helm status`.
    let list = helm(
        opts,
        cluster,
        work,
        &["list", "--namespace", &namespace, "-o", "json"],
    );
    match release_status(&list.stdout, &release) {
        Some(s) if list.ok && s == "deployed" => r.helm_list = true,
        other => r
            .errors
            .push(format!("helm list status is {other:?}, expected deployed")),
    }
    let st = helm(
        opts,
        cluster,
        work,
        &["status", &release, "--namespace", &namespace, "-o", "json"],
    );
    let st_json: Value = serde_json::from_str(&st.stdout).unwrap_or(Value::Null);
    r.release_status = st_json["info"]["status"].as_str().unwrap_or("").to_string();
    if st.ok && r.release_status == "deployed" {
        r.helm_status = true;
    } else {
        r.errors.push(format!(
            "helm status is {:?}, expected deployed",
            r.release_status
        ));
    }

    // 4. Read every rendered object back from the live API server.
    for o in &objects {
        let resource = o.resource();
        let mut get: Vec<&str> = vec!["get", &resource, &o.name, "-o", "json"];
        // Helm renders namespaced objects without `metadata.namespace`;
        // they are installed into the release namespace.
        let lookup_ns = o.namespace.clone().unwrap_or_else(|| namespace.clone());
        get.push("--namespace");
        get.push(&lookup_ns);
        let mut got = kubectl(opts, cluster, &get);
        if !got.ok && o.kind == "CustomResourceDefinition" {
            for _ in 0..10 {
                std::thread::sleep(Duration::from_millis(300));
                got = kubectl(opts, cluster, &get);
                if got.ok {
                    break;
                }
            }
        }
        if !got.ok {
            r.errors.push(format!(
                "not persisted: {} ({})",
                o.describe(),
                tail(&got.stderr, 1)
            ));
            continue;
        }
        let obj: Value = serde_json::from_str(&got.stdout).unwrap_or(Value::Null);
        if obj["kind"].as_str() != Some(o.kind.as_str()) {
            r.errors
                .push(format!("kind mismatch reading back {}", o.describe()));
            continue;
        }
        r.objects_persisted += 1;
        if o.kind == "CustomResourceDefinition" {
            let mut established = crd_established(&obj);
            for _ in 0..10 {
                if established {
                    break;
                }
                std::thread::sleep(Duration::from_millis(300));
                let again = kubectl(opts, cluster, &get);
                let v: Value = serde_json::from_str(&again.stdout).unwrap_or(Value::Null);
                established = crd_established(&v);
            }
            if established {
                r.crds_established += 1;
            } else {
                r.errors.push(format!("CRD {} is not Established", o.name));
            }
        }
    }

    // 5. `helm uninstall`, then confirm the release record and objects are gone.
    let un = helm(
        opts,
        cluster,
        work,
        &[
            "uninstall",
            &release,
            "--namespace",
            &namespace,
            "--no-hooks",
            "--wait",
        ],
    );
    if !un.ok {
        r.errors
            .push(format!("helm uninstall failed: {}", tail(&un.stderr, 4)));
        return Ok(());
    }
    let list = helm(
        opts,
        cluster,
        work,
        &["list", "--all-namespaces", "-a", "-o", "json"],
    );
    let gone = list.ok && release_status(&list.stdout, &release).is_none();
    let mut leftovers = Vec::new();
    for o in objects.iter().filter(|o| {
        !o.keep
            && !matches!(
                o.kind.as_str(),
                "PersistentVolumeClaim"
                    | "CustomResourceDefinition"
                    | "Namespace"
                    | "ClusterRole"
                    | "ClusterRoleBinding"
                    | "IngressClass"
                    | "PriorityClass"
                    | "StorageClass"
                    | "MutatingWebhookConfiguration"
                    | "ValidatingWebhookConfiguration"
                    | "APIService"
            )
            && o.namespace.as_deref().is_none_or(|ns| ns == namespace)
    }) {
        let resource = o.resource();
        let ns = o.namespace.clone().unwrap_or_else(|| namespace.clone());
        let got = kubectl(
            opts,
            cluster,
            &["get", &resource, &o.name, "--namespace", &ns, "-o", "name"],
        );
        if got.ok {
            leftovers.push(o.describe());
        }
    }
    if !gone {
        r.errors
            .push("release still listed after helm uninstall".into());
    }
    if !leftovers.is_empty() {
        r.errors.push(format!(
            "{} namespaced objects remain after helm uninstall: {}",
            leftovers.len(),
            leftovers
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    r.helm_uninstall = gone && leftovers.is_empty();
    Ok(())
}

fn rfc3339_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn check_mark(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn render_doc(report: &Value) -> String {
    let mut s = String::new();
    s.push_str("# Helm Compatibility Matrix\n\n");
    s.push_str("This page is generated by `cargo xtask helm-matrix` from live runs against a real `tachyk` API server. ");
    s.push_str("Each row is backed by real `helm template`, `helm install`, `helm list`, `helm status`, `kubectl get`, and `helm uninstall` commands. ");
    s.push_str("The pinned chart list lives in [`helm-compatibility-matrix.json`](helm-compatibility-matrix.json).\n\n");
    let passed = report["summary"]["passed"].as_u64().unwrap_or(0);
    let total = report["summary"]["total"].as_u64().unwrap_or(0);
    s.push_str(&format!(
        "**Result: {passed}/{total} charts passed.** Generated at {} with tachyk {}, Helm {}, kubectl {}.\n\n",
        report["generated_at"].as_str().unwrap_or(""),
        report["tachyk_version"].as_str().unwrap_or(""),
        report["helm_version"].as_str().unwrap_or(""),
        report["kubectl_version"].as_str().unwrap_or(""),
    ));
    s.push_str("## Method\n\n");
    s.push_str("For every chart the harness:\n\n");
    s.push_str("1. downloads the chart archive from its upstream repository and verifies the pinned SHA-256,\n");
    s.push_str("2. starts a fresh ephemeral single-node `tachyk dev` API server with its own kubeconfig,\n");
    s.push_str("3. renders the chart with `helm template --include-crds --no-hooks` and records every rendered object,\n");
    s.push_str("4. installs the chart with `helm install --create-namespace --no-hooks` and requires the release to be `deployed` in `helm list` and `helm status`,\n");
    s.push_str("5. reads every rendered object (including CRDs, RBAC, workloads, Services, ConfigMaps, Secrets, and custom resources) back with `kubectl get` and requires every CRD to report `Established=True`,\n");
    s.push_str("6. removes the release with `helm uninstall` and requires the release record and its namespaced objects to be gone,\n");
    s.push_str("7. stops and deletes the ephemeral cluster.\n\n");
    s.push_str("Each chart runs on its own cluster so cluster-scoped objects and admission webhooks from one chart cannot influence another.\n\n");
    s.push_str("### Scope\n\n");
    s.push_str("`tachyk dev` serves the Kubernetes API, storage, scheduling, and controllers, but it does not run a container runtime. ");
    s.push_str("The matrix therefore verifies API compatibility: chart rendering, admission, persistence, CRD registration, release bookkeeping, and removal. ");
    s.push_str("Helm lifecycle hooks are disabled (`--no-hooks`) because hook Jobs wait for containers to finish, and workload readiness is not evaluated. ");
    s.push_str("Objects that Helm keeps on uninstall (`helm.sh/resource-policy: keep`, including kept PersistentVolumeClaims) and CRDs, which Helm never deletes, are excluded from the post-uninstall check, matching Helm behavior.\n\n");
    s.push_str("## Results\n\n");
    s.push_str("| # | Chart | Chart version | App version | Objects persisted | CRDs established | template | install | list | status | uninstall | Status | Duration |\n");
    s.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
    if let Some(charts) = report["charts"].as_array() {
        for (i, c) in charts.iter().enumerate() {
            let b = |k: &str| check_mark(c[k].as_bool().unwrap_or(false));
            s.push_str(&format!(
                "| {} | {} | {} | {} | {}/{} | {}/{} | {} | {} | {} | {} | {} | {} | {:.1}s |\n",
                i + 1,
                c["name"].as_str().unwrap_or(""),
                c["version"].as_str().unwrap_or(""),
                c["app_version"].as_str().unwrap_or(""),
                c["objects_persisted"].as_u64().unwrap_or(0),
                c["objects_rendered"].as_u64().unwrap_or(0),
                c["crds_established"].as_u64().unwrap_or(0),
                c["crds_rendered"].as_u64().unwrap_or(0),
                b("helm_template"),
                b("helm_install"),
                b("helm_list"),
                b("helm_status"),
                b("helm_uninstall"),
                c["status"].as_str().unwrap_or(""),
                c["duration_ms"].as_u64().unwrap_or(0) as f64 / 1000.0,
            ));
        }
    }
    s.push_str("\n## Reproducing\n\n");
    s.push_str("```sh\nhelm version   # Helm 3\nkubectl version --client\ncargo xtask helm-matrix\n```\n\n");
    s.push_str("The JSON report is written to `target/helm-matrix/report.json` (override with `--report <path>`). ");
    s.push_str(
        "Use `--chart <name>` to run a subset and `--keep-going` to continue after a failure. ",
    );
    s.push_str("The [Helm compatibility workflow](../.github/workflows/helm-matrix.yml) runs the full matrix weekly, on demand, and on pull requests that touch the compatibility layer or these documents.\n");
    s
}

fn result_json(r: &ChartResult) -> Value {
    json!({
        "name": r.name,
        "chart": r.chart,
        "repository": r.repository,
        "version": r.version,
        "app_version": r.app_version,
        "sha256": r.sha256,
        "status": r.status,
        "release_status": r.release_status,
        "objects_rendered": r.objects_rendered,
        "objects_persisted": r.objects_persisted,
        "crds_rendered": r.crds_rendered,
        "crds_established": r.crds_established,
        "kinds": r.kinds,
        "helm_template": r.helm_template,
        "helm_install": r.helm_install,
        "helm_list": r.helm_list,
        "helm_status": r.helm_status,
        "helm_uninstall": r.helm_uninstall,
        "duration_ms": r.duration_ms as u64,
        "errors": r.errors,
    })
}

pub fn run_matrix(root: &Path, args: &[String]) -> bool {
    let opts = match parse_options(root, args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("helm-matrix: {e}");
            return false;
        }
    };
    let specs = match load_manifest(root) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("helm-matrix: {e}");
            return false;
        }
    };
    if specs.len() != EXPECTED_CHARTS {
        eprintln!(
            "helm-matrix: {MANIFEST} lists {} charts, expected {EXPECTED_CHARTS}",
            specs.len()
        );
        return false;
    }
    for tool in [&opts.helm, &opts.kubectl] {
        if !run(Command::new(tool).arg("version")).ok
            && !run(Command::new(tool).args(["version", "--client"])).ok
        {
            eprintln!("helm-matrix: required tool `{tool}` is not available");
            return false;
        }
    }
    let tachyk = match ensure_tachyk(root, opts.tachyk_bin.clone()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("helm-matrix: {e}");
            return false;
        }
    };
    let work = target_dir(root).join("helm-matrix").join("work");
    let _ = fs::create_dir_all(&work);

    let selected: Vec<&ChartSpec> = specs
        .iter()
        .filter(|s| opts.only.is_empty() || opts.only.contains(&s.name))
        .collect();
    if selected.is_empty() {
        eprintln!("helm-matrix: no charts selected");
        return false;
    }

    let mut results = Vec::new();
    for spec in selected {
        let r = verify_chart(&opts, &tachyk, &work, spec);
        println!(
            "helm-matrix: {:<22} {:<10} {:<4} objects {}/{} crds {}/{} {:.1}s",
            r.name,
            r.version,
            r.status,
            r.objects_persisted,
            r.objects_rendered,
            r.crds_established,
            r.crds_rendered,
            r.duration_ms as f64 / 1000.0
        );
        for e in &r.errors {
            println!("helm-matrix:   error: {e}");
        }
        let failed = r.status != "pass";
        results.push(r);
        if failed && !opts.keep_going {
            break;
        }
    }

    let passed = results.iter().filter(|r| r.status == "pass").count();
    let total = results.len();
    let tachyk_version = tool_version(&tachyk.to_string_lossy(), &["--version"])
        .trim_start_matches("tachyk ")
        .to_string();
    let helm_version = tool_version(&opts.helm, &["version", "--short"]);
    let kubectl_version = {
        let o = run(Command::new(&opts.kubectl).args(["version", "--client", "-o", "json"]));
        serde_json::from_str::<Value>(&o.stdout)
            .ok()
            .and_then(|v| {
                v["clientVersion"]["gitVersion"]
                    .as_str()
                    .map(str::to_string)
            })
            .unwrap_or_default()
    };
    let report = json!({
        "generated_at": rfc3339_utc_now(),
        "tachyk_version": tachyk_version,
        "helm_version": helm_version,
        "kubectl_version": kubectl_version,
        "manifest": MANIFEST,
        "summary": {
            "total": total,
            "passed": passed,
            "failed": total - passed,
        },
        "charts": results.iter().map(result_json).collect::<Vec<_>>(),
    });
    if let Some(parent) = opts.report.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = serde_json::to_string_pretty(&report).unwrap_or_default() + "\n";
    if let Err(e) = fs::write(&opts.report, body) {
        eprintln!("helm-matrix: cannot write {}: {e}", opts.report.display());
        return false;
    }
    println!("helm-matrix: wrote {}", opts.report.display());
    let full_run = opts.only.is_empty();
    if let Some(doc) = &opts.doc
        && full_run
    {
        if let Err(e) = fs::write(doc, render_doc(&report)) {
            eprintln!("helm-matrix: cannot write {}: {e}", doc.display());
            return false;
        }
        println!("helm-matrix: wrote {}", doc.display());
    }
    println!("helm-matrix: {passed}/{total} charts passed");
    passed == total && (total == EXPECTED_CHARTS || !full_run)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_document_manifest_and_lists() {
        let rendered = "---\n# Source: x/templates/a.yaml\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: demo\n---\napiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: widgets.example.com\n---\napiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: ConfigMap\n    metadata:\n      name: inner\n      namespace: demo\n";
        let objs = parse_objects(rendered).unwrap();
        assert_eq!(objs.len(), 3);
        assert_eq!(objs[0].resource(), "deployment.apps");
        assert_eq!(objs[0].namespace.as_deref(), Some("demo"));
        assert_eq!(
            objs[1].resource(),
            "customresourcedefinition.apiextensions.k8s.io"
        );
        assert_eq!(objs[2].kind, "ConfigMap");
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn release_status_reads_helm_list_json() {
        let list = r#"[{"name":"hm-redis","status":"deployed"}]"#;
        assert_eq!(
            release_status(list, "hm-redis").as_deref(),
            Some("deployed")
        );
        assert_eq!(release_status(list, "other"), None);
    }

    #[test]
    fn timestamp_has_rfc3339_shape() {
        let t = rfc3339_utc_now();
        assert_eq!(t.len(), 20, "{t}");
        assert!(t.ends_with('Z'));
    }
}
