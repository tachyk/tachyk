//! Temporary three-node Hetzner Cloud cluster for scheduled conformance runs.
//!
//! `cargo xtask conformance-lab provision` creates an SSH key and three
//! servers, `run` installs the freshly built tachyk binary, starts a
//! control plane with two workers on the VXLAN overlay, and runs
//! `hydrophone --conformance`, `collect` downloads the JUnit report, and
//! `cleanup` deletes every server and SSH key carrying this run's label.
//! Cleanup selects resources by label through the Hetzner API, so it also
//! removes resources that were created before the state file was written.

use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const API: &str = "https://api.hetzner.cloud/v1";
const LABEL_KEY: &str = "tachyk-conformance";
const HYDROPHONE_VERSION: &str = "0.8.0";
const HYDROPHONE_ARCHIVE_SHA256: &str =
    "873f75a701d22f0f59c62fd0153101e7a37155984bf497ae035eab226949bdf4";
const KUBECTL_VERSION: &str = "v1.38.0";
const KUBECTL_SHA256: &str = "1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd";
const CONFORMANCE_IMAGE: &str = "registry.k8s.io/conformance:v1.38.0";
const NODES: [&str; 3] = ["cp1", "w1", "w2"];

const USAGE: &str = "usage: cargo xtask conformance-lab <provision|run|collect|cleanup> [--state-dir <dir>] [--out-dir <dir>] [--binary <path>] [--server-type <type>] [--location <name>]";

struct Lab {
    state_dir: PathBuf,
    out_dir: PathBuf,
    binary: PathBuf,
    server_type: String,
    location: String,
    run_id: String,
    token: String,
}

fn sanitize_id(raw: &str) -> String {
    let s: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    if s.is_empty() { "local".into() } else { s }
}

fn run_cmd(cmd: &mut Command, what: &str) -> Result<String, String> {
    let out = cmd
        .output()
        .map_err(|e| format!("{what}: cannot start: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{what}: exit {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn utc_now() -> String {
    run_cmd(Command::new("date").args(["-u", "+%Y-%m-%d %H:%M"]), "date")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

impl Lab {
    fn label_selector(&self) -> String {
        format!("{LABEL_KEY}={}", self.run_id)
    }

    fn key_path(&self) -> PathBuf {
        self.state_dir.join("id_ed25519")
    }

    /// Calls the Hetzner Cloud API with curl. The token is passed through a
    /// curl config on stdin so it never appears in the process list.
    fn api(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let url = format!("{API}{path}");
        let mut cmd = Command::new("curl");
        cmd.args([
            "-sS",
            "--fail-with-body",
            "-X",
            method,
            "-K",
            "-",
            "-H",
            "Content-Type: application/json",
        ])
        .arg(&url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let body_text = body.map(|b| b.to_string());
        if let Some(b) = &body_text {
            cmd.args(["--data", b]);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("curl {method} {path}: cannot start curl: {e}"))?;
        child
            .stdin
            .take()
            .ok_or("curl stdin unavailable")?
            .write_all(format!("header = \"Authorization: Bearer {}\"\n", self.token).as_bytes())
            .map_err(|e| format!("curl stdin: {e}"))?;
        let out = child
            .wait_with_output()
            .map_err(|e| format!("curl {method} {path}: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if !out.status.success() {
            return Err(format!(
                "Hetzner API {method} {path} failed: {} {}",
                String::from_utf8_lossy(&out.stderr).trim(),
                stdout.trim()
            ));
        }
        if stdout.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&stdout)
            .map_err(|e| format!("Hetzner API {method} {path}: invalid JSON: {e}"))
    }

    fn ssh_opts(&self) -> Vec<String> {
        vec![
            "-i".into(),
            self.key_path().display().to_string(),
            "-o".into(),
            "StrictHostKeyChecking=no".into(),
            "-o".into(),
            "UserKnownHostsFile=/dev/null".into(),
            "-o".into(),
            "ConnectTimeout=10".into(),
            "-o".into(),
            "ServerAliveInterval=30".into(),
            "-o".into(),
            "LogLevel=ERROR".into(),
        ]
    }

    fn ssh(&self, ip: &str, script: &str) -> Result<String, String> {
        let mut child = Command::new("ssh")
            .args(self.ssh_opts())
            .arg(format!("root@{ip}"))
            .arg("bash -s")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("ssh: {e}"))?;
        child
            .stdin
            .take()
            .ok_or("ssh stdin unavailable")?
            .write_all(script.as_bytes())
            .map_err(|e| format!("ssh stdin: {e}"))?;
        let out = child.wait_with_output().map_err(|e| format!("ssh: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        print!("{stdout}");
        if !out.status.success() {
            return Err(format!(
                "remote command failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(stdout)
    }

    fn scp(&self, local: &Path, ip: &str, remote: &str) -> Result<(), String> {
        run_cmd(
            Command::new("scp")
                .args(self.ssh_opts())
                .arg(local)
                .arg(format!("root@{ip}:{remote}")),
            &format!("scp {}", local.display()),
        )?;
        Ok(())
    }

    fn scp_from(&self, ip: &str, remote: &str, local: &Path) -> Result<(), String> {
        run_cmd(
            Command::new("scp")
                .args(self.ssh_opts())
                .arg(format!("root@{ip}:{remote}"))
                .arg(local),
            &format!("scp {remote}"),
        )?;
        Ok(())
    }

    fn state_path(&self) -> PathBuf {
        self.state_dir.join("cluster.json")
    }

    fn load_state(&self) -> Result<Value, String> {
        let p = self.state_path();
        let text =
            std::fs::read_to_string(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("invalid {}: {e}", p.display()))
    }

    fn save_state(&self, state: &Value) -> Result<(), String> {
        std::fs::write(
            self.state_path(),
            serde_json::to_string_pretty(state).unwrap_or_default() + "\n",
        )
        .map_err(|e| format!("cannot write state: {e}"))
    }

    fn node_ips(&self) -> Result<Vec<(String, String)>, String> {
        let state = self.load_state()?;
        let nodes = state
            .get("nodes")
            .and_then(Value::as_array)
            .ok_or("state file has no nodes")?;
        let mut out = Vec::new();
        for n in nodes {
            let name = n.get("name").and_then(Value::as_str).unwrap_or_default();
            let ip = n.get("ip").and_then(Value::as_str).unwrap_or_default();
            if ip.is_empty() {
                return Err(format!("node {name} has no IP address"));
            }
            out.push((name.to_string(), ip.to_string()));
        }
        if out.len() != NODES.len() {
            return Err(format!(
                "expected {} nodes in state, found {}",
                NODES.len(),
                out.len()
            ));
        }
        Ok(out)
    }

    fn provision(&self) -> Result<(), String> {
        std::fs::create_dir_all(&self.state_dir).map_err(|e| format!("state dir: {e}"))?;
        let existing = self.list_servers()?;
        if !existing.is_empty() {
            return Err(format!(
                "{} server(s) already carry label {}; run cleanup first",
                existing.len(),
                self.label_selector()
            ));
        }
        println!("Creating SSH key for run {}", self.run_id);
        let key = self.key_path();
        let _ = std::fs::remove_file(&key);
        let _ = std::fs::remove_file(key.with_extension("pub"));
        run_cmd(
            Command::new("ssh-keygen")
                .args([
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "tachyk-conformance",
                    "-f",
                ])
                .arg(&key),
            "ssh-keygen",
        )?;
        let public_key = std::fs::read_to_string(key.with_extension("pub"))
            .map_err(|e| format!("cannot read public key: {e}"))?;
        let created = self.api(
            "POST",
            "/ssh_keys",
            Some(json!({
                "name": format!("tachyk-conformance-{}", self.run_id),
                "public_key": public_key.trim(),
                "labels": { LABEL_KEY: self.run_id },
            })),
        )?;
        let key_id = created
            .pointer("/ssh_key/id")
            .and_then(Value::as_i64)
            .ok_or("SSH key creation returned no id")?;
        let mut state = json!({
            "runId": self.run_id,
            "sshKeyId": key_id,
            "serverType": self.server_type,
            "location": self.location,
            "nodes": [],
        });
        self.save_state(&state)?;

        println!(
            "Creating {} servers of type {} in {}",
            NODES.len(),
            self.server_type,
            self.location
        );
        for node in NODES {
            let name = format!("tachyk-conformance-{}-{node}", self.run_id);
            let res = self.api(
                "POST",
                "/servers",
                Some(json!({
                    "name": name,
                    "server_type": self.server_type,
                    "image": "ubuntu-24.04",
                    "location": self.location,
                    "ssh_keys": [key_id],
                    "labels": { LABEL_KEY: self.run_id },
                    "public_net": { "enable_ipv4": true, "enable_ipv6": false },
                })),
            )?;
            let id = res.pointer("/server/id").and_then(Value::as_i64);
            let ip = res
                .pointer("/server/public_net/ipv4/ip")
                .and_then(Value::as_str)
                .map(str::to_string);
            let (Some(id), Some(ip)) = (id, ip) else {
                return Err(format!(
                    "server creation for {name} returned no id or IPv4 address"
                ));
            };
            println!("Created {name} (id {id})");
            state["nodes"]
                .as_array_mut()
                .ok_or("state nodes")?
                .push(json!({"name": node, "id": id, "ip": ip}));
            self.save_state(&state)?;
        }

        println!("Waiting for SSH on all nodes");
        for (_, ip) in self.node_ips()? {
            let deadline = Instant::now() + Duration::from_secs(300);
            while self.ssh(&ip, "true\n").is_err() {
                if Instant::now() > deadline {
                    return Err("SSH did not become ready within 5 minutes".into());
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        }
        println!("Provisioned {} nodes", NODES.len());
        Ok(())
    }

    fn download_tools(&self) -> Result<(PathBuf, PathBuf), String> {
        let tools = self.state_dir.join("tools");
        std::fs::create_dir_all(&tools).map_err(|e| format!("tools dir: {e}"))?;
        let verify = |path: &Path, want: &str| -> Result<(), String> {
            let got = run_cmd(Command::new("sha256sum").arg(path), "sha256sum")?;
            let got = got
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_string();
            if got != want {
                return Err(format!(
                    "checksum mismatch for {}: got {got}, want {want}",
                    path.display()
                ));
            }
            Ok(())
        };
        let archive = tools.join("hydrophone.tar.gz");
        run_cmd(
            Command::new("curl")
                .args(["-sSfL", "-o"])
                .arg(&archive)
                .arg(format!(
                    "https://github.com/kubernetes-sigs/hydrophone/releases/download/v{HYDROPHONE_VERSION}/hydrophone_Linux_x86_64.tar.gz"
                )),
            "download hydrophone",
        )?;
        verify(&archive, HYDROPHONE_ARCHIVE_SHA256)?;
        run_cmd(
            Command::new("tar")
                .arg("-xzf")
                .arg(&archive)
                .arg("-C")
                .arg(&tools)
                .arg("hydrophone"),
            "extract hydrophone",
        )?;
        let kubectl = tools.join("kubectl");
        run_cmd(
            Command::new("curl")
                .args(["-sSfL", "-o"])
                .arg(&kubectl)
                .arg(format!(
                    "https://dl.k8s.io/release/{KUBECTL_VERSION}/bin/linux/amd64/kubectl"
                )),
            "download kubectl",
        )?;
        verify(&kubectl, KUBECTL_SHA256)?;
        Ok((tools.join("hydrophone"), kubectl))
    }

    fn run_suite(&self) -> Result<(), String> {
        if !self.binary.is_file() {
            return Err(format!("tachyk binary {} not found", self.binary.display()));
        }
        let nodes = self.node_ips()?;
        let cp_ip = nodes[0].1.clone();
        println!("Downloading hydrophone {HYDROPHONE_VERSION} and kubectl {KUBECTL_VERSION}");
        let (hydrophone, kubectl) = self.download_tools()?;

        println!("Uploading binaries");
        for (_, ip) in &nodes {
            self.scp(&self.binary, ip, "/usr/local/bin/tachyk")?;
        }
        self.scp(&kubectl, &cp_ip, "/usr/local/bin/kubectl")?;
        self.scp(&hydrophone, &cp_ip, "/usr/local/bin/hydrophone")?;

        println!("Installing runtime packages");
        let packages = "set -euo pipefail\nexport DEBIAN_FRONTEND=noninteractive\nchmod +x /usr/local/bin/tachyk /usr/local/bin/kubectl /usr/local/bin/hydrophone 2>/dev/null || true\napt-get update -qq\napt-get install -y -qq crun curl jq iproute2 iptables conntrack socat ca-certificates dnsutils >/dev/null\n";
        std::thread::scope(|scope| -> Result<(), String> {
            let jobs: Vec<_> = nodes
                .iter()
                .map(|(_, ip)| scope.spawn(move || self.ssh(ip, packages)))
                .collect();
            for j in jobs {
                j.join()
                    .map_err(|_| "package installation thread panicked")??;
            }
            Ok(())
        })?;

        println!("Starting the control plane");
        self.ssh(
            &cp_ip,
            r#"set -euo pipefail
mkdir -p /var/lib/tachyk-data /var/lib/tachyk-pods /var/log/tachyk /root/.kube /root/cncf-out
nohup /usr/local/bin/tachyk serve --data-dir /var/lib/tachyk-data --listen 0.0.0.0:7443 --k8s-http 0.0.0.0:6443 --scheduler >/var/log/tachyk/serve.log 2>&1 &
for i in $(seq 1 120); do curl -skf https://127.0.0.1:6443/healthz >/dev/null 2>&1 && break; sleep 0.5; done
curl -skf https://127.0.0.1:6443/healthz >/dev/null
CA_B64=$(curl -sk https://127.0.0.1:6443/api/v1/namespaces/default/configmaps/kube-root-ca.crt | jq -r '.data["ca.crt"]' | base64 -w0)
cat >/root/.kube/config <<KCFG
apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://127.0.0.1:6443
    certificate-authority-data: ${CA_B64}
  name: tachyk
contexts:
- context:
    cluster: tachyk
    user: admin
  name: tachyk
current-context: tachyk
users:
- name: admin
  user:
    token: tachyk-admin
KCFG
NIC=$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -n1)
nohup /usr/local/bin/tachyk agent --addr 127.0.0.1:7443 --node cp1 --work-dir /var/lib/tachyk-pods --overlay-mode vxlan --overlay-interface "$NIC" >/var/log/tachyk/agent.log 2>&1 &
nohup /usr/local/bin/tachyk net --addr 127.0.0.1:7443 >/var/log/tachyk/net.log 2>&1 &
"#,
        )?;

        println!("Starting the workers");
        for (name, ip) in nodes.iter().skip(1) {
            let script = format!(
                r#"set -euo pipefail
mkdir -p /var/lib/tachyk-pods /var/log/tachyk
NIC=$(ip route get 1.1.1.1 | awk '{{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}}' | head -n1)
nohup /usr/local/bin/tachyk agent --addr {cp_ip}:7443 --node {name} --work-dir /var/lib/tachyk-pods --overlay-mode vxlan --overlay-interface "$NIC" >/var/log/tachyk/agent.log 2>&1 &
nohup /usr/local/bin/tachyk net --addr {cp_ip}:7443 >/var/log/tachyk/net.log 2>&1 &
"#
            );
            self.ssh(ip, &script)?;
        }

        println!("Waiting for three Ready nodes");
        self.ssh(
            &cp_ip,
            r#"set -euo pipefail
cnt=0
for i in $(seq 1 180); do
  cnt=$(kubectl get nodes --no-headers 2>/dev/null | awk '$2=="Ready"{c++} END{print c+0}')
  [ "$cnt" = "3" ] && break
  sleep 2
done
kubectl get nodes -o wide
[ "$cnt" = "3" ]
"#,
        )?;

        println!("Preflight: DNS and service account pod");
        self.ssh(
            &cp_ip,
            r#"set -euo pipefail
kubectl delete pod preflight-dns --ignore-not-found --wait=false >/dev/null 2>&1 || true
kubectl run preflight-dns --image=registry.k8s.io/e2e-test-images/busybox:1.36.1-1 --restart=Never -- sh -c "nslookup kubernetes.default.svc.cluster.local && test -f /var/run/secrets/kubernetes.io/serviceaccount/token && echo PREFLIGHT_OK"
ph=""
for i in $(seq 1 90); do
  ph=$(kubectl get pod preflight-dns -o jsonpath="{.status.phase}" 2>/dev/null || true)
  { [ "$ph" = "Succeeded" ] || [ "$ph" = "Failed" ]; } && break
  sleep 2
done
kubectl logs preflight-dns || true
kubectl delete pod preflight-dns --wait=false >/dev/null 2>&1 || true
[ "$ph" = "Succeeded" ]
"#,
        )?;

        println!("Running hydrophone --conformance");
        let started = utc_now();
        let result = self.ssh(
            &cp_ip,
            &format!(
                "set -uo pipefail\nrm -rf /root/cncf-out/*\nhydrophone --kubeconfig /root/.kube/config --conformance --conformance-image {CONFORMANCE_IMAGE} --output-dir /root/cncf-out --startup-timeout 10m --progress-status-interval 60s > /root/cncf-out/hydrophone.log 2>&1\nrc=$?\ntail -n 40 /root/cncf-out/hydrophone.log\necho HYDROPHONE_EXIT=$rc\ntest -f /root/cncf-out/junit_01.xml\n"
            ),
        );
        let finished = utc_now();
        let mut state = self.load_state()?;
        state["startedAtUtc"] = json!(started);
        state["finishedAtUtc"] = json!(finished);
        self.save_state(&state)?;
        // A failing suite still writes junit_01.xml; the report records the failures.
        result.map(|_| ())
    }

    fn collect(&self) -> Result<(), String> {
        let nodes = self.node_ips()?;
        let cp_ip = &nodes[0].1;
        std::fs::create_dir_all(&self.out_dir).map_err(|e| format!("out dir: {e}"))?;
        self.scp_from(
            cp_ip,
            "/root/cncf-out/junit_01.xml",
            &self.out_dir.join("junit_01.xml"),
        )?;
        let _ = self.scp_from(
            cp_ip,
            "/root/cncf-out/e2e.log",
            &self.out_dir.join("e2e.log"),
        );
        let _ = self.scp_from(
            cp_ip,
            "/root/cncf-out/hydrophone.log",
            &self.out_dir.join("hydrophone.log"),
        );
        let state = self.load_state().unwrap_or(Value::Null);
        let meta = json!({
            "startedAtUtc": state.get("startedAtUtc").cloned().unwrap_or(Value::Null),
            "finishedAtUtc": state.get("finishedAtUtc").cloned().unwrap_or(Value::Null),
            "serverType": self.server_type,
            "location": self.location,
            "nodes": NODES.len(),
            "conformanceImage": CONFORMANCE_IMAGE,
            "hydrophone": HYDROPHONE_VERSION,
        });
        std::fs::write(
            self.out_dir.join("run-metadata.json"),
            serde_json::to_string_pretty(&meta).unwrap_or_default() + "\n",
        )
        .map_err(|e| format!("cannot write run metadata: {e}"))?;
        println!("Collected results into {}", self.out_dir.display());
        Ok(())
    }

    fn list_servers(&self) -> Result<Vec<i64>, String> {
        let res = self.api(
            "GET",
            &format!(
                "/servers?label_selector={}&per_page=50",
                self.label_selector()
            ),
            None,
        )?;
        Ok(res
            .get("servers")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.get("id").and_then(Value::as_i64))
                    .collect()
            })
            .unwrap_or_default())
    }

    fn list_keys(&self) -> Result<Vec<i64>, String> {
        let res = self.api(
            "GET",
            &format!(
                "/ssh_keys?label_selector={}&per_page=50",
                self.label_selector()
            ),
            None,
        )?;
        Ok(res
            .get("ssh_keys")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.get("id").and_then(Value::as_i64))
                    .collect()
            })
            .unwrap_or_default())
    }

    fn cleanup(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        for id in self.list_servers()? {
            println!("Deleting server {id}");
            if let Err(e) = self.api("DELETE", &format!("/servers/{id}"), None) {
                errors.push(e);
            }
        }
        std::thread::sleep(Duration::from_secs(5));
        for id in self.list_keys()? {
            println!("Deleting SSH key {id}");
            if let Err(e) = self.api("DELETE", &format!("/ssh_keys/{id}"), None) {
                errors.push(e);
            }
        }
        let servers = self.list_servers()?;
        let keys = self.list_keys()?;
        if !servers.is_empty() || !keys.is_empty() {
            errors.push(format!(
                "leftover resources with label {}: {} server(s), {} SSH key(s)",
                self.label_selector(),
                servers.len(),
                keys.len()
            ));
        }
        if errors.is_empty() {
            println!(
                "Cleanup complete: no resources with label {} remain",
                self.label_selector()
            );
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

pub fn run(root: &Path, args: &[String]) -> bool {
    let Some(action) = args.first().map(String::as_str) else {
        eprintln!("{USAGE}");
        return false;
    };
    let mut state_dir = None;
    let mut out_dir = None;
    let mut binary = None;
    let mut server_type = "cpx32".to_string();
    let mut location = "fsn1".to_string();
    let mut i = 1;
    while i < args.len() {
        let value = args.get(i + 1).cloned();
        match (args[i].as_str(), value) {
            ("--state-dir", Some(v)) => state_dir = Some(v),
            ("--out-dir", Some(v)) => out_dir = Some(v),
            ("--binary", Some(v)) => binary = Some(v),
            ("--server-type", Some(v)) => server_type = v,
            ("--location", Some(v)) => location = v,
            (other, _) => {
                eprintln!("conformance-lab: unknown option or missing value for `{other}`");
                eprintln!("{USAGE}");
                return false;
            }
        }
        i += 2;
    }
    let abs = |p: String| {
        if Path::new(&p).is_absolute() {
            PathBuf::from(p)
        } else {
            root.join(p)
        }
    };
    let run_id = sanitize_id(
        &std::env::var("CONFORMANCE_RUN_ID")
            .or_else(|_| std::env::var("GITHUB_RUN_ID"))
            .unwrap_or_else(|_| "local".into()),
    );
    let token = std::env::var("HCLOUD_TOKEN").unwrap_or_default();
    if token.trim().is_empty() {
        eprintln!("conformance-lab: HCLOUD_TOKEN is not set");
        return false;
    }
    let lab = Lab {
        state_dir: state_dir
            .map(&abs)
            .unwrap_or_else(|| root.join("target/conformance-lab")),
        out_dir: out_dir
            .map(&abs)
            .unwrap_or_else(|| root.join("target/conformance-results")),
        binary: binary
            .map(abs)
            .unwrap_or_else(|| root.join("target/release/tachyk")),
        server_type,
        location,
        run_id,
        token,
    };
    let result = match action {
        "provision" => lab.provision(),
        "run" => lab.run_suite(),
        "collect" => lab.collect(),
        "cleanup" => lab.cleanup(),
        other => {
            eprintln!("conformance-lab: unknown action `{other}`");
            eprintln!("{USAGE}");
            return false;
        }
    };
    match result {
        Ok(()) => true,
        Err(e) => {
            eprintln!("conformance-lab {action}: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_ids_are_label_safe() {
        assert_eq!(sanitize_id("12345"), "12345");
        assert_eq!(sanitize_id("a b/c"), "abc");
        assert_eq!(sanitize_id(""), "local");
    }
}
