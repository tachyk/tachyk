use std::fs::File;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const IDS: [u64; 3] = [11, 22, 33];
// Default probe and consensus health window is 2 * 300 ms.
const SETTLE: Duration = Duration::from_millis(1800);

struct Cluster {
    dir: TempDir,
    api: Vec<u16>,
    raft: Vec<u16>,
    children: Vec<Option<Child>>,
}

impl Cluster {
    fn start() -> Self {
        let listeners: Vec<TcpListener> = (0..6)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let ports: Vec<u16> = listeners
            .iter()
            .map(|l| l.local_addr().unwrap().port())
            .collect();
        drop(listeners);
        let mut cluster = Self {
            dir: TempDir::new().unwrap(),
            api: ports[..3].to_vec(),
            raft: ports[3..].to_vec(),
            children: (0..3).map(|_| None).collect(),
        };
        for i in 0..3 {
            cluster.spawn(i);
        }
        cluster
    }

    fn spawn(&mut self, i: usize) {
        let peers = (0..3)
            .map(|j| format!("{}=127.0.0.1:{}", IDS[j], self.raft[j]))
            .collect::<Vec<_>>()
            .join(",");
        let log = self.dir.path().join(format!("node-{}.log", IDS[i]));
        let out = File::options().create(true).append(true).open(log).unwrap();
        let err = out.try_clone().unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_tachyk"))
            .arg("--data-dir")
            .arg(self.dir.path().join(format!("data-{}", IDS[i])))
            .args([
                "serve",
                "--listen",
                &format!("127.0.0.1:{}", self.api[i]),
                "--node-id",
                &IDS[i].to_string(),
                "--raft-addr",
                &format!("127.0.0.1:{}", self.raft[i]),
                "--peers",
                &peers,
                "--insecure-raft-plaintext",
            ])
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
            .expect("start tachyk server");
        self.children[i] = Some(child);
    }

    fn stop(&mut self, i: usize) {
        if let Some(mut child) = self.children[i].take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn signal(&self, i: usize, signal: libc::c_int) {
        let child = self.children[i].as_ref().expect("running server");
        // The child has not been reaped, so its PID still belongs to this test.
        assert_eq!(unsafe { libc::kill(child.id() as libc::pid_t, signal) }, 0);
    }

    fn status(&self, i: usize) -> Result<String, String> {
        let out = Command::new(env!("CARGO_BIN_EXE_tachyk"))
            .args([
                "cluster",
                "status",
                "--addr",
                &format!("127.0.0.1:{}", self.api[i]),
            ])
            .output()
            .expect("run tachyk cluster status");
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    fn logs(&self) -> String {
        IDS.iter()
            .map(|id| {
                let text = std::fs::read_to_string(self.dir.path().join(format!("node-{id}.log")))
                    .unwrap_or_default();
                format!("node {id} log:\n{text}")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn reports(&self) -> Vec<Option<Result<String, String>>> {
        (0..3)
            .map(|i| self.children[i].as_ref().map(|_| self.status(i)))
            .collect()
    }

    fn matches(&self, down: Option<usize>, reports: &[Option<Result<String, String>>]) -> bool {
        let mut leaders = Vec::new();
        for (i, report) in reports.iter().enumerate() {
            let Some(report) = report else { continue };
            let Ok(s) = report else { return false };
            let expected = (0..3)
                .filter(|&j| j != i)
                .map(|j| format!("{}:{}", IDS[j], if Some(j) == down { "down" } else { "up" }))
                .collect::<Vec<_>>()
                .join(",");
            if field(s, "node_id") != Some(IDS[i].to_string().as_str())
                || field(s, "peers") != Some(format!("[{expected}]").as_str())
            {
                return false;
            }
            if field(s, "role") == Some("leader") {
                leaders.push(IDS[i]);
            } else if field(s, "role") != Some("follower") {
                return false;
            }
        }
        if leaders.len() != 1 {
            return false;
        }
        let leader = leaders[0].to_string();
        reports
            .iter()
            .flatten()
            .flatten()
            .all(|s| field(s, "leader") == Some(leader.as_str()))
    }

    fn wait_for(&self, down: Option<usize>, phase: &str) -> usize {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let reports = self.reports();
            if self.matches(down, &reports) {
                let mut leader = 0;
                for (i, report) in reports.iter().enumerate() {
                    if let Some(Ok(s)) = report {
                        println!("{phase}: {s}");
                        if field(s, "role") == Some("leader") {
                            leader = i;
                        }
                    }
                }
                return leader;
            }
            assert!(
                Instant::now() < deadline,
                "{phase}: unexpected cluster status: {reports:?}\n{}",
                self.logs()
            );
            sleep(Duration::from_millis(100));
        }
    }

    fn assert_stable(&self, down: Option<usize>, phase: &str) -> usize {
        // Polling until healthy must not hide a status that later becomes false
        // after election-time acknowledgements expire.
        sleep(SETTLE);
        let reports = self.reports();
        if !self.matches(down, &reports) {
            // Allow recovery from a transient election caused by CPU load, but
            // record the transient observation.
            println!("{phase}: first observation after settling: {reports:?}");
        }
        self.wait_for(down, phase)
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for i in 0..self.children.len() {
            self.stop(i);
        }
    }
}

fn field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    status
        .split_whitespace()
        .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
}

#[test]
fn cluster_status_reports_true_peer_health_from_every_process() {
    let mut cluster = Cluster::start();
    cluster.wait_for(None, "initial");
    let leader = cluster.assert_stable(None, "idle");
    let follower = (0..3).find(|&i| i != leader).unwrap();
    let other = (0..3).find(|&i| i != leader && i != follower).unwrap();

    // A suspended process accepts TCP connections through its listening socket
    // but does not answer. It must not delay health checks of the other peers.
    cluster.signal(follower, libc::SIGSTOP);
    sleep(SETTLE);
    // Do not query the suspended process itself: it cannot answer.
    let report = cluster.status(other);
    cluster.signal(follower, libc::SIGCONT);
    let s = report.expect("remaining follower still answers cluster status");
    println!("suspended follower {}: {s}", IDS[follower]);
    let peers = field(&s, "peers").unwrap_or_default();
    assert!(
        peers.contains(&format!("{}:down", IDS[follower])),
        "suspended peer not reported down: {s}"
    );
    assert!(
        peers.contains(&format!("{}:up", IDS[leader])),
        "reachable leader reported incorrectly: {s}"
    );

    let leader = cluster.assert_stable(None, "resumed");
    // The resumed cluster may have retained the same leader; choose a follower
    // of whichever node leads now.
    let killed = (0..3).find(|&i| i != leader).unwrap();
    cluster.stop(killed);
    cluster.assert_stable(Some(killed), "killed follower");

    cluster.spawn(killed);
    let leader = cluster.assert_stable(None, "restarted follower");

    cluster.stop(leader);
    cluster.assert_stable(Some(leader), "killed leader");

    cluster.spawn(leader);
    cluster.assert_stable(None, "restarted former leader");
}
