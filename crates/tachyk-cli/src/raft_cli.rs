use clap::Subcommand;
use std::net::SocketAddr;
use std::time::Instant;
use tachyk_api::{Client, Endpoint};
use tachyk_raft::PeerConfig;

#[derive(Subcommand, Debug)]
pub enum ClusterCmd {
    /// Print Raft cluster status (node_id, role, term, leader, commit/applied index, peer health).
    Status,
}

pub fn parse_peers(
    spec: &str,
    self_id: u64,
) -> Result<Vec<PeerConfig>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((id_s, addr_s)) = item.split_once('=') else {
            return Err(format!("invalid peer '{item}' (expected id=host:port)").into());
        };
        let id: u64 = id_s.parse()?;
        if id == self_id {
            continue;
        }
        let raft_addr: SocketAddr = addr_s.parse()?;
        out.push(PeerConfig { id, raft_addr });
    }
    Ok(out)
}

pub async fn run_cluster_cmd(
    addr: Option<&str>,
    cmd: ClusterCmd,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        ClusterCmd::Status => {
            let a = addr.ok_or("--addr <uds|tcp> is required for tachyk cluster status")?;
            let ep = Endpoint::parse(a)?;
            let mut cli = Client::connect(&ep).await?;
            let st = cli.cluster_status().await?;
            println!("{st}");
        }
    }
    Ok(())
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub async fn run_bench_raft(
    addrs: String,
    write_ops: usize,
    read_ops: usize,
    threads: usize,
    value_size: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let endpoints: Vec<Endpoint> = addrs
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Endpoint::parse)
        .collect::<Result<_, _>>()?;
    if endpoints.is_empty() {
        return Err("at least one endpoint required in --addrs".into());
    }

    // Discover leader endpoint for direct benchmarks
    let mut leader_ep = endpoints[0].clone();
    for ep in &endpoints {
        if let Ok(mut cli) = Client::connect(ep).await
            && let Ok(st) = cli.cluster_status().await
            && st.contains("role=leader")
        {
            leader_ep = ep.clone();
            break;
        }
    }
    println!(
        "tachyk bench-raft | leader={leader_ep} nodes={} write_ops={write_ops} read_ops={read_ops} threads={threads} value_size={value_size}B",
        endpoints.len()
    );

    let val = vec![b'r'; value_size];

    // 1. 1T Durable Quorum Write
    {
        let ops_1t = (write_ops / 4).clamp(200, 1000);
        let mut cli = Client::connect(&leader_ep).await?;
        let mut lats = Vec::with_capacity(ops_1t);
        let t_all = Instant::now();
        for i in 0..ops_1t {
            let k = format!("raft/d1/{i:06}");
            let t0 = Instant::now();
            cli.put(k.as_bytes(), &val, true).await?;
            lats.push(t0.elapsed().as_secs_f64() * 1e6);
        }
        let sec = t_all.elapsed().as_secs_f64();
        lats.sort_by(|a, b| a.total_cmp(b));
        println!(
            "raft_durable_write_1t  | ops={ops_1t:6} | throughput={:9.0}/s | p50={:8.2} µs | p95={:8.2} µs | p99={:8.2} µs | total={sec:.3}s",
            ops_1t as f64 / sec.max(1e-9),
            percentile(&lats, 0.50),
            percentile(&lats, 0.95),
            percentile(&lats, 0.99),
        );
    }

    // 2. MT Durable Quorum Write (Group-Commit) & MT Hot-Batch Quorum Write
    for (label, durable) in [
        ("raft_durable_write_mt", true),
        ("raft_hot_write_mt", false),
    ] {
        let per = (write_ops / threads).max(1);
        let t_all = Instant::now();
        let mut tasks = Vec::with_capacity(threads);
        for tid in 0..threads {
            let ep = leader_ep.clone();
            let v = val.clone();
            let tag = if durable { "dm" } else { "hm" };
            tasks.push(tokio::spawn(async move {
                let mut cli = Client::connect(&ep).await.unwrap();
                let mut lats = Vec::with_capacity(per);
                for i in 0..per {
                    let k = format!("raft/{tag}/{tid}/{i:06}");
                    let t0 = Instant::now();
                    cli.put(k.as_bytes(), &v, durable).await.unwrap();
                    lats.push(t0.elapsed().as_secs_f64() * 1e6);
                }
                lats
            }));
        }
        let mut all_lats = Vec::with_capacity(per * threads);
        for t in tasks {
            all_lats.extend(t.await?);
        }
        let sec = t_all.elapsed().as_secs_f64();
        all_lats.sort_by(|a, b| a.total_cmp(b));
        let total = all_lats.len();
        println!(
            "{label:22} | ops={total:6} | throughput={:9.0}/s | p50={:8.2} µs | p95={:8.2} µs | p99={:8.2} µs | total={sec:.3}s",
            total as f64 / sec.max(1e-9),
            percentile(&all_lats, 0.50),
            percentile(&all_lats, 0.95),
            percentile(&all_lats, 0.99),
        );
    }

    // 3. MT Read across cluster
    {
        let per = (read_ops / threads).max(1);
        let t_all = Instant::now();
        let mut tasks = Vec::with_capacity(threads);
        for tid in 0..threads {
            let ep = endpoints[tid % endpoints.len()].clone();
            tasks.push(tokio::spawn(async move {
                let mut cli = Client::connect(&ep).await.unwrap();
                let mut lats = Vec::with_capacity(per);
                for i in 0..per {
                    let k = format!("raft/d1/{:06}", i % 200);
                    let t0 = Instant::now();
                    let _ = cli.get(k.as_bytes()).await.unwrap();
                    lats.push(t0.elapsed().as_secs_f64() * 1e6);
                }
                lats
            }));
        }
        let mut all_lats = Vec::with_capacity(per * threads);
        for t in tasks {
            all_lats.extend(t.await?);
        }
        let sec = t_all.elapsed().as_secs_f64();
        all_lats.sort_by(|a, b| a.total_cmp(b));
        let total = all_lats.len();
        println!(
            "raft_read_mt           | ops={total:6} | throughput={:9.0}/s | p50={:8.2} µs | p95={:8.2} µs | p99={:8.2} µs | total={sec:.3}s",
            total as f64 / sec.max(1e-9),
            percentile(&all_lats, 0.50),
            percentile(&all_lats, 0.95),
            percentile(&all_lats, 0.99),
        );
    }

    Ok(())
}
