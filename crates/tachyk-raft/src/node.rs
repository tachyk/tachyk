use crate::model::{
    ClusterStatus, LogEntry, NodeId, PeerConfig, RaftCommand, RaftError, RaftSnapshot, Role,
};
use crate::rpc::{PeerTransport, RaftRpc, RaftTlsConfig, read_rpc_frame, write_rpc_frame};
use crate::storage::{HardState, RaftStorage};
use bytes::Bytes;
use parking_lot::Mutex as SyncMutex;
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tachyk_api::{BoxFuture, WriteBackend, kernel_tune};
use tachyk_store::Store;
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Clone)]
pub struct RaftConfig {
    pub node_id: NodeId,
    pub data_dir: PathBuf,
    pub raft_addr: SocketAddr,
    pub peers: Vec<PeerConfig>,
    pub heartbeat_interval_ms: u64,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub max_batch_size: usize,
    /// Leader lease duration in milliseconds (strictly clamped below `election_timeout_min_ms`).
    /// Set to 0 to default to `election_timeout_min_ms / 2`.
    pub lease_duration_ms: u64,
    /// Maximum concurrent pipelined AppendEntries batches in flight from the leader.
    pub max_in_flight_appends: usize,
    /// Linux kTLS offload mode for Raft mTLS peer connections (always Off in FIPS builds).
    pub ktls_mode: tachyk_security::KtlsMode,
}

impl RaftConfig {
    pub fn quorum_size(&self) -> usize {
        let total = self.peers.len() + 1;
        (total / 2) + 1
    }

    /// Returns the effective monotonic leader lease duration, guaranteed strictly smaller
    /// than `election_timeout_min_ms` so linearizable lease reads remain safe.
    pub fn effective_lease_duration(&self) -> Duration {
        let max_safe = self.election_timeout_min_ms.saturating_sub(1).max(1);
        let requested = if self.lease_duration_ms == 0 {
            (self.election_timeout_min_ms / 2).max(1)
        } else {
            self.lease_duration_ms
        };
        Duration::from_millis(requested.min(max_safe))
    }

    pub fn effective_max_in_flight(&self) -> usize {
        self.max_in_flight_appends.clamp(1, 32)
    }
}

struct PendingProposal {
    cmd: RaftCommand,
    durable: bool,
    resp_tx: oneshot::Sender<Result<(u64, u64), RaftError>>,
}

struct RaftInner {
    storage: RaftStorage,
    peers: Vec<PeerConfig>,
    pending_conf_change_index: Option<u64>,
    role: Role,
    leader_id: Option<NodeId>,
    commit_index: u64,
    applied_index: u64,
    last_leader_contact: Instant,
    lease_valid_until: Option<Instant>,
    /// After a voluntary step-down, do not campaign until this instant so a
    /// follower can win the next election instead of the former leader.
    campaign_suppressed_until: Option<Instant>,
    next_index: HashMap<NodeId, u64>,
    match_index: HashMap<NodeId, u64>,
    peer_last_ack: HashMap<NodeId, Instant>,
    /// Reachability observed by followers and candidates. Kept separate from
    /// consensus acknowledgements so status probes cannot affect Raft leases.
    peer_last_probe: HashMap<NodeId, Instant>,
    /// Tracks (revision, durable_revision) returned by Store::put/delete for each applied Raft index.
    applied_revs: HashMap<u64, (u64, u64)>,
}

fn quorum_for_peers(peer_count: usize) -> usize {
    let total = peer_count + 1;
    (total / 2) + 1
}

impl RaftInner {
    fn quorum_size(&self) -> usize {
        let total = self.peers.len() + 1;
        (total / 2) + 1
    }
}

const PROPOSAL_TIMEOUT: Duration = Duration::from_millis(1500);

const RAFT_TLS_REQUIRED: &str = "Raft peer RPCs require mutual TLS: configure --tls-cert, --tls-key, and --tls-client-ca (or pass --insecure-raft-plaintext only on an isolated network)";

pub struct RaftNode {
    cfg: RaftConfig,
    store: Arc<Store>,
    inner: SyncMutex<RaftInner>,
    transport: Arc<PeerTransport>,
    proposal_tx: mpsc::Sender<PendingProposal>,
    proposal_rx: tokio::sync::Mutex<Option<mpsc::Receiver<PendingProposal>>>,
    /// Optional test hook: when true, drops all outgoing/incoming peer RPCs (simulates network partition).
    isolated: AtomicBool,
    /// Optional `io_uring` network receive reactor for incoming Raft peer connections.
    io_uring_net: SyncMutex<Option<Arc<tachyk_api::IoUringNetReactor>>>,
    tls: Option<RaftTlsConfig>,
    require_peer_tls: AtomicBool,
}

/// A Raft peer listener bound before the server starts serving clients.
pub struct RaftListener(tokio::net::TcpListener);

enum BatchFate {
    Committed(Vec<(u64, u64)>),
    LeadershipLost(Option<NodeId>),
    Failed,
}

impl RaftNode {
    pub fn open(cfg: RaftConfig, store: Arc<Store>) -> Result<Arc<Self>, RaftError> {
        Self::open_with_tls(cfg, store, None)
    }

    pub fn open_with_tls(
        cfg: RaftConfig,
        store: Arc<Store>,
        tls: Option<RaftTlsConfig>,
    ) -> Result<Arc<Self>, RaftError> {
        let storage = RaftStorage::open(&cfg.data_dir)?;
        let initial_peers = storage
            .persisted_peers
            .clone()
            .unwrap_or_else(|| cfg.peers.clone());
        let peer_pairs: Vec<(NodeId, SocketAddr)> =
            initial_peers.iter().map(|p| (p.id, p.raft_addr)).collect();
        let tls = tls.map(|t| t.with_ktls(cfg.ktls_mode));
        let transport = Arc::new(PeerTransport::new_with_ktls(
            &peer_pairs,
            tls.clone(),
            cfg.ktls_mode,
        ));
        let (proposal_tx, proposal_rx) = mpsc::channel(4096);

        let snap_idx = storage.snapshot_meta.last_included_index;
        let inner = RaftInner {
            storage,
            peers: initial_peers,
            pending_conf_change_index: None,
            role: Role::Follower,
            leader_id: None,
            commit_index: snap_idx,
            applied_index: snap_idx,
            last_leader_contact: Instant::now(),
            lease_valid_until: None,
            campaign_suppressed_until: None,
            next_index: HashMap::new(),
            match_index: HashMap::new(),
            peer_last_ack: HashMap::new(),
            peer_last_probe: HashMap::new(),
            applied_revs: HashMap::new(),
        };

        Ok(Arc::new(Self {
            cfg,
            store,
            inner: SyncMutex::new(inner),
            transport,
            proposal_tx,
            proposal_rx: tokio::sync::Mutex::new(Some(proposal_rx)),
            isolated: AtomicBool::new(false),
            io_uring_net: SyncMutex::new(None),
            tls,
            require_peer_tls: AtomicBool::new(false),
        }))
    }

    /// Refuses plaintext peer RPCs, including membership changes that add the first peer.
    /// Call before running the node.
    pub fn require_peer_tls(&self) {
        self.require_peer_tls.store(true, Ordering::SeqCst);
    }

    fn plaintext_peers_refused(&self) -> bool {
        self.tls.is_none() && self.require_peer_tls.load(Ordering::SeqCst)
    }

    /// Attaches an optional `io_uring` network receive reactor for incoming peer RPC streams.
    pub fn set_io_uring_net(&self, reactor: Option<Arc<tachyk_api::IoUringNetReactor>>) {
        *self.io_uring_net.lock() = reactor;
    }

    pub fn node_id(&self) -> NodeId {
        self.cfg.node_id
    }

    /// Returns the current active peer list (excluding self).
    pub fn peers(&self) -> Vec<PeerConfig> {
        self.inner.lock().peers.clone()
    }

    /// Dynamically adds a voting peer via single-server Raft membership change.
    /// Rejects concurrent uncommitted membership changes to preserve Raft quorum safety.
    pub async fn add_voter(
        &self,
        id: NodeId,
        raft_addr: SocketAddr,
    ) -> Result<(u64, u64), RaftError> {
        if id == self.cfg.node_id {
            return Err(RaftError::InvalidMembership(
                "cannot add self as peer".to_string(),
            ));
        }
        {
            let g = self.inner.lock();
            if g.pending_conf_change_index
                .is_some_and(|idx| idx > g.commit_index)
            {
                return Err(RaftError::ConfChangeInProgress);
            }
            if g.peers
                .iter()
                .any(|p| p.id == id && p.raft_addr == raft_addr)
            {
                return Ok((g.applied_index, g.commit_index));
            }
        }
        self.propose(RaftCommand::AddVoter { id, raft_addr }, true)
            .await
    }

    /// Dynamically removes a voting peer via single-server Raft membership change.
    pub async fn remove_voter(&self, id: NodeId) -> Result<(u64, u64), RaftError> {
        {
            let g = self.inner.lock();
            if g.pending_conf_change_index
                .is_some_and(|idx| idx > g.commit_index)
            {
                return Err(RaftError::ConfChangeInProgress);
            }
            if id != self.cfg.node_id && !g.peers.iter().any(|p| p.id == id) {
                return Err(RaftError::InvalidMembership(format!(
                    "peer node_id={id} not in cluster"
                )));
            }
        }
        self.propose(RaftCommand::RemoveVoter { id }, true).await
    }

    pub fn set_isolated(&self, isolated: bool) {
        self.isolated.store(isolated, Ordering::SeqCst);
        if isolated {
            self.inner.lock().lease_valid_until = None;
        }
    }

    /// Returns `true` if this node is the current Leader and holds an unexpired monotonic quorum lease.
    pub fn has_valid_lease(&self) -> bool {
        if self.isolated.load(Ordering::SeqCst) {
            return false;
        }
        let g = self.inner.lock();
        if g.role != Role::Leader {
            return false;
        }
        if g.peers.is_empty() {
            return true;
        }
        g.lease_valid_until
            .is_some_and(|until| Instant::now() < until)
    }

    /// Linearizable quorum read barrier returning the safe `commit_index`.
    /// Fast path: when the leader holds a valid monotonic lease (< election_timeout_min),
    /// completes immediately with zero network round-trips.
    /// Slow path: confirms quorum leadership via a parallel heartbeat round to renew the lease.
    pub async fn linearizable_read(&self) -> Result<u64, RaftError> {
        if self.isolated.load(Ordering::SeqCst) {
            return Err(RaftError::NoQuorum);
        }
        let (role, leader_id, term, last_idx, commit_idx, lease_ok) = {
            let g = self.inner.lock();
            let ok = g.role == Role::Leader
                && (g.peers.is_empty()
                    || g.lease_valid_until
                        .is_some_and(|until| Instant::now() < until));
            (
                g.role,
                g.leader_id,
                g.storage.hard_state.current_term,
                g.storage.last_index(),
                g.commit_index,
                ok,
            )
        };

        if role != Role::Leader {
            return Err(RaftError::NotLeader(leader_id));
        }
        if lease_ok {
            return Ok(commit_idx);
        }

        // Slow path: confirm leadership with quorum to renew the monotonic lease.
        let committed = self.replicate_to_quorum_ref(term, last_idx, false).await;
        if !committed {
            return Err(RaftError::NoQuorum);
        }
        Ok(self.inner.lock().commit_index)
    }

    pub fn is_leader(&self) -> bool {
        self.inner.lock().role == Role::Leader
    }

    /// Gracefully steps down from leadership to Follower so an up-to-date peer
    /// can assume leadership during rolling control-plane upgrades.
    /// Returns `true` if this node was leader and stepped down, `false` otherwise.
    pub fn step_down(&self) -> bool {
        let mut g = self.inner.lock();
        if g.role != Role::Leader {
            return false;
        }
        g.role = Role::Follower;
        g.leader_id = None;
        g.lease_valid_until = None;
        // Refresh our own contact timestamp so healthy peers with shorter
        // remaining election timers win the next election first.
        g.last_leader_contact = Instant::now();
        // Keep this node from campaigning long enough for a follower to be
        // elected. Refreshing last_leader_contact alone is not sufficient:
        // under load the former leader can still win the next election.
        let suppress_ms = self
            .cfg
            .election_timeout_max_ms
            .saturating_mul(8)
            .max(2_000);
        g.campaign_suppressed_until = Some(Instant::now() + Duration::from_millis(suppress_ms));
        true
    }

    pub fn applied_index(&self) -> u64 {
        self.inner.lock().applied_index
    }

    /// Attaches this Raft node as the write replicator on its underlying `Store`,
    /// so all store mutations (including the Kubernetes HTTP shim and controllers)
    /// replicate through Raft consensus.
    pub fn attach_store_replicator(self: &Arc<Self>, durable: bool) {
        let handle = tokio::runtime::Handle::current();
        let rep = Arc::new(RaftStoreReplicator {
            raft: Arc::clone(self),
            handle,
            durable,
        });
        let _ = self.store.set_replicator(rep);
    }

    fn peer_healthy_window(&self) -> Duration {
        Duration::from_millis(self.cfg.election_timeout_max_ms * 2)
    }

    /// Followers receive Raft messages only from the leader. Probe each peer
    /// directly so that every node can report accurate reachability. Each peer
    /// has at most one probe in flight, and an unresponsive peer does not delay
    /// probes of the others.
    async fn run_peer_probes(self: Arc<Self>, mut stop: tokio::sync::broadcast::Receiver<()>) {
        let period = (self.peer_healthy_window() / 3).max(Duration::from_millis(20));
        let timeout = self.peer_healthy_window().max(Duration::from_millis(20));
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut probes = tokio::task::JoinSet::new();
        let mut active = HashMap::<(NodeId, SocketAddr), tokio::task::Id>::new();

        loop {
            tokio::select! {
                biased;
                _ = stop.recv() => break,
                Some(done) = probes.join_next_with_id(), if !probes.is_empty() => {
                    let id = match done {
                        Ok((id, ())) => id,
                        Err(e) => e.id(),
                    };
                    active.retain(|_, task| *task != id);
                }
                _ = ticker.tick() => {
                    if self.isolated.load(Ordering::SeqCst) {
                        continue;
                    }
                    let (peers, term) = {
                        let g = self.inner.lock();
                        if g.role == Role::Leader {
                            continue;
                        }
                        (g.peers.clone(), g.storage.hard_state.current_term)
                    };
                    for peer in peers {
                        let key = (peer.id, peer.raft_addr);
                        if active.contains_key(&key) {
                            continue;
                        }
                        let node = Arc::clone(&self);
                        let handle = probes.spawn(async move {
                            // PreVote is read-only and understood by earlier
                            // releases, including during rolling upgrades.
                            // Using the current (not next) term means this
                            // request cannot be granted as a vote.
                            let req = RaftRpc::PreVoteReq {
                                next_term: term,
                                candidate_id: node.cfg.node_id,
                                last_log_index: 0,
                                last_log_term: 0,
                            };
                            let res = tokio::time::timeout(
                                timeout,
                                crate::rpc::send_one_shot_rpc_with_tls(
                                    peer.raft_addr,
                                    &req,
                                    timeout,
                                    node.tls
                                        .as_ref()
                                        .map(|t| (Arc::clone(&t.client_config), t.server_name.as_str())),
                                ),
                            ).await;
                            if !matches!(res, Ok(Ok(RaftRpc::PreVoteResp { .. }))) {
                                return;
                            }
                            let mut g = node.inner.lock();
                            if !node.isolated.load(Ordering::SeqCst)
                                && g.peers.iter().any(|p| {
                                    p.id == peer.id && p.raft_addr == peer.raft_addr
                                })
                            {
                                g.peer_last_probe.insert(peer.id, Instant::now());
                            }
                        });
                        active.insert(key, handle.id());
                    }
                }
            }
        }
    }

    pub fn status(&self) -> ClusterStatus {
        let g = self.inner.lock();
        let now = Instant::now();
        let healthy_window = self.peer_healthy_window();
        let recent =
            |t: Option<&Instant>| t.is_some_and(|t| now.duration_since(*t) <= healthy_window);
        let use_probes = g.role != Role::Leader && !self.isolated.load(Ordering::SeqCst);
        let peer_health = g
            .peers
            .iter()
            .map(|p| {
                let ok = recent(g.peer_last_ack.get(&p.id))
                    || (use_probes && recent(g.peer_last_probe.get(&p.id)));
                (p.id, ok)
            })
            .collect();
        ClusterStatus {
            node_id: self.cfg.node_id,
            role: g.role,
            term: g.storage.hard_state.current_term,
            leader_id: g.leader_id,
            commit_index: g.commit_index,
            applied_index: g.applied_index,
            last_log_index: g.storage.last_index(),
            snapshot_index: g.storage.snapshot_meta.last_included_index,
            peer_health,
        }
    }

    /// Compacts the Raft log up to `applied_index`, forcing lagging followers to catch up via
    /// `InstallSnapshot`.
    pub fn compact_log(&self) -> Result<u64, RaftError> {
        let mut g = self.inner.lock();
        let idx = g.applied_index;
        if let Some(term) = g.storage.term_at(idx) {
            g.storage.compact_up_to(idx, term)?;
            Ok(idx)
        } else {
            Ok(g.storage.snapshot_meta.last_included_index)
        }
    }

    async fn leader_read(&self, key: &[u8]) -> Result<Option<tachyk_store::Entry>, String> {
        let index = self.linearizable_read().await.map_err(|e| e.to_string())?;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
        while self.applied_index() < index {
            if tokio::time::Instant::now() >= deadline {
                return Err("leader did not apply committed entries in time".to_string());
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        if !self.is_leader() {
            return Err(RaftError::NotLeader(self.inner.lock().leader_id).to_string());
        }
        self.store.get_checked(key).map_err(|e| e.to_string())
    }

    /// Reads a key from the current leader after confirming its leadership.
    async fn consistent_read(&self, key: Bytes) -> Result<Option<tachyk_store::Entry>, String> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
        let mut last_err = RaftError::NoLeader.to_string();
        let req = RaftRpc::ForwardReadReq { key: key.clone() };
        loop {
            if self.isolated.load(Ordering::SeqCst) {
                return Err(RaftError::NoQuorum.to_string());
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(last_err);
            }
            let (role, leader_id) = {
                let g = self.inner.lock();
                (g.role, g.leader_id)
            };
            if role == Role::Leader {
                match self.leader_read(&key).await {
                    Ok(entry) => return Ok(entry),
                    Err(e) => last_err = e,
                }
            } else if let Some(lid) = leader_id.filter(|&id| id != self.cfg.node_id) {
                let timeout = remaining.min(Duration::from_millis(700));
                match self.transport.send_rpc(lid, &req, timeout).await {
                    Ok(RaftRpc::ForwardReadResp {
                        ok: true, entry, ..
                    }) => return Ok(entry),
                    Ok(RaftRpc::ForwardReadResp { error, .. }) => last_err = error,
                    Ok(_) => last_err = "unexpected response to forwarded read".to_string(),
                    Err(e) => {
                        // Leaders running an older release do not support forwarded reads.
                        // A committed barrier write establishes the same ordering.
                        if self.inner.lock().role != Role::Leader {
                            return self.barrier_read(&key).await;
                        }
                        last_err = e.to_string();
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn barrier_read(&self, key: &[u8]) -> Result<Option<tachyk_store::Entry>, String> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let barrier = Bytes::from(format!(
            "tachyk/system/read-barrier/{}-{}-{}-{}",
            self.cfg.node_id,
            std::process::id(),
            nonce,
            seq
        ));
        self.propose(
            RaftCommand::Put {
                key: barrier.clone(),
                value: Bytes::from_static(b"1"),
            },
            false,
        )
        .await
        .map_err(|e| e.to_string())?;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(2000);
        let result = loop {
            if self.store.get(&barrier).is_some() {
                break self.store.get_checked(key).map_err(|e| e.to_string());
            }
            if tokio::time::Instant::now() >= deadline {
                break Err("node did not apply the read barrier in time".to_string());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        let _ = self
            .propose(RaftCommand::Delete { key: barrier }, false)
            .await;
        result
    }

    /// Proposes a Put or Delete command. If this node is the Leader, commits via Raft quorum;
    /// if Follower, forwards transparently to the current Leader; if no quorum/leader, returns error.
    pub async fn propose(&self, cmd: RaftCommand, durable: bool) -> Result<(u64, u64), RaftError> {
        if matches!(cmd, RaftCommand::AddVoter { .. }) && self.plaintext_peers_refused() {
            return Err(RaftError::InvalidMembership(RAFT_TLS_REQUIRED.to_string()));
        }
        let deadline = tokio::time::Instant::now() + PROPOSAL_TIMEOUT;
        let mut last_err = RaftError::NoLeader;

        loop {
            if self.isolated.load(Ordering::SeqCst) {
                return Err(RaftError::NoQuorum);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(last_err);
            }

            let (role, leader_id) = {
                let g = self.inner.lock();
                (g.role, g.leader_id)
            };

            if role != Role::Leader {
                let Some(lid) = leader_id.filter(|&id| id != self.cfg.node_id) else {
                    last_err = RaftError::NoLeader;
                    if remaining <= Duration::from_millis(25) {
                        return Err(last_err);
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                };
                let req = RaftRpc::ForwardWriteReq {
                    durable,
                    cmd: cmd.clone(),
                };
                let rpc_timeout = remaining.min(Duration::from_millis(500));
                match self.transport.send_rpc(lid, &req, rpc_timeout).await {
                    Ok(RaftRpc::ForwardWriteResp {
                        ok: true,
                        revision,
                        durable_revision,
                        ..
                    }) => return Ok((revision, durable_revision)),
                    Ok(RaftRpc::ForwardWriteResp { error, .. }) => {
                        last_err = if error.contains("quorum") {
                            RaftError::NoQuorum
                        } else {
                            RaftError::NoLeader
                        };
                    }
                    Ok(_) => {
                        last_err = RaftError::NoQuorum;
                    }
                    Err(e) => {
                        last_err = e;
                    }
                }
                if self.isolated.load(Ordering::SeqCst) {
                    return Err(RaftError::NoQuorum);
                }
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem <= Duration::from_millis(30) {
                    return Err(last_err);
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
                continue;
            }

            let (resp_tx, resp_rx) = oneshot::channel();
            self.proposal_tx
                .send(PendingProposal {
                    cmd: cmd.clone(),
                    durable,
                    resp_tx,
                })
                .await
                .map_err(|_| RaftError::ShuttingDown)?;

            match tokio::time::timeout(remaining, resp_rx).await {
                Ok(Ok(Ok(pair))) => return Ok(pair),
                Ok(Ok(Err(RaftError::NotLeader(_)))) => {
                    last_err = RaftError::NoLeader;
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem <= Duration::from_millis(20) {
                        return Err(last_err);
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Ok(Ok(Err(e))) => return Err(e),
                Ok(Err(_)) => return Err(RaftError::ShuttingDown),
                Err(_) => return Err(RaftError::NoQuorum),
            }
        }
    }

    /// Binds the Raft peer listener so startup can fail before the client API is exposed.
    pub fn bind_listener(&self) -> Result<RaftListener, RaftError> {
        let (listener, _) = kernel_tune::bind_tuned_tcp_listener(self.cfg.raft_addr, false)?;
        Ok(RaftListener(listener))
    }

    /// Runs the Raft RPC listener, election/heartbeat loop, and batched leader replication loop
    /// until `shutdown` resolves.
    pub async fn run<F>(self: Arc<Self>, shutdown: F) -> Result<(), RaftError>
    where
        F: Future<Output = ()>,
    {
        let listener = self.bind_listener()?;
        self.run_with_listener(listener, shutdown).await
    }

    /// Runs Raft on a listener previously bound by [`Self::bind_listener`].
    pub async fn run_with_listener<F>(
        self: Arc<Self>,
        listener: RaftListener,
        shutdown: F,
    ) -> Result<(), RaftError>
    where
        F: Future<Output = ()>,
    {
        let RaftListener(listener) = listener;
        let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);

        // 1. Peer RPC server task
        let rpc_node = Arc::clone(&self);
        let rpc_tls_acceptor = self
            .tls
            .as_ref()
            .map(|t| tokio_rustls::TlsAcceptor::from(Arc::clone(&t.server_config)));
        let mut rpc_stop = stop_tx.subscribe();
        let conn_stop_tx = stop_tx.clone();
        let rpc_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = rpc_stop.recv() => break,
                    res = listener.accept() => {
                        if let Ok((stream, _)) = res {
                            kernel_tune::tune_tcp_stream(&stream);
                            let uring = rpc_node.io_uring_net.lock().clone();
                            let stream = if rpc_tls_acceptor.is_some()
                                && rpc_node.cfg.ktls_mode.uses_direct_kernel_socket()
                            {
                                tachyk_api::NetStream::Tokio(stream)
                            } else {
                                tachyk_api::wrap_optional_tcp_stream(uring.as_deref(), stream)
                            };
                            let n = Arc::clone(&rpc_node);
                            let acceptor = rpc_tls_acceptor.clone();
                            let conn_stop = conn_stop_tx.subscribe();
                            tokio::spawn(async move {
                                if let Some(acc) = acceptor {
                                    match stream {
                                        tachyk_api::NetStream::Tokio(tcp) => {
                                            let Ok(accepted) = tachyk_security::accept_maybe_ktls(
                                                &acc,
                                                tcp,
                                                n.cfg.ktls_mode,
                                                tachyk_security::KtlsComponent::RaftServer,
                                            )
                                            .await
                                            else {
                                                return;
                                            };
                                            let mut tls_stream = accepted.stream;
                                            serve_peer_rpc_stream(n, &mut tls_stream, conn_stop)
                                                .await;
                                        }
                                        #[cfg(target_os = "linux")]
                                        stream @ tachyk_api::NetStream::Uring(_) => {
                                            let Ok(mut tls_stream) = acc.accept(stream).await else {
                                                return;
                                            };
                                            serve_peer_rpc_stream(n, &mut tls_stream, conn_stop)
                                                .await;
                                        }
                                    }
                                } else {
                                    let mut plain = stream;
                                    serve_peer_rpc_stream(n, &mut plain, conn_stop).await;
                                }
                            });
                        }
                    }
                }
            }
        });

        // Stop probing even if the caller drops the run future.
        struct AbortProbeOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortProbeOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _probe_task = AbortProbeOnDrop(tokio::spawn(
            Arc::clone(&self).run_peer_probes(stop_tx.subscribe()),
        ));

        // 2. Election + Heartbeat + Proposal Batching loop
        let mut proposal_rx = self
            .proposal_rx
            .lock()
            .await
            .take()
            .expect("RaftNode::run called twice");

        let hb_dur = Duration::from_millis(self.cfg.heartbeat_interval_ms.max(10));
        let in_flight_sem = Arc::new(tokio::sync::Semaphore::new(
            self.cfg.effective_max_in_flight(),
        ));
        let mut election_deadline = Instant::now() + self.random_election_timeout();
        let mut hb_ticker = tokio::time::interval(hb_dur);
        hb_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        tokio::pin!(shutdown);

        loop {
            let role = self.inner.lock().role;
            if role == Role::Leader {
                tokio::select! {
                    biased;
                    () = &mut shutdown => break,
                    Some(first) = proposal_rx.recv() => {
                        // Coalesce concurrent proposals into one AppendEntries + group-commit fsync.
                        let mut batch = Vec::with_capacity(self.cfg.max_batch_size.min(128));
                        batch.push(first);
                        while batch.len() < self.cfg.max_batch_size {
                            match proposal_rx.try_recv() {
                                Ok(p) => batch.push(p),
                                Err(_) => break,
                            }
                        }
                        if batch.len() == 1 {
                            tokio::task::yield_now().await;
                            while batch.len() < self.cfg.max_batch_size {
                                match proposal_rx.try_recv() {
                                    Ok(p) => batch.push(p),
                                    Err(_) => break,
                                }
                            }
                        }
                        // Append locally in strict log order, then pipeline peer replication concurrently.
                        if let Some((term, start_idx, end_idx, any_durable)) =
                            self.append_leader_batch_local(&batch)
                        {
                            let permit = in_flight_sem.clone().acquire_owned().await.ok();
                            let node = Arc::clone(&self);
                            tokio::spawn(async move {
                                let _permit = permit;
                                node.replicate_and_complete_batch(
                                    batch,
                                    term,
                                    start_idx,
                                    end_idx,
                                    any_durable,
                                )
                                .await;
                            });
                        } else {
                            self.reject_leader_batch(batch);
                        }
                    }
                    _ = hb_ticker.tick() => {
                        self.send_leader_heartbeats().await;
                    }
                }
            } else {
                // Reject any queued proposals that arrived while stepping down
                while let Ok(p) = proposal_rx.try_recv() {
                    let _ = p
                        .resp_tx
                        .send(Err(RaftError::NotLeader(self.inner.lock().leader_id)));
                }
                let sleep_dur = election_deadline.saturating_duration_since(Instant::now());
                tokio::select! {
                    biased;
                    () = &mut shutdown => break,
                    () = tokio::time::sleep(sleep_dur.max(Duration::from_millis(10))) => {
                        let need_election = {
                            let g = self.inner.lock();
                            g.role != Role::Leader
                                && g.last_leader_contact.elapsed()
                                    >= Duration::from_millis(self.cfg.election_timeout_min_ms)
                        };
                        let suppressed = {
                            let g = self.inner.lock();
                            g.campaign_suppressed_until
                                .is_some_and(|until| Instant::now() < until)
                        };
                        if need_election && !suppressed {
                            self.run_election().await;
                        }
                        election_deadline = Instant::now() + self.random_election_timeout();
                    }
                }
            }
        }

        let _ = stop_tx.send(());
        let _ = rpc_task.await;
        Ok(())
    }

    fn random_election_timeout(&self) -> Duration {
        let min = self.cfg.election_timeout_min_ms;
        let max = self.cfg.election_timeout_max_ms.max(min + 1);
        let span = max - min;
        // Deterministic-free fast entropy mixing node_id + wall nanos
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos() as u64);
        let mix = nanos
            .wrapping_mul(6364136223846793005)
            .wrapping_add(self.cfg.node_id.wrapping_mul(1442695040888963407));
        Duration::from_millis(min + (mix % span))
    }

    async fn run_election(self: &Arc<Self>) {
        if self.isolated.load(Ordering::SeqCst) {
            return;
        }
        // Single-node fast path
        let peers_snapshot = self.inner.lock().peers.clone();
        let quorum = quorum_for_peers(peers_snapshot.len());
        if peers_snapshot.is_empty() {
            let mut g = self.inner.lock();
            let next_term = g.storage.hard_state.current_term + 1;
            let _ = g.storage.persist_hard_state(HardState {
                current_term: next_term,
                voted_for: Some(self.cfg.node_id),
            });
            g.role = Role::Leader;
            g.leader_id = Some(self.cfg.node_id);
            return;
        }

        // Phase 1: Pre-Vote (does NOT bump current_term!)
        let (next_term, last_idx, last_term) = {
            let g = self.inner.lock();
            (
                g.storage.hard_state.current_term + 1,
                g.storage.last_index(),
                g.storage.last_term(),
            )
        };
        let pre_req = RaftRpc::PreVoteReq {
            next_term,
            candidate_id: self.cfg.node_id,
            last_log_index: last_idx,
            last_log_term: last_term,
        };
        let election_rpc_timeout =
            Duration::from_millis((self.cfg.election_timeout_max_ms * 2).max(500));
        let mut pre_votes = 1usize; // self
        let (pre_tx, mut pre_rx) = tokio::sync::mpsc::channel(peers_snapshot.len().max(1));
        for p in &peers_snapshot {
            let tr = Arc::clone(&self.transport);
            let req = pre_req.clone();
            let pid = p.id;
            let tx = pre_tx.clone();
            tokio::spawn(async move {
                let res = tr.send_rpc(pid, &req, election_rpc_timeout).await;
                let _ = tx.send((pid, res)).await;
            });
        }
        drop(pre_tx);
        while let Some((_pid, res)) = pre_rx.recv().await {
            if let Ok(RaftRpc::PreVoteResp {
                vote_granted: true, ..
            }) = res
            {
                pre_votes += 1;
                if pre_votes >= quorum {
                    break;
                }
            }
        }
        if pre_votes < quorum {
            return;
        }

        // Phase 2: Real Election (bump term, persist voted_for=self)
        let (term, last_idx, last_term) = {
            let mut g = self.inner.lock();
            if g.role == Role::Leader {
                return;
            }
            let new_term = g.storage.hard_state.current_term + 1;
            if g.storage
                .persist_hard_state(HardState {
                    current_term: new_term,
                    voted_for: Some(self.cfg.node_id),
                })
                .is_err()
            {
                return;
            }
            g.role = Role::Candidate;
            g.leader_id = None;
            (new_term, g.storage.last_index(), g.storage.last_term())
        };

        let vote_req = RaftRpc::RequestVoteReq {
            term,
            candidate_id: self.cfg.node_id,
            last_log_index: last_idx,
            last_log_term: last_term,
        };
        let mut votes = 1usize;
        let (vote_tx, mut vote_rx) = tokio::sync::mpsc::channel(peers_snapshot.len().max(1));
        for p in &peers_snapshot {
            let tr = Arc::clone(&self.transport);
            let req = vote_req.clone();
            let pid = p.id;
            let tx = vote_tx.clone();
            tokio::spawn(async move {
                let res = tr.send_rpc(pid, &req, election_rpc_timeout).await;
                let _ = tx.send((pid, res)).await;
            });
        }
        drop(vote_tx);
        while let Some((pid, res)) = vote_rx.recv().await {
            if let Ok(RaftRpc::RequestVoteResp {
                term: rterm,
                vote_granted,
            }) = res
            {
                let mut g = self.inner.lock();
                if rterm > g.storage.hard_state.current_term {
                    let _ = g.storage.persist_hard_state(HardState {
                        current_term: rterm,
                        voted_for: None,
                    });
                    g.role = Role::Follower;
                    return;
                }
                if vote_granted
                    && g.role == Role::Candidate
                    && g.storage.hard_state.current_term == term
                {
                    votes += 1;
                    g.peer_last_ack.insert(pid, Instant::now());
                    if votes >= g.quorum_size() {
                        break;
                    }
                }
            }
        }

        let won = {
            let mut g = self.inner.lock();
            if g.role == Role::Candidate
                && g.storage.hard_state.current_term == term
                && votes >= g.quorum_size()
            {
                g.role = Role::Leader;
                g.leader_id = Some(self.cfg.node_id);
                let next = g.storage.last_index() + 1;
                let now = Instant::now();
                let current_peers: Vec<NodeId> = g.peers.iter().map(|p| p.id).collect();
                for pid in current_peers {
                    g.next_index.insert(pid, next);
                    g.match_index.insert(pid, 0);
                    g.peer_last_ack.insert(pid, now);
                }
                true
            } else {
                false
            }
        };

        if won {
            self.send_leader_heartbeats().await;
        }
    }

    fn append_leader_batch_local(
        &self,
        batch: &[PendingProposal],
    ) -> Option<(u64, u64, u64, bool)> {
        if self.isolated.load(Ordering::SeqCst) {
            return None;
        }
        let any_durable = batch.iter().any(|p| p.durable);
        let mut g = self.inner.lock();
        if g.role != Role::Leader {
            return None;
        }
        let term = g.storage.hard_state.current_term;
        let start = g.storage.last_index() + 1;
        let mut entries = Vec::with_capacity(batch.len());
        for (i, p) in batch.iter().enumerate() {
            let idx = start + i as u64;
            if p.cmd.is_conf_change() {
                g.pending_conf_change_index = Some(idx);
            }
            entries.push(LogEntry {
                index: idx,
                term,
                cmd: p.cmd.clone(),
            });
        }
        let end = start + entries.len() as u64 - 1;
        if g.storage.append_entries(&entries, any_durable).is_err() {
            return None;
        }
        Some((term, start, end, any_durable))
    }

    fn reject_leader_batch(&self, batch: Vec<PendingProposal>) {
        if self.isolated.load(Ordering::SeqCst) {
            for p in batch {
                let _ = p.resp_tx.send(Err(RaftError::NoQuorum));
            }
            return;
        }
        let lid = self.inner.lock().leader_id;
        for p in batch {
            let _ = p.resp_tx.send(Err(RaftError::NotLeader(lid)));
        }
    }

    async fn replicate_and_complete_batch(
        self: &Arc<Self>,
        batch: Vec<PendingProposal>,
        term: u64,
        start_idx: u64,
        end_idx: u64,
        any_durable: bool,
    ) {
        // Replicate to peers in parallel until majority ACKs >= end_idx (or quorum failure).
        let retry_deadline = tokio::time::Instant::now() + PROPOSAL_TIMEOUT;
        let mut committed = self.replicate_to_quorum(term, end_idx, any_durable).await;
        // A failed replication round does not mean that the cluster lost quorum.
        // The first write after adding a voter also catches that voter up, and
        // its RPC may time out or queue behind a concurrent heartbeat. Retransmit
        // the same log entries while still leader in the same term; never append
        // the proposal again.
        while !committed {
            {
                let g = self.inner.lock();
                if self.isolated.load(Ordering::SeqCst)
                    || g.role != Role::Leader
                    || g.storage.hard_state.current_term != term
                {
                    break;
                }
                let snap = g.storage.snapshot_meta.last_included_index;
                let intact = (start_idx..=end_idx)
                    .all(|idx| idx < snap || g.storage.term_at(idx) == Some(term));
                if !intact {
                    break;
                }
                // A concurrent heartbeat or a later batch may have committed
                // these entries in the meantime.
                if g.commit_index >= end_idx {
                    committed = true;
                    break;
                }
            }
            let remaining = retry_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() || batch.iter().all(|p| p.resp_tx.is_closed()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20).min(remaining)).await;
            let remaining = retry_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                continue;
            }
            let leader_unchanged = {
                let g = self.inner.lock();
                !self.isolated.load(Ordering::SeqCst)
                    && g.role == Role::Leader
                    && g.storage.hard_state.current_term == term
                    && g.commit_index < end_idx
            };
            if !leader_unchanged {
                continue;
            }
            committed = tokio::time::timeout(
                remaining,
                self.replicate_to_quorum(term, end_idx, any_durable),
            )
            .await
            .unwrap_or(false);
        }
        if !committed {
            // A leadership change while this batch was replicating does not mean the
            // entries were lost: the previous round may already have reached a quorum,
            // or the next leader may commit them. Resolve that before reporting failure.
            match self
                .resolve_batch_after_leadership_loss(term, start_idx, end_idx, any_durable)
                .await
            {
                BatchFate::Committed(results) => {
                    for (p, rev_pair) in batch.into_iter().zip(results) {
                        let _ = p.resp_tx.send(Ok(rev_pair));
                    }
                }
                BatchFate::LeadershipLost(lid) => {
                    // Let propose() retry or forward to the current leader instead of
                    // reporting a quorum failure for a transient election.
                    for p in batch {
                        let _ = p.resp_tx.send(Err(RaftError::NotLeader(lid)));
                    }
                }
                BatchFate::Failed => {
                    for p in batch {
                        let _ = p.resp_tx.send(Err(RaftError::NoQuorum));
                    }
                }
            }
            return;
        }

        // Apply committed entries to local tachyk-store and return exact revisions.
        let results = {
            let mut g = self.inner.lock();
            if end_idx > g.commit_index {
                g.commit_index = end_idx;
            }
            self.apply_committed_locked(&mut g, any_durable);
            (start_idx..=end_idx)
                .map(|idx| g.applied_revs.remove(&idx).unwrap_or((idx, idx)))
                .collect::<Vec<_>>()
        };

        for (p, rev_pair) in batch.into_iter().zip(results) {
            let _ = p.resp_tx.send(Ok(rev_pair));
        }
    }

    /// Determines the outcome of a proposal batch whose replication round did not
    /// confirm a quorum, when that happened because this node lost leadership.
    async fn resolve_batch_after_leadership_loss(
        &self,
        term: u64,
        start_idx: u64,
        end_idx: u64,
        any_durable: bool,
    ) -> BatchFate {
        if self.isolated.load(Ordering::SeqCst) {
            return BatchFate::Failed;
        }
        let lost_leadership = {
            let g = self.inner.lock();
            g.role != Role::Leader || g.storage.hard_state.current_term != term
        };
        if !lost_leadership {
            return BatchFate::Failed;
        }
        // Bounded by the propose() deadline so a caller never waits longer than
        // it would for the original replication round.
        let deadline = Instant::now() + Duration::from_millis(1500);
        loop {
            {
                let mut g = self.inner.lock();
                let snap = g.storage.snapshot_meta.last_included_index;
                let intact = (start_idx..=end_idx).all(|idx| {
                    if idx < snap {
                        // Compacted entries are committed and were applied before compaction.
                        true
                    } else {
                        g.storage.term_at(idx) == Some(term)
                    }
                });
                if !intact {
                    // A later leader overwrote the uncommitted entries.
                    break;
                }
                if g.commit_index >= end_idx || g.applied_index >= end_idx {
                    self.apply_committed_locked(&mut g, any_durable);
                    let results = (start_idx..=end_idx)
                        .map(|idx| g.applied_revs.remove(&idx).unwrap_or((idx, idx)))
                        .collect();
                    return BatchFate::Committed(results);
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        BatchFate::LeadershipLost(self.inner.lock().leader_id)
    }

    async fn send_leader_heartbeats(self: &Arc<Self>) {
        if self.isolated.load(Ordering::SeqCst) {
            let mut g = self.inner.lock();
            g.role = Role::Follower;
            g.leader_id = None;
            g.lease_valid_until = None;
            return;
        }
        let (term, last_idx) = {
            let g = self.inner.lock();
            if g.role != Role::Leader {
                return;
            }
            (g.storage.hard_state.current_term, g.storage.last_index())
        };
        let _ = self.replicate_to_quorum(term, last_idx, false).await;

        // Check quorum lease: step down if we lost majority ACKs for 2 * election_timeout_min
        let step_down_window = Duration::from_millis(self.cfg.election_timeout_min_ms * 2);
        let mut g = self.inner.lock();
        if g.role == Role::Leader && !g.peers.is_empty() {
            let now = Instant::now();
            let alive_peers = g
                .peers
                .iter()
                .filter(|p| {
                    g.peer_last_ack
                        .get(&p.id)
                        .is_some_and(|t| now.duration_since(*t) <= step_down_window)
                })
                .count();
            if alive_peers + 1 < g.quorum_size() {
                g.role = Role::Follower;
                g.leader_id = None;
                g.lease_valid_until = None;
            }
        }
    }

    async fn replicate_to_quorum(
        self: &Arc<Self>,
        term: u64,
        target_index: u64,
        sync_wal: bool,
    ) -> bool {
        let round_start = Instant::now();
        let peers_snapshot = self.inner.lock().peers.clone();
        if peers_snapshot.is_empty() {
            let mut g = self.inner.lock();
            if g.role == Role::Leader && g.storage.hard_state.current_term == term {
                g.lease_valid_until = Some(round_start + self.cfg.effective_lease_duration());
                if target_index > g.commit_index {
                    g.commit_index = target_index;
                    self.apply_committed_locked(&mut g, sync_wal);
                }
                return true;
            }
            return false;
        }
        let quorum = quorum_for_peers(peers_snapshot.len());
        let peer_count = peers_snapshot.len();
        let (ack_tx, mut ack_rx) = tokio::sync::mpsc::unbounded_channel::<Option<u64>>();

        for p in &peers_snapshot {
            let node = Arc::clone(self);
            let pid = p.id;
            let tx = ack_tx.clone();
            tokio::spawn(async move {
                let matched = node.sync_single_peer(pid, term, sync_wal).await;
                let _ = tx.send(matched);
            });
        }
        drop(ack_tx);

        // Return immediately once quorum (fastest majority) has acknowledged target_index.
        let mut acks = 1usize; // leader itself
        let mut completed = 0usize;
        while completed < peer_count {
            let Some(res) = ack_rx.recv().await else {
                break;
            };
            completed += 1;
            if let Some(matched) = res
                && matched >= target_index
            {
                acks += 1;
                if acks >= quorum {
                    break;
                }
            }
        }

        let mut g = self.inner.lock();
        if g.role != Role::Leader || g.storage.hard_state.current_term != term {
            return false;
        }
        if acks >= quorum {
            g.lease_valid_until = Some(round_start + self.cfg.effective_lease_duration());
            if target_index > g.commit_index {
                g.commit_index = target_index;
                self.apply_committed_locked(&mut g, sync_wal);
            }
        }
        acks >= quorum
    }

    async fn replicate_to_quorum_ref(&self, term: u64, target_index: u64, sync_wal: bool) -> bool {
        let round_start = Instant::now();
        let peers_snapshot = self.inner.lock().peers.clone();
        if peers_snapshot.is_empty() {
            let mut g = self.inner.lock();
            if g.role == Role::Leader && g.storage.hard_state.current_term == term {
                g.lease_valid_until = Some(round_start + self.cfg.effective_lease_duration());
                return true;
            }
            return false;
        }

        let quorum = quorum_for_peers(peers_snapshot.len());
        let leader_commit = self.inner.lock().commit_index;
        let prev_term = self.inner.lock().storage.term_at(target_index).unwrap_or(0);
        let req = RaftRpc::AppendEntriesReq {
            term,
            leader_id: self.cfg.node_id,
            prev_log_index: target_index,
            prev_log_term: prev_term,
            leader_commit,
            sync_wal,
            entries: Vec::new(),
        };

        let mut futs = Vec::with_capacity(peers_snapshot.len());
        for p in &peers_snapshot {
            let transport = Arc::clone(&self.transport);
            let pid = p.id;
            let req_clone = req.clone();
            let rpc_timeout =
                Duration::from_millis((self.cfg.election_timeout_max_ms * 2).max(500));
            futs.push(async move {
                let res = transport.send_rpc(pid, &req_clone, rpc_timeout).await;
                (pid, res)
            });
        }

        let mut acks = 1usize;
        for (pid, res) in futures_util_join_all(futs).await {
            if let Ok(RaftRpc::AppendEntriesResp {
                term: rterm,
                success,
                ..
            }) = res
            {
                let mut g = self.inner.lock();
                if rterm > g.storage.hard_state.current_term {
                    let _ = g.storage.persist_hard_state(HardState {
                        current_term: rterm,
                        voted_for: None,
                    });
                    g.role = Role::Follower;
                    g.leader_id = None;
                    g.lease_valid_until = None;
                    return false;
                }
                g.peer_last_ack.insert(pid, Instant::now());
                if success {
                    acks += 1;
                }
            }
        }

        let mut g = self.inner.lock();
        if g.role != Role::Leader || g.storage.hard_state.current_term != term {
            return false;
        }
        if acks >= quorum {
            g.lease_valid_until = Some(round_start + self.cfg.effective_lease_duration());
        }
        acks >= quorum
    }

    async fn sync_single_peer(
        self: &Arc<Self>,
        peer_id: NodeId,
        term: u64,
        sync_wal: bool,
    ) -> Option<u64> {
        // Retry up to 3 steps for log catch-up or snapshot install
        for _ in 0..3 {
            let req_opt = {
                let g = self.inner.lock();
                if g.role != Role::Leader || g.storage.hard_state.current_term != term {
                    return None;
                }
                let next = *g
                    .next_index
                    .get(&peer_id)
                    .unwrap_or(&(g.storage.last_index() + 1));
                let snap_idx = g.storage.snapshot_meta.last_included_index;
                if next <= snap_idx && snap_idx > 0 {
                    // Follower is behind our compacted snapshot -> send InstallSnapshot!
                    let entries = self
                        .store
                        .list_prefix(b"")
                        .into_iter()
                        .map(|e| (e.key, e.value))
                        .collect();
                    Some(RaftRpc::InstallSnapshotReq {
                        term,
                        leader_id: self.cfg.node_id,
                        snapshot: RaftSnapshot {
                            last_included_index: snap_idx,
                            last_included_term: g.storage.snapshot_meta.last_included_term,
                            entries,
                        },
                    })
                } else {
                    let prev_idx = next.saturating_sub(1);
                    let prev_term = g.storage.term_at(prev_idx).unwrap_or(0);
                    let entries = g.storage.entries_from(next, 512);
                    Some(RaftRpc::AppendEntriesReq {
                        term,
                        leader_id: self.cfg.node_id,
                        prev_log_index: prev_idx,
                        prev_log_term: prev_term,
                        leader_commit: g.commit_index,
                        sync_wal,
                        entries,
                    })
                }
            };

            let req = req_opt?;
            let rpc_timeout =
                Duration::from_millis((self.cfg.election_timeout_max_ms * 2).max(500));
            let resp = self
                .transport
                .send_rpc(peer_id, &req, rpc_timeout)
                .await
                .ok()?;

            match resp {
                RaftRpc::AppendEntriesResp {
                    term: rterm,
                    success,
                    match_index,
                } => {
                    let mut g = self.inner.lock();
                    if rterm > g.storage.hard_state.current_term {
                        let _ = g.storage.persist_hard_state(HardState {
                            current_term: rterm,
                            voted_for: None,
                        });
                        g.role = Role::Follower;
                        g.leader_id = None;
                        g.lease_valid_until = None;
                        return None;
                    }
                    g.peer_last_ack.insert(peer_id, Instant::now());
                    if success {
                        let prev_match = *g.match_index.get(&peer_id).unwrap_or(&0);
                        let new_match = prev_match.max(match_index);
                        g.match_index.insert(peer_id, new_match);
                        let prev_next = *g.next_index.get(&peer_id).unwrap_or(&1);
                        g.next_index.insert(peer_id, prev_next.max(new_match + 1));
                        if new_match >= g.storage.last_index() {
                            return Some(new_match);
                        }
                    } else {
                        // Backtrack next_index cleanly
                        let cur = *g.next_index.get(&peer_id).unwrap_or(&1);
                        let backed = (match_index + 1).min(cur.saturating_sub(1)).max(1);
                        g.next_index.insert(peer_id, backed);
                    }
                }
                RaftRpc::InstallSnapshotResp {
                    term: rterm,
                    success,
                } => {
                    let mut g = self.inner.lock();
                    if rterm > g.storage.hard_state.current_term {
                        let _ = g.storage.persist_hard_state(HardState {
                            current_term: rterm,
                            voted_for: None,
                        });
                        g.role = Role::Follower;
                        g.leader_id = None;
                        g.lease_valid_until = None;
                        return None;
                    }
                    g.peer_last_ack.insert(peer_id, Instant::now());
                    if success {
                        let sidx = g.storage.snapshot_meta.last_included_index;
                        g.match_index.insert(peer_id, sidx);
                        g.next_index.insert(peer_id, sidx + 1);
                        if sidx >= g.storage.last_index() {
                            return Some(sidx);
                        }
                    } else {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        self.inner.lock().match_index.get(&peer_id).copied()
    }

    async fn handle_rpc(self: &Arc<Self>, msg: RaftRpc) -> RaftRpc {
        match msg {
            RaftRpc::PreVoteReq {
                next_term,
                last_log_index,
                last_log_term,
                ..
            } => {
                let g = self.inner.lock();
                let cur_term = g.storage.hard_state.current_term;
                // Do NOT grant PreVote if we are the active leader or have an active leader lease!
                let leader_alive = g.role == Role::Leader
                    || (g.leader_id.is_some()
                        && g.last_leader_contact.elapsed()
                            < Duration::from_millis(self.cfg.election_timeout_min_ms));
                let up_to_date = last_log_term > g.storage.last_term()
                    || (last_log_term == g.storage.last_term()
                        && last_log_index >= g.storage.last_index());
                let granted = !leader_alive && next_term > cur_term && up_to_date;
                RaftRpc::PreVoteResp {
                    term: cur_term,
                    vote_granted: granted,
                }
            }
            RaftRpc::RequestVoteReq {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => {
                let mut g = self.inner.lock();
                let up_to_date = last_log_term > g.storage.last_term()
                    || (last_log_term == g.storage.last_term()
                        && last_log_index >= g.storage.last_index());
                let higher_term = term > g.storage.hard_state.current_term;
                let can_vote = up_to_date
                    && (higher_term
                        || (term == g.storage.hard_state.current_term
                            && (g.storage.hard_state.voted_for.is_none()
                                || g.storage.hard_state.voted_for == Some(candidate_id))));
                if higher_term {
                    g.role = Role::Follower;
                    g.leader_id = None;
                }
                // Persist a new term and its vote together: one durable write instead of two.
                // The response is sent only after this write completes.
                if can_vote {
                    let _ = g.storage.persist_hard_state(HardState {
                        current_term: term,
                        voted_for: Some(candidate_id),
                    });
                    g.last_leader_contact = Instant::now();
                } else if higher_term {
                    let _ = g.storage.persist_hard_state(HardState {
                        current_term: term,
                        voted_for: None,
                    });
                }
                RaftRpc::RequestVoteResp {
                    term: g.storage.hard_state.current_term,
                    vote_granted: can_vote,
                }
            }
            RaftRpc::AppendEntriesReq {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                leader_commit,
                sync_wal,
                entries,
            } => {
                let mut g = self.inner.lock();
                if term < g.storage.hard_state.current_term {
                    return RaftRpc::AppendEntriesResp {
                        term: g.storage.hard_state.current_term,
                        success: false,
                        match_index: g.storage.last_index(),
                    };
                }
                if term > g.storage.hard_state.current_term || g.role != Role::Follower {
                    let voted = if term > g.storage.hard_state.current_term {
                        None
                    } else {
                        g.storage.hard_state.voted_for
                    };
                    let _ = g.storage.persist_hard_state(HardState {
                        current_term: term,
                        voted_for: voted,
                    });
                    g.role = Role::Follower;
                }
                g.leader_id = Some(leader_id);
                g.last_leader_contact = Instant::now();
                if leader_id != self.cfg.node_id {
                    g.campaign_suppressed_until = None;
                }
                g.peer_last_ack.insert(leader_id, Instant::now());

                // Check prev_log consistency
                let prev_ok = match g.storage.term_at(prev_log_index) {
                    Some(t) => t == prev_log_term,
                    None => false,
                };
                if !prev_ok {
                    return RaftRpc::AppendEntriesResp {
                        term: g.storage.hard_state.current_term,
                        success: false,
                        match_index: g.storage.last_index().min(prev_log_index.saturating_sub(1)),
                    };
                }

                // Append new entries, resolving any term conflicts cleanly
                let mut to_append = Vec::new();
                for e in entries {
                    if let Some(existing_term) = g.storage.term_at(e.index) {
                        if existing_term != e.term {
                            let _ = g.storage.truncate_from(e.index);
                            to_append.push(e);
                        }
                    } else if e.index > g.storage.snapshot_meta.last_included_index {
                        to_append.push(e);
                    }
                }
                if !to_append.is_empty() && g.storage.append_entries(&to_append, sync_wal).is_err()
                {
                    return RaftRpc::AppendEntriesResp {
                        term: g.storage.hard_state.current_term,
                        success: false,
                        match_index: g.storage.last_index(),
                    };
                }

                let last_idx = g.storage.last_index();
                if leader_commit > g.commit_index {
                    g.commit_index = leader_commit.min(last_idx);
                    self.apply_committed_locked(&mut g, sync_wal);
                }

                RaftRpc::AppendEntriesResp {
                    term: g.storage.hard_state.current_term,
                    success: true,
                    match_index: last_idx,
                }
            }
            RaftRpc::InstallSnapshotReq {
                term,
                leader_id,
                snapshot,
            } => {
                let mut g = self.inner.lock();
                if term < g.storage.hard_state.current_term {
                    return RaftRpc::InstallSnapshotResp {
                        term: g.storage.hard_state.current_term,
                        success: false,
                    };
                }
                if term > g.storage.hard_state.current_term {
                    let _ = g.storage.persist_hard_state(HardState {
                        current_term: term,
                        voted_for: None,
                    });
                }
                g.role = Role::Follower;
                g.leader_id = Some(leader_id);
                g.last_leader_contact = Instant::now();
                g.peer_last_ack.insert(leader_id, Instant::now());

                if snapshot.last_included_index > g.applied_index {
                    // Replace Store live keys cleanly with snapshot contents
                    for existing in self.store.list_prefix(b"") {
                        let _ = self.store.delete_local(&existing.key);
                    }
                    for (k, v) in snapshot.entries {
                        let _ = self.store.put_local(k, v);
                    }
                    let _ = self.store.snapshot();
                    let _ = g
                        .storage
                        .compact_up_to(snapshot.last_included_index, snapshot.last_included_term);
                    g.commit_index = g.commit_index.max(snapshot.last_included_index);
                    g.applied_index = snapshot.last_included_index;
                }

                RaftRpc::InstallSnapshotResp {
                    term: g.storage.hard_state.current_term,
                    success: true,
                }
            }
            RaftRpc::ForwardReadReq { key } => match self.leader_read(&key).await {
                Ok(entry) => RaftRpc::ForwardReadResp {
                    ok: true,
                    entry,
                    error: String::new(),
                },
                Err(error) => RaftRpc::ForwardReadResp {
                    ok: false,
                    entry: None,
                    error,
                },
            },
            RaftRpc::ForwardWriteReq { durable, cmd } => match self.propose(cmd, durable).await {
                Ok((rev, drev)) => RaftRpc::ForwardWriteResp {
                    ok: true,
                    revision: rev,
                    durable_revision: drev,
                    error: String::new(),
                },
                Err(e) => RaftRpc::ForwardWriteResp {
                    ok: false,
                    revision: 0,
                    durable_revision: 0,
                    error: e.to_string(),
                },
            },
            RaftRpc::MembershipChangeReq {
                add,
                node_id,
                raft_addr,
            } => {
                let res = if add {
                    match raft_addr {
                        Some(addr) => self.add_voter(node_id, addr).await,
                        None => Err(RaftError::InvalidMembership(
                            "raft_addr is required for add_voter".to_string(),
                        )),
                    }
                } else {
                    self.remove_voter(node_id).await
                };
                let leader_id = self.inner.lock().leader_id;
                match res {
                    Ok(_) => RaftRpc::MembershipChangeResp {
                        ok: true,
                        leader_id,
                        error: String::new(),
                    },
                    Err(e) => RaftRpc::MembershipChangeResp {
                        ok: false,
                        leader_id,
                        error: e.to_string(),
                    },
                }
            }
            _ => RaftRpc::PreVoteResp {
                term: self.inner.lock().storage.hard_state.current_term,
                vote_granted: false,
            },
        }
    }

    fn apply_committed_locked(&self, g: &mut RaftInner, durable: bool) {
        while g.applied_index < g.commit_index {
            let next = g.applied_index + 1;
            let Some(entry) = g.storage.entry_at(next).cloned() else {
                g.applied_index = next;
                continue;
            };
            let res = match entry.cmd {
                RaftCommand::Put { key, value } => {
                    let r = self.store.put_local(key, value);
                    r.map(|w| {
                        (
                            w.revision,
                            if durable {
                                w.revision
                            } else {
                                self.store.durable_revision()
                            },
                        )
                    })
                }
                RaftCommand::Delete { key } => self.store.delete_local(&key).map(|opt| {
                    opt.map_or((0, 0), |w| {
                        (
                            w.revision,
                            if durable {
                                w.revision
                            } else {
                                self.store.durable_revision()
                            },
                        )
                    })
                }),
                RaftCommand::AddVoter { id, raft_addr } => {
                    if id != self.cfg.node_id {
                        if let Some(existing) = g.peers.iter_mut().find(|p| p.id == id) {
                            existing.raft_addr = raft_addr;
                        } else {
                            g.peers.push(PeerConfig { id, raft_addr });
                        }
                        self.transport.upsert_peer(id, raft_addr);
                        let next_idx = g.storage.last_index() + 1;
                        g.next_index.entry(id).or_insert(next_idx);
                        g.match_index.entry(id).or_insert(0);
                        let peers_copy = g.peers.clone();
                        let _ = g.storage.save_peers(&peers_copy);
                        // Start the new voter's grace period after persisting the
                        // membership, so a slow disk write does not consume it.
                        g.peer_last_ack.insert(id, Instant::now());
                    }
                    if g.pending_conf_change_index == Some(next) {
                        g.pending_conf_change_index = None;
                    }
                    Ok((next, next))
                }
                RaftCommand::RemoveVoter { id } => {
                    g.peers.retain(|p| p.id != id);
                    g.next_index.remove(&id);
                    g.match_index.remove(&id);
                    g.peer_last_ack.remove(&id);
                    g.peer_last_probe.remove(&id);
                    self.transport.remove_peer(id);
                    let peers_copy = g.peers.clone();
                    let _ = g.storage.save_peers(&peers_copy);
                    if id == self.cfg.node_id && g.role == Role::Leader {
                        g.role = Role::Follower;
                        g.leader_id = None;
                        g.lease_valid_until = None;
                    }
                    if g.pending_conf_change_index == Some(next) {
                        g.pending_conf_change_index = None;
                    }
                    Ok((next, next))
                }
            };
            if let Ok(pair) = res {
                g.applied_revs.insert(next, pair);
            }
            g.applied_index = next;
        }
    }
}

struct RaftStoreReplicator {
    raft: Arc<RaftNode>,
    handle: tokio::runtime::Handle,
    durable: bool,
}

impl RaftStoreReplicator {
    fn block_on_propose(&self, cmd: RaftCommand) -> Result<(u64, u64), tachyk_store::StoreError> {
        let raft = Arc::clone(&self.raft);
        let durable = self.durable;
        let fut = async move {
            let verify_key = match &cmd {
                RaftCommand::Put { key, value } => Some((key.clone(), Some(value.clone()))),
                RaftCommand::Delete { key } => Some((key.clone(), None)),
                _ => None,
            };
            let res = raft.propose(cmd, durable).await?;
            // On a follower, wait briefly for the committed entry to be applied locally
            // so immediate read-after-write sees the newly committed object.
            if !raft.is_leader()
                && let Some((k, expected_val)) = verify_key
            {
                let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
                loop {
                    let applied = match &expected_val {
                        Some(v) => raft.store.get(&k).is_some_and(|e| e.value == *v),
                        None => raft.store.get(&k).is_none(),
                    };
                    if applied || tokio::time::Instant::now() >= deadline {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
            Ok::<(u64, u64), RaftError>(res)
        };
        let res = match tokio::runtime::Handle::try_current() {
            Ok(cur) if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| self.handle.block_on(fut))
            }
            _ => self.handle.block_on(fut),
        };
        res.map_err(|e| tachyk_store::StoreError::Replication(e.to_string()))
    }
}

impl tachyk_store::WriteReplicator for RaftStoreReplicator {
    fn put(
        &self,
        key: Bytes,
        value: Bytes,
    ) -> Result<tachyk_store::WriteReceipt, tachyk_store::StoreError> {
        let (rev, _) = self.block_on_propose(RaftCommand::Put { key, value })?;
        Ok(tachyk_store::WriteReceipt {
            revision: rev,
            token: tachyk_store::DurabilityToken { revision: rev },
        })
    }

    fn delete(
        &self,
        key: &[u8],
    ) -> Result<Option<tachyk_store::WriteReceipt>, tachyk_store::StoreError> {
        let (rev, _) = self.block_on_propose(RaftCommand::Delete {
            key: Bytes::copy_from_slice(key),
        })?;
        if rev == 0 {
            Ok(None)
        } else {
            Ok(Some(tachyk_store::WriteReceipt {
                revision: rev,
                token: tachyk_store::DurabilityToken { revision: rev },
            }))
        }
    }
}

impl WriteBackend for RaftNode {
    fn put(
        &self,
        key: Bytes,
        value: Bytes,
        durable: bool,
    ) -> BoxFuture<'_, Result<(u64, u64), String>> {
        Box::pin(async move {
            self.propose(RaftCommand::Put { key, value }, durable)
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn delete(
        &self,
        key: Bytes,
        durable: bool,
    ) -> BoxFuture<'_, Result<Option<(u64, u64)>, String>> {
        Box::pin(async move {
            let (rev, drev) = self
                .propose(RaftCommand::Delete { key }, durable)
                .await
                .map_err(|e| e.to_string())?;
            if rev == 0 {
                Ok(None)
            } else {
                Ok(Some((rev, drev)))
            }
        })
    }

    fn cluster_status(&self) -> Option<String> {
        Some(self.status().format_summary())
    }

    fn get_consistent(
        &self,
        key: Bytes,
    ) -> BoxFuture<'_, Result<Option<tachyk_store::Entry>, String>> {
        Box::pin(async move { self.consistent_read(key).await })
    }
}

async fn futures_util_join_all<F, T>(futs: Vec<F>) -> Vec<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut set = tokio::task::JoinSet::new();
    for f in futs {
        set.spawn(f);
    }
    let mut out = Vec::with_capacity(set.len());
    while let Some(res) = set.join_next().await {
        if let Ok(v) = res {
            out.push(v);
        }
    }
    out
}

trait PeerQuickAck {
    fn rearm_quickack(&self);
}

impl PeerQuickAck for tachyk_api::NetStream {
    fn rearm_quickack(&self) {
        tachyk_api::NetStream::rearm_quickack(self);
    }
}

impl PeerQuickAck for tokio_rustls::server::TlsStream<tachyk_api::NetStream> {
    fn rearm_quickack(&self) {
        self.get_ref().0.rearm_quickack();
    }
}

impl PeerQuickAck for tachyk_security::MaybeKtlsServerStream {
    fn rearm_quickack(&self) {
        kernel_tune::set_tcp_quickack(self.tcp_stream());
    }
}

async fn serve_peer_rpc_stream<S>(
    node: Arc<RaftNode>,
    stream: &mut S,
    mut conn_stop: tokio::sync::broadcast::Receiver<()>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + PeerQuickAck + Unpin,
{
    loop {
        tokio::select! {
            biased;
            _ = conn_stop.recv() => break,
            req = read_rpc_frame(stream) => {
                match req {
                    Ok(msg) => {
                        stream.rearm_quickack();
                        if node.isolated.load(Ordering::SeqCst) {
                            break;
                        }
                        let refused = node.plaintext_peers_refused();
                        let resp = if refused {
                            if !matches!(msg, RaftRpc::MembershipChangeReq { .. }) {
                                break;
                            }
                            RaftRpc::MembershipChangeResp {
                                ok: false,
                                leader_id: None,
                                error: RAFT_TLS_REQUIRED.to_string(),
                            }
                        } else {
                            node.handle_rpc(msg).await
                        };
                        if refused {
                            let _ = write_rpc_frame(stream, &resp).await;
                            break;
                        }
                        if write_rpc_frame(stream, &resp).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

#[cfg(test)]
mod peer_rpc_stream_tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Context, Poll};

    struct CountingStream {
        inner: tokio::io::DuplexStream,
        rearms: Arc<AtomicUsize>,
    }

    impl tokio::io::AsyncRead for CountingStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for CountingStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl PeerQuickAck for CountingStream {
        fn rearm_quickack(&self) {
            self.rearms.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn server_rearms_quickack_after_each_received_frame() {
        let raft_dir = tempfile::TempDir::new().unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store =
            Arc::new(Store::open(store_dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let cfg = RaftConfig {
            node_id: 1,
            data_dir: raft_dir.path().to_path_buf(),
            raft_addr: "127.0.0.1:0".parse().unwrap(),
            peers: Vec::new(),
            heartbeat_interval_ms: 30,
            election_timeout_min_ms: 120,
            election_timeout_max_ms: 240,
            max_batch_size: 128,
            lease_duration_ms: 60,
            max_in_flight_appends: 4,
            ktls_mode: tachyk_security::KtlsMode::Off,
        };
        let node = RaftNode::open(cfg, store).unwrap();
        let (mut client, server) = tokio::io::duplex(4096);
        let rearms = Arc::new(AtomicUsize::new(0));
        let mut stream = CountingStream {
            inner: server,
            rearms: Arc::clone(&rearms),
        };
        let (_stop_tx, stop_rx) = tokio::sync::broadcast::channel(1);
        let task = tokio::spawn(async move {
            serve_peer_rpc_stream(node, &mut stream, stop_rx).await;
        });

        for expected in 1..=3 {
            let req = RaftRpc::PreVoteReq {
                next_term: 1,
                candidate_id: 2,
                last_log_index: 0,
                last_log_term: 0,
            };
            write_rpc_frame(&mut client, &req).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), read_rpc_frame(&mut client))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rearms.load(Ordering::SeqCst), expected);
        }
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_peer_stream_rearms_socket_quickack() {
        use std::os::fd::AsRawFd;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let fd = server.as_raw_fd();
        let disabled: libc::c_int = 0;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&raw const disabled).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0);
        let server = tachyk_api::NetStream::Tokio(server);
        PeerQuickAck::rearm_quickack(&server);
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&raw mut value).cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_ne!(value, 0);
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum PeerBehavior {
        DelayFirstReplication,
        NeverRespond,
        DropConnections,
    }

    struct ReplicationFixture {
        _raft_dir: tempfile::TempDir,
        _store_dir: tempfile::TempDir,
        store: Arc<Store>,
        node: Arc<RaftNode>,
        server: tokio::task::JoinHandle<()>,
        requests: Arc<AtomicUsize>,
    }

    impl Drop for ReplicationFixture {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn replication_fixture(behavior: PeerBehavior) -> ReplicationFixture {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&requests);
        let server = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let seen = Arc::clone(&seen);
                connections.spawn(async move {
                    while let Ok(msg) = read_rpc_frame(&mut stream).await {
                        let RaftRpc::AppendEntriesReq {
                            term,
                            prev_log_index,
                            entries,
                            ..
                        } = msg
                        else {
                            break;
                        };
                        let n = seen.fetch_add(1, Ordering::SeqCst);
                        match behavior {
                            PeerBehavior::DropConnections => break,
                            PeerBehavior::NeverRespond => continue,
                            PeerBehavior::DelayFirstReplication if n == 0 => {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                break;
                            }
                            PeerBehavior::DelayFirstReplication => {}
                        }
                        let match_index = entries.last().map_or(prev_log_index, |e| e.index);
                        let resp = RaftRpc::AppendEntriesResp {
                            term,
                            success: true,
                            match_index,
                        };
                        if write_rpc_frame(&mut stream, &resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let raft_dir = tempfile::TempDir::new().unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store =
            Arc::new(Store::open(store_dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let cfg = RaftConfig {
            node_id: 1,
            data_dir: raft_dir.path().to_path_buf(),
            raft_addr: "127.0.0.1:0".parse().unwrap(),
            peers: Vec::new(),
            heartbeat_interval_ms: 40,
            election_timeout_min_ms: 120,
            election_timeout_max_ms: 200,
            max_batch_size: 64,
            lease_duration_ms: 0,
            max_in_flight_appends: 4,
            ktls_mode: tachyk_security::KtlsMode::Off,
        };
        let node = RaftNode::open(cfg, Arc::clone(&store)).unwrap();
        {
            let mut g = node.inner.lock();
            g.storage
                .persist_hard_state(HardState {
                    current_term: 1,
                    voted_for: Some(1),
                })
                .unwrap();
            g.role = Role::Leader;
            g.leader_id = Some(1);
            g.storage
                .append_entries(
                    &[LogEntry {
                        index: 1,
                        term: 1,
                        cmd: RaftCommand::AddVoter {
                            id: 2,
                            raft_addr: peer_addr,
                        },
                    }],
                    true,
                )
                .unwrap();
            g.commit_index = 1;
            node.apply_committed_locked(&mut g, true);
            g.applied_revs.clear();
            // The follower in this fixture acknowledges every request that it
            // answers, so start replication at the beginning of its empty log.
            g.next_index.insert(2, 1);
        }
        ReplicationFixture {
            _raft_dir: raft_dir,
            _store_dir: store_dir,
            store,
            node,
            server,
            requests,
        }
    }

    async fn replicate_fixture_write(
        f: &ReplicationFixture,
    ) -> (Result<(u64, u64), RaftError>, u64) {
        let (resp_tx, resp_rx) = oneshot::channel();
        let batch = vec![PendingProposal {
            cmd: RaftCommand::Put {
                key: Bytes::from_static(b"k/retry"),
                value: Bytes::from_static(b"v1"),
            },
            durable: true,
            resp_tx,
        }];
        let (term, start, end, durable) = f.node.append_leader_batch_local(&batch).unwrap();
        f.node
            .replicate_and_complete_batch(batch, term, start, end, durable)
            .await;
        let result = resp_rx.await.unwrap();
        (result, f.node.status().last_log_index)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_after_adding_voter_retries_after_replication_timeout() {
        let f = replication_fixture(PeerBehavior::DelayFirstReplication).await;
        let (result, last_log_index) = replicate_fixture_write(&f).await;
        result.expect("a transient replication timeout must not fail the write");
        assert!(f.requests.load(Ordering::SeqCst) >= 2);
        assert_eq!(last_log_index, 2, "the write must be appended only once");
        assert_eq!(f.node.status().commit_index, 2);
        assert_eq!(
            f.store.get(b"k/retry").unwrap().value,
            Bytes::from_static(b"v1")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_after_adding_voter_retries_dropped_replication() {
        let f = replication_fixture(PeerBehavior::DropConnections).await;
        let node = Arc::clone(&f.node);
        // Lose leadership while the leader is retrying. The unreachable peer
        // never acknowledged the entry, so the original proposal must fail.
        let transition = tokio::spawn({
            let requests = Arc::clone(&f.requests);
            async move {
                while requests.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                node.set_isolated(true);
            }
        });
        let (result, _) = tokio::time::timeout(Duration::from_secs(5), replicate_fixture_write(&f))
            .await
            .expect("replication retries must stop");
        transition.abort();
        assert!(
            matches!(result, Err(RaftError::NoQuorum)),
            "unexpected result: {result:?}"
        );
        assert!(f.requests.load(Ordering::SeqCst) >= 2);
        assert_eq!(f.node.status().commit_index, 1);
        assert!(f.store.get(b"k/retry").is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_without_quorum_fails_after_bounded_replication_retries() {
        let f = replication_fixture(PeerBehavior::NeverRespond).await;
        let (result, last_log_index) =
            tokio::time::timeout(Duration::from_secs(5), replicate_fixture_write(&f))
                .await
                .expect("replication retries must be bounded");
        assert!(
            matches!(result, Err(RaftError::NoQuorum)),
            "unexpected result: {result:?}"
        );
        assert_eq!(last_log_index, 2);
        assert_eq!(f.node.status().commit_index, 1);
        assert!(f.store.get(b"k/retry").is_none());
    }

    #[tokio::test]
    async fn vote_requests_persist_term_and_single_vote() {
        let raft_dir = tempfile::TempDir::new().unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store =
            Arc::new(Store::open(store_dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let cfg = RaftConfig {
            node_id: 1,
            data_dir: raft_dir.path().to_path_buf(),
            raft_addr: "127.0.0.1:0".parse().unwrap(),
            peers: Vec::new(),
            heartbeat_interval_ms: 30,
            election_timeout_min_ms: 120,
            election_timeout_max_ms: 240,
            max_batch_size: 128,
            lease_duration_ms: 60,
            max_in_flight_appends: 4,
            ktls_mode: tachyk_security::KtlsMode::Off,
        };
        let node = RaftNode::open(cfg, store).unwrap();
        {
            let mut g = node.inner.lock();
            g.storage
                .persist_hard_state(HardState {
                    current_term: 2,
                    voted_for: None,
                })
                .unwrap();
            g.storage
                .append_entries(
                    &[LogEntry {
                        index: 1,
                        term: 2,
                        cmd: RaftCommand::Put {
                            key: Bytes::from_static(b"k"),
                            value: Bytes::from_static(b"v"),
                        },
                    }],
                    true,
                )
                .unwrap();
        }
        // (term, candidate, last index, last term, expected response term, granted, stored vote)
        let cases = [
            (3, 2, 1, 2, 3, true, Some(2)),
            (3, 2, 1, 2, 3, true, Some(2)),
            (3, 3, 1, 2, 3, false, Some(2)),
            (1, 4, 1, 2, 3, false, Some(2)),
            (4, 3, 0, 0, 4, false, None),
            (4, 4, 1, 2, 4, true, Some(4)),
            (4, 2, 1, 2, 4, false, Some(4)),
            (5, 3, 1, 2, 5, true, Some(3)),
        ];
        for (term, candidate_id, last_log_index, last_log_term, want_term, want_grant, want_vote) in
            cases
        {
            let resp = node
                .handle_rpc(RaftRpc::RequestVoteReq {
                    term,
                    candidate_id,
                    last_log_index,
                    last_log_term,
                })
                .await;
            match resp {
                RaftRpc::RequestVoteResp { term, vote_granted } => {
                    assert_eq!((term, vote_granted), (want_term, want_grant));
                }
                other => panic!("unexpected response: {other:?}"),
            }
            let data = std::fs::read(raft_dir.path().join("raft_hard_state.bin")).unwrap();
            assert_eq!(
                u64::from_le_bytes(data[0..8].try_into().unwrap()),
                want_term
            );
            assert_eq!(
                u64::from_le_bytes(data[8..16].try_into().unwrap()),
                want_vote.unwrap_or(0)
            );
        }
    }
    #[tokio::test]
    async fn required_peer_tls_refuses_dynamic_plaintext_membership() {
        let raft_dir = tempfile::TempDir::new().unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store =
            Arc::new(Store::open(store_dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let cfg = RaftConfig {
            node_id: 1,
            data_dir: raft_dir.path().to_path_buf(),
            raft_addr: "127.0.0.1:0".parse().unwrap(),
            peers: Vec::new(),
            heartbeat_interval_ms: 30,
            election_timeout_min_ms: 120,
            election_timeout_max_ms: 240,
            max_batch_size: 128,
            lease_duration_ms: 60,
            max_in_flight_appends: 4,
            ktls_mode: tachyk_security::KtlsMode::Off,
        };
        let node = RaftNode::open(cfg, store).unwrap();
        node.require_peer_tls();
        let err = node
            .add_voter(2, "127.0.0.1:7502".parse().unwrap())
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("Raft peer RPCs require mutual TLS")
        );
        assert!(node.peers().is_empty());
    }
}
