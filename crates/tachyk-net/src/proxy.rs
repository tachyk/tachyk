use crate::model::AlignedAtomicUsize;
use crate::registry::EndpointRegistry;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::kernel_tune;
use tokio::net::{TcpListener, TcpStream};

struct ActiveConnGuard(Arc<AlignedAtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1);
    }
}

pub struct L4ProxyServer {
    listeners: Vec<TcpListener>,
    local_addr: SocketAddr,
    registry: Arc<EndpointRegistry>,
    target_service: Option<(String, String)>,
}

impl L4ProxyServer {
    /// Binds a multi-listener `SO_REUSEPORT` L4 TCP proxy.
    /// If `target_service` is `Some((ns, name))`, routes all traffic to that service's healthy
    /// endpoints; otherwise routes by listening port or first registered service.
    pub fn bind(
        addr: SocketAddr,
        registry: Arc<EndpointRegistry>,
        target_service: Option<(String, String)>,
    ) -> io::Result<Self> {
        let (first, rp) = kernel_tune::bind_tuned_tcp_listener(addr, true)?;
        let bound = first.local_addr()?;
        let mut listeners = vec![first];
        if rp && addr.port() != 0 {
            let count = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1)
                .clamp(2, 4);
            for _ in 1..count {
                if let Ok((extra, _)) = kernel_tune::bind_tuned_tcp_listener(bound, true) {
                    listeners.push(extra);
                }
            }
        }
        Ok(Self {
            listeners,
            local_addr: bound,
            registry,
            target_service,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()>,
    {
        let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
        let listen_port = self.local_addr.port();
        let target_svc = Arc::new(self.target_service);
        let mut accept_tasks = Vec::with_capacity(self.listeners.len());

        for listener in self.listeners {
            let reg = Arc::clone(&self.registry);
            let target = Arc::clone(&target_svc);
            let mut stop_rx = stop_tx.subscribe();
            let conn_stop_tx = stop_tx.clone();
            accept_tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.recv() => break,
                        res = listener.accept() => {
                            if let Ok((inbound, _)) = res {
                                kernel_tune::tune_tcp_stream(&inbound);
                                let r = Arc::clone(&reg);
                                let t = Arc::clone(&target);
                                let mut c_stop = conn_stop_tx.subscribe();
                                tokio::spawn(async move {
                                    tokio::select! {
                                        biased;
                                        _ = c_stop.recv() => {}
                                        () = proxy_connection(inbound, r, t, listen_port) => {}
                                    }
                                });
                            }
                        }
                    }
                }
            }));
        }

        shutdown.await;
        let _ = stop_tx.send(());
        for t in accept_tasks {
            let _ = t.await;
        }
        Ok(())
    }
}

async fn proxy_connection(
    mut inbound: TcpStream,
    registry: Arc<EndpointRegistry>,
    target_service: Arc<Option<(String, String)>>,
    listen_port: u16,
) {
    let snap = registry.snapshot();
    let se = match target_service.as_ref() {
        Some((ns, name)) => snap.get_service(ns, name),
        None => snap
            .get_by_port(listen_port)
            .or_else(|| snap.first_service()),
    };
    let Some(se) = se else {
        return;
    };

    // Attempt connection with automatic failover across all healthy endpoints
    let max_attempts = se.endpoints.len().min(64);
    let mut skip_mask = 0u64;
    let mut connected: Option<(TcpStream, ActiveConnGuard)> = None;

    let peer_ip = inbound.peer_addr().ok().map(|a| a.ip());
    for _ in 0..max_attempts {
        let Some((idx, ep)) = se.pick_backend_for_client(peer_ip, skip_mask) else {
            break;
        };
        ep.active_conns.fetch_add(1);
        let guard = ActiveConnGuard(Arc::clone(&ep.active_conns));
        match tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(ep.addr)).await {
            Ok(Ok(outbound)) => {
                kernel_tune::tune_tcp_stream(&outbound);
                connected = Some((outbound, guard));
                break;
            }
            _ => {
                drop(guard);
                if idx < 64 {
                    skip_mask |= 1u64 << idx;
                }
            }
        }
    }

    let Some((mut outbound, _guard)) = connected else {
        return;
    };

    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
}
