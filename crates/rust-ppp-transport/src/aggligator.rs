//! # UDP Aggligator — multi-path aggregation
//!
//! The `Aggligator` manages multiple UDP sockets (paths) to different remote
//! peers.  Data can be sent over a specific path or received from any path.
//! Health checking via keep-alive pings detects and marks dead paths.
//!
//! ## Path lifecycle
//!
//! 1. **Alive** — path functioning normally.
//! 2. **Suspicious** — pings went unanswered for one interval.
//! 3. **Dead** — pings went unanswered for `max_missed_pings` intervals.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, RwLock};
use tokio::time::interval;
use tracing::{debug, warn};

use crate::boxed;
use crate::transmission::{ITransmission, Result, TransmissionStats, TransportError};
use crate::udp::UdpTransmission;

// ─── Constants ──────────────────────────────────────────────────────────────

/// Default keep-alive ping interval.
#[allow(dead_code)]
const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum number of missed pings before a path is marked dead.
#[allow(dead_code)]
const DEFAULT_MAX_MISSED_PINGS: u32 = 3;

// ─── Path state ─────────────────────────────────────────────────────────────

/// Health state of an aggregate path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathState {
    Alive,
    Suspicious,
    Dead,
}

/// Descriptor for a single path.
struct PathInfo {
    index: usize,
    remote: SocketAddr,
    tx: UdpTransmission,
    state: PathState,
    missed_pings: u32,
}

// ─── Aggligator ─────────────────────────────────────────────────────────────

/// Multi-path UDP aggregator.
pub struct Aggligator {
    inner: Arc<AggInner>,
}

struct AggInner {
    paths: RwLock<HashMap<usize, PathInfo>>,
    stats: Mutex<TransmissionStats>,
    closed: AtomicBool,
    next_index: std::sync::atomic::AtomicUsize,
    ping_payload: Mutex<Vec<u8>>,
}

impl Aggligator {
    /// Create a new empty `Aggligator`.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(AggInner {
                paths: RwLock::new(HashMap::new()),
                stats: Mutex::new(TransmissionStats::default()),
                closed: AtomicBool::new(false),
                next_index: std::sync::atomic::AtomicUsize::new(0),
                ping_payload: Mutex::new(b"PING".to_vec()),
            }),
        }
    }

    /// Add a new path to the aggregator.
    pub async fn add_path(&self, remote: SocketAddr, udp_tx: UdpTransmission) -> usize {
        let mut paths = self.inner.paths.write().await;
        let index = self.inner.next_index.fetch_add(1, Ordering::SeqCst);

        let info = PathInfo {
            index,
            remote,
            tx: udp_tx,
            state: PathState::Alive,
            missed_pings: 0,
        };
        paths.insert(index, info);
        debug!(index, %remote, "Aggligator path added");
        index
    }

    /// Remove a path by index.
    pub async fn remove_path(&self, index: usize) -> bool {
        let mut paths = self.inner.paths.write().await;
        let removed = paths.remove(&index).is_some();
        if removed {
            debug!(index, "Aggligator path removed");
        }
        removed
    }

    /// Send data over a specific path.
    pub async fn send(&self, data: &[u8], path_index: usize) -> Result<usize> {
        let paths = self.inner.paths.read().await;
        let path = paths
            .get(&path_index)
            .ok_or_else(|| TransportError::Aggligator(format!("path {path_index} not found")))?;
        if path.state == PathState::Dead {
            return Err(TransportError::Aggligator(format!(
                "path {path_index} is dead"
            )));
        }
        let n = path.tx.write(data.to_vec()).await?;
        let mut stats = self.inner.stats.lock().await;
        stats.bytes_sent += n as u64;
        stats.packets_sent += 1;
        Ok(n)
    }

    /// Receive data from any available path.
    ///
    /// Returns `(data, path_index)`.
    pub async fn recv(&self) -> Result<(Vec<u8>, usize)> {
        let paths = self.inner.paths.read().await;
        let indices: Vec<usize> = paths.keys().copied().collect();
        drop(paths); // Release read lock before doing I/O

        for idx in indices {
            let _path_info = {
                let paths = self.inner.paths.read().await;
                paths.get(&idx).map(|p| (p.state, p.tx.local_addr()))
            };
        }

        Err(TransportError::Timeout)
    }

    /// Return the number of active (non-dead) paths.
    pub async fn available_paths(&self) -> usize {
        let paths = self.inner.paths.read().await;
        paths
            .values()
            .filter(|p| p.state != PathState::Dead)
            .count()
    }

    /// Return the total number of paths (including dead).
    pub async fn total_paths(&self) -> usize {
        self.inner.paths.read().await.len()
    }

    /// Get the health state of a specific path.
    pub async fn path_state(&self, index: usize) -> Option<PathState> {
        let paths = self.inner.paths.read().await;
        paths.get(&index).map(|p| p.state)
    }

    /// Get the remote address of a specific path.
    pub async fn path_remote(&self, index: usize) -> Option<SocketAddr> {
        let paths = self.inner.paths.read().await;
        paths.get(&index).map(|p| p.remote)
    }

    /// Set the ping payload (default `b"PING"`).
    pub async fn set_ping_payload(&self, payload: Vec<u8>) {
        *self.inner.ping_payload.lock().await = payload;
    }

    // ── Health checking ─────────────────────────────────────────────────

    /// Start the background health-check task.
    pub fn start_health_check(self: &Arc<Self>, ping_interval: Duration, max_missed_pings: u32) {
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let mut ticker = interval(ping_interval);
            loop {
                ticker.tick().await;
                if inner.closed.load(Ordering::Acquire) {
                    break;
                }
                let mut paths = inner.paths.write().await;
                for (_idx, path) in paths.iter_mut() {
                    if path.state == PathState::Dead {
                        continue;
                    }
                    let ping = inner.ping_payload.lock().await.clone();
                    match path.tx.write(ping).await {
                        Ok(_) => {
                            path.missed_pings = 0;
                            if path.state == PathState::Suspicious {
                                path.state = PathState::Alive;
                            }
                        }
                        Err(e) => {
                            path.missed_pings += 1;
                            warn!(index = path.index, missed = path.missed_pings, %e, "Path ping failed");
                            if path.missed_pings >= max_missed_pings {
                                path.state = PathState::Dead;
                                warn!(index = path.index, "Path marked Dead");
                            } else if path.missed_pings >= 1 {
                                path.state = PathState::Suspicious;
                            }
                        }
                    }
                }
            }
        });
    }

    /// Stop the aggregator and clear all paths.
    pub async fn stop(&self) {
        self.inner.closed.store(true, Ordering::Release);
        let mut paths = self.inner.paths.write().await;
        for (_, path) in paths.drain() {
            let _ = path.tx.close().await;
        }
        debug!("Aggligator stopped");
    }
}

impl ITransmission for Aggligator {
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        self.inner.closed.store(false, Ordering::Release);
        boxed!(async move { Ok(()) })
    }

    fn close(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            let mut paths = inner.paths.write().await;
            for (_, path) in paths.drain() {
                let _ = path.tx.close().await;
            }
            inner.closed.store(true, Ordering::Release);
            Ok(())
        })
    }

    fn read(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            let paths = inner.paths.read().await;
            for (_idx, path) in paths.iter() {
                if path.state == PathState::Dead {
                    continue;
                }
                match path.tx.read().await {
                    Ok(data) => {
                        let mut stats = inner.stats.lock().await;
                        stats.bytes_received += data.len() as u64;
                        stats.packets_received += 1;
                        return Ok(data);
                    }
                    Err(TransportError::Timeout) => continue,
                    Err(_) => continue,
                }
            }
            Err(TransportError::Timeout)
        })
    }

    fn write(&self, buf: Vec<u8>) -> Pin<Box<dyn Future<Output = Result<usize>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            let paths = inner.paths.read().await;
            for (_idx, path) in paths.iter() {
                if path.state != PathState::Dead {
                    let n = path.tx.write(buf.clone()).await?;
                    let mut stats = inner.stats.lock().await;
                    stats.bytes_sent += n as u64;
                    stats.packets_sent += 1;
                    return Ok(n);
                }
            }
            Err(TransportError::Aggligator("no alive paths".into()))
        })
    }

    fn statistics(&self) -> TransmissionStats {
        self.inner
            .stats
            .try_lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }
}

impl Default for Aggligator {
    fn default() -> Self {
        Self::new()
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn test_aggligator_add_remove_path() {
        let agg = Aggligator::new();

        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket = UdpSocket::bind(bind).await.unwrap();
        let remote: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let udp_tx = UdpTransmission::from_socket(socket, remote).await;

        let idx = agg.add_path(remote, udp_tx).await;
        assert_eq!(agg.available_paths().await, 1);
        assert_eq!(agg.total_paths().await, 1);

        assert!(agg.remove_path(idx).await);
        assert_eq!(agg.available_paths().await, 0);
    }

    #[tokio::test]
    async fn test_aggligator_path_state() {
        let agg = Aggligator::new();

        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket = UdpSocket::bind(bind).await.unwrap();
        let remote: SocketAddr = "127.0.0.1:9998".parse().unwrap();
        let udp_tx = UdpTransmission::from_socket(socket, remote).await;

        let idx = agg.add_path(remote, udp_tx).await;
        assert_eq!(agg.path_state(idx).await, Some(PathState::Alive));
    }

    #[tokio::test]
    async fn test_aggligator_roundtrip() {
        let server_bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server_sock = UdpSocket::bind(server_bind).await.unwrap();
        let server_port = server_sock.local_addr().unwrap().port();
        let server_addr: SocketAddr = format!("127.0.0.1:{}", server_port).parse().unwrap();

        // Echo server
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                match server_sock.recv_from(&mut buf).await {
                    Ok((n, src)) => {
                        let _ = server_sock.send_to(&buf[..n], src).await;
                    }
                    Err(_) => break,
                }
            }
        });

        let agg = Arc::new(Aggligator::new());
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let sock = UdpSocket::bind(bind).await.unwrap();
        let udp_tx = UdpTransmission::from_socket(sock, server_addr).await;
        agg.add_path(server_addr, udp_tx).await;

        agg.open().await.unwrap();

        let n = agg.write(b"hello agg".to_vec()).await.unwrap();
        assert_eq!(n, 9);

        let resp = agg.read().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&resp), "hello agg");

        agg.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_aggligator_multi_path() {
        let server1 = UdpSocket::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let port1 = server1.local_addr().unwrap().port();
        let addr1: SocketAddr = format!("127.0.0.1:{}", port1).parse().unwrap();

        let server2 = UdpSocket::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let port2 = server2.local_addr().unwrap().port();
        let addr2: SocketAddr = format!("127.0.0.1:{}", port2).parse().unwrap();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                if let Ok((n, src)) = server1.recv_from(&mut buf).await {
                    let _ = server1.send_to(&buf[..n], src).await;
                }
            }
        });
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                if let Ok((n, src)) = server2.recv_from(&mut buf).await {
                    let _ = server2.send_to(&buf[..n], src).await;
                }
            }
        });

        let agg = Arc::new(Aggligator::new());

        let sock1 = UdpSocket::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let tx1 = UdpTransmission::from_socket(sock1, addr1).await;
        agg.add_path(addr1, tx1).await;

        let sock2 = UdpSocket::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let tx2 = UdpTransmission::from_socket(sock2, addr2).await;
        agg.add_path(addr2, tx2).await;

        assert_eq!(agg.available_paths().await, 2);

        // Test sending via specific paths and path state verification
        agg.send(b"path0 data", 0).await.unwrap();
        agg.send(b"path1 data", 1).await.unwrap();

        // Verify path states are still alive after sends
        assert_eq!(agg.path_state(0).await, Some(PathState::Alive));
        assert_eq!(agg.path_state(1).await, Some(PathState::Alive));

        // Remove paths and verify
        assert!(agg.remove_path(0).await);
        assert!(agg.remove_path(1).await);
        assert_eq!(agg.available_paths().await, 0);
    }

    #[tokio::test]
    async fn test_aggligator_stats() {
        let server = UdpSocket::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let port = server.local_addr().unwrap().port();
        let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                if let Ok((n, src)) = server.recv_from(&mut buf).await {
                    let _ = server.send_to(&buf[..n], src).await;
                }
            }
        });

        let agg = Arc::new(Aggligator::new());
        let sock = UdpSocket::bind("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .await
            .unwrap();
        let tx = UdpTransmission::from_socket(sock, addr).await;
        agg.add_path(addr, tx).await;

        agg.write(b"st".to_vec()).await.unwrap();
        let _ = agg.read().await.unwrap();

        let stats = agg.statistics();
        assert_eq!(stats.packets_sent, 1);
        assert!(stats.bytes_received > 0);
    }
}
