//! # UDP transport
//!
//! `UdpTransmission` wraps a `tokio::net::UdpSocket` behind the
//! [`ITransmission`] trait.  Each datagram on the wire maps to one `read` /
//! `write` call.
//!
//! The socket uses `send_to` / `recv_from` with the stored remote address
//! so it does not need to be explicitly connected.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::{debug, error, trace};

use crate::boxed;
use crate::transmission::{ITransmission, Result, TransmissionStats, TransportError};

// ─── UdpTransmission ────────────────────────────────────────────────────────

/// A UDP-based transport.
pub struct UdpTransmission {
    inner: Arc<UdpInner>,
}

struct UdpInner {
    /// The UDP socket (may or may not be connected).
    socket: UdpSocket,
    /// Remote peer address.
    remote: Mutex<Option<SocketAddr>>,
    /// Statistics.
    stats: Mutex<TransmissionStats>,
    /// Whether the transport is closed.
    closed: AtomicBool,
}

impl fmt::Debug for UdpTransmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpTransmission")
            .field("local", &self.inner.socket.local_addr().ok())
            .finish()
    }
}

impl UdpTransmission {
    /// Create a new `UdpTransmission`: bind to local address and set remote.
    pub async fn new(local: SocketAddr, remote: SocketAddr) -> Result<Self> {
        let socket = UdpSocket::bind(local).await?;
        debug!(%local, %remote, "UDP socket bound");
        Ok(Self {
            inner: Arc::new(UdpInner {
                socket,
                remote: Mutex::new(Some(remote)),
                stats: Mutex::new(TransmissionStats::default()),
                closed: AtomicBool::new(false),
            }),
        })
    }

    /// Create a `UdpTransmission` from an already-bound socket with a remote.
    ///
    /// The socket does NOT need to be connected — `send_to`/`recv_from` are
    /// used internally.
    pub async fn from_socket(socket: UdpSocket, remote: SocketAddr) -> Self {
        Self {
            inner: Arc::new(UdpInner {
                socket,
                remote: Mutex::new(Some(remote)),
                stats: Mutex::new(TransmissionStats::default()),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// Create a `UdpTransmission` from a raw socket without a specific remote
    /// (for use in the Aggligator, where `send_to`/`recv_from` are used).
    pub fn from_unconnected_socket(socket: UdpSocket) -> Self {
        Self {
            inner: Arc::new(UdpInner {
                socket,
                remote: Mutex::new(None),
                stats: Mutex::new(TransmissionStats::default()),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// Return the local address of the underlying socket.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.inner.socket.local_addr()?)
    }

    /// Return the remote peer address, if set.
    pub async fn remote_addr(&self) -> Option<SocketAddr> {
        *self.inner.remote.lock().await
    }

    /// Send a datagram to an arbitrary address (used by the Aggligator).
    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize> {
        let n = self.inner.socket.send_to(buf, target).await?;
        let mut stats = self.inner.stats.lock().await;
        stats.bytes_sent += n as u64;
        stats.packets_sent += 1;
        Ok(n)
    }

    /// Receive a datagram from any source (used by the Aggligator).
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let (n, addr) = self.inner.socket.recv_from(buf).await?;
        let mut stats = self.inner.stats.lock().await;
        stats.bytes_received += n as u64;
        stats.packets_received += 1;
        Ok((n, addr))
    }

    /// Set a new remote peer.
    pub async fn set_remote(&self, remote: SocketAddr) -> Result<()> {
        *self.inner.remote.lock().await = Some(remote);
        debug!(%remote, "UDP remote updated");
        Ok(())
    }
}

impl ITransmission for UdpTransmission {
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        self.inner.closed.store(false, Ordering::Release);
        boxed!(async move {
            trace!("UDP transport opened");
            Ok(())
        })
    }

    fn close(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        self.inner.closed.store(true, Ordering::Release);
        boxed!(async move {
            trace!("UDP transport closed (no socket shutdown)");
            Ok(())
        })
    }

    fn read(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            if inner.closed.load(Ordering::Acquire) {
                return Err(TransportError::ConnectionClosed);
            }
            let mut buf = vec![0u8; 65535];
            let (n, _src) = inner.socket.recv_from(&mut buf).await.map_err(|e| {
                error!(%e, "UDP recv error");
                if let Ok(mut stats) = inner.stats.try_lock() {
                    stats.errors += 1;
                }
                TransportError::from(e)
            })?;
            buf.truncate(n);
            trace!(len = n, "UDP received datagram");
            let mut stats = inner.stats.lock().await;
            stats.bytes_received += n as u64;
            stats.packets_received += 1;
            Ok(buf)
        })
    }

    fn write(&self, buf: Vec<u8>) -> Pin<Box<dyn Future<Output = Result<usize>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            if inner.closed.load(Ordering::Acquire) {
                return Err(TransportError::ConnectionClosed);
            }
            let remote = *inner.remote.lock().await;
            match remote {
                Some(addr) => {
                    let n = inner.socket.send_to(&buf, addr).await.map_err(|e| {
                        error!(%e, "UDP send_to error");
                        TransportError::from(e)
                    })?;
                    trace!(len = n, %addr, "UDP sent datagram");
                    let mut stats = inner.stats.lock().await;
                    stats.bytes_sent += n as u64;
                    stats.packets_sent += 1;
                    Ok(n)
                }
                None => Err(TransportError::InvalidState(
                    "no remote address configured".into(),
                )),
            }
        })
    }

    fn statistics(&self) -> TransmissionStats {
        self.inner
            .stats
            .try_lock()
            .ok()
            .map(|s| s.clone())
            .unwrap_or_default()
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    /// Round-trip test: two UdpTransmissions talking over loopback.
    #[tokio::test]
    async fn test_udp_roundtrip() {
        let bind_a: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let bind_b: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let socket_b = UdpSocket::bind(bind_b).await.unwrap();
        let port_b = socket_b.local_addr().unwrap().port();
        let addr_b: SocketAddr = format!("127.0.0.1:{}", port_b).parse().unwrap();

        let socket_a = UdpSocket::bind(bind_a).await.unwrap();
        let port_a = socket_a.local_addr().unwrap().port();
        let addr_a: SocketAddr = format!("127.0.0.1:{}", port_a).parse().unwrap();

        let tx_a = UdpTransmission::from_socket(socket_a, addr_b).await;
        let tx_b = UdpTransmission::from_socket(socket_b, addr_a).await;

        tx_a.open().await.unwrap();
        tx_b.open().await.unwrap();

        let n = tx_a.write(b"hello from A".to_vec()).await.unwrap();
        assert_eq!(n, b"hello from A".len());

        let recv = tx_b.read().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&recv), "hello from A");

        let n = tx_b.write(b"hello from B".to_vec()).await.unwrap();
        assert_eq!(n, b"hello from B".len());

        let recv = tx_a.read().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&recv), "hello from B");

        tx_a.close().await.unwrap();
        tx_b.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_udp_stats() {
        let bind_a: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let bind_b: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let socket_b = UdpSocket::bind(bind_b).await.unwrap();
        let port_b = socket_b.local_addr().unwrap().port();
        let addr_b: SocketAddr = format!("127.0.0.1:{}", port_b).parse().unwrap();

        let socket_a = UdpSocket::bind(bind_a).await.unwrap();
        let port_a = socket_a.local_addr().unwrap().port();
        let addr_a: SocketAddr = format!("127.0.0.1:{}", port_a).parse().unwrap();

        let tx_a = UdpTransmission::from_socket(socket_a, addr_b).await;
        let tx_b = UdpTransmission::from_socket(socket_b, addr_a).await;

        tx_a.open().await.unwrap();
        tx_b.open().await.unwrap();

        tx_a.write(b"ping".to_vec()).await.unwrap();
        tx_b.read().await.unwrap();

        let stats = tx_a.statistics();
        assert_eq!(stats.bytes_sent, 4);
        assert_eq!(stats.packets_sent, 1);

        let stats_b = tx_b.statistics();
        assert_eq!(stats_b.bytes_received, 4);
        assert_eq!(stats_b.packets_received, 1);
    }

    #[tokio::test]
    async fn test_udp_send_to_recv_from() {
        let bind_a: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let bind_b: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let socket_b = UdpSocket::bind(bind_b).await.unwrap();
        let port_b = socket_b.local_addr().unwrap().port();
        let addr_b = format!("127.0.0.1:{}", port_b).parse().unwrap();

        let tx_a = UdpTransmission::new(bind_a, addr_b).await.unwrap();
        let tx_b = UdpTransmission::from_unconnected_socket(socket_b);

        tx_a.open().await.unwrap();
        tx_b.open().await.unwrap();

        tx_a.write(b"direct".to_vec()).await.unwrap();

        let mut buf = vec![0u8; 65535];
        let (n, src) = tx_b.recv_from(&mut buf).await.unwrap();
        buf.truncate(n);
        assert_eq!(&buf, b"direct");
        assert_eq!(src, tx_a.local_addr().unwrap());

        let n = tx_b
            .send_to(b"reply", tx_a.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(n, 5);

        let reply = tx_a.read().await.unwrap();
        assert_eq!(&reply, b"reply");
    }
}
