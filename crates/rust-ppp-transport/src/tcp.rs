//! # TCP transport
//!
//! `TcpTransmission` wraps a `tokio::net::TcpStream` behind the
//! [`ITransmission`] trait.  Length-delimited framing is applied so that
//! `read()` returns exactly one frame.
//!
//! ## Framing format
//!
//! Each frame is prefixed with a 2-byte big-endian length header:
//!
//! ```text
//! +-------+----------+
//! |  len  | payload  |
//! +-------+----------+
//!   2 bytes  0-65535
//! ```
//!
//! Internally uses `tokio::io::split` so that reads and writes can proceed
//! concurrently (required by the Mux background reader).

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tracing::{debug, trace};

use crate::boxed;
use crate::transmission::{ITransmission, Result, TransmissionStats, TransportError};

// ─── Constants ──────────────────────────────────────────────────────────────

/// Maximum frame payload length (65535 bytes).
const MAX_FRAME_LEN: usize = u16::MAX as usize;

// ─── TcpTransmission ────────────────────────────────────────────────────────

/// A TCP-based transport with length-delimited framing.
///
/// Internally uses split read/write halves so that concurrent access from
/// a Mux background reader and a writer does not deadlock.
pub struct TcpTransmission {
    inner: Arc<TcpInner>,
}

struct TcpInner {
    reader: Mutex<Option<OwnedReadHalf>>,
    writer: Mutex<Option<OwnedWriteHalf>>,
    remote: Mutex<Option<SocketAddr>>,
    stats: Mutex<TransmissionStats>,
    closed: AtomicBool,
}

impl TcpTransmission {
    /// Connect to a remote TCP endpoint.
    pub async fn connect(remote: SocketAddr) -> Result<Self> {
        let stream = TcpStream::connect(remote).await?;
        debug!(%remote, "TCP connected");
        Ok(Self::from_stream(stream, remote))
    }

    /// Create from an already-connected `TcpStream`.
    pub fn from_stream(stream: TcpStream, remote: SocketAddr) -> Self {
        let local = stream.local_addr().ok();
        let (reader, writer) = stream.into_split();
        debug!(%remote, ?local, "TCP transmission from stream");
        Self {
            inner: Arc::new(TcpInner {
                reader: Mutex::new(Some(reader)),
                writer: Mutex::new(Some(writer)),
                remote: Mutex::new(Some(remote)),
                stats: Mutex::new(TransmissionStats::default()),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// Return the remote peer address.
    pub async fn remote_addr(&self) -> Option<SocketAddr> {
        *self.inner.remote.lock().await
    }

    /// Write a length-delimited frame using the write half.
    async fn write_frame(writer: &mut OwnedWriteHalf, buf: &[u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let len = buf.len();
        if len > MAX_FRAME_LEN {
            return Err(TransportError::Protocol(format!(
                "frame too large: {len} > {MAX_FRAME_LEN}"
            )));
        }
        let header = (len as u16).to_be_bytes();
        writer.write_all(&header).await?;
        writer.write_all(buf).await?;
        Ok(())
    }

    /// Read a length-delimited frame using the read half.
    async fn read_frame(reader: &mut OwnedReadHalf) -> Result<Vec<u8>> {
        let mut header = [0u8; 2];
        reader.read_exact(&mut header).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                TransportError::ConnectionClosed
            } else {
                TransportError::from(e)
            }
        })?;
        let len = u16::from_be_bytes(header) as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                TransportError::ConnectionClosed
            } else {
                TransportError::from(e)
            }
        })?;
        Ok(buf)
    }
}

impl ITransmission for TcpTransmission {
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        self.inner.closed.store(false, Ordering::Release);
        boxed!(async move {
            trace!("TCP transport opened");
            Ok(())
        })
    }

    fn close(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            inner.closed.store(true, Ordering::Release);
            let mut writer = inner.writer.lock().await;
            if let Some(mut w) = writer.take() {
                let _ = w.shutdown().await;
            }
            debug!("TCP stream shut down");
            Ok(())
        })
    }

    fn read(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            if inner.closed.load(Ordering::Acquire) {
                return Err(TransportError::ConnectionClosed);
            }
            let mut reader_lock = inner.reader.lock().await;
            let reader = reader_lock
                .as_mut()
                .ok_or(TransportError::ConnectionClosed)?;
            let data = Self::read_frame(reader).await?;
            if data.is_empty() {
                *reader_lock = None;
                inner.closed.store(true, Ordering::Release);
                return Err(TransportError::ConnectionClosed);
            }
            let mut stats = inner.stats.lock().await;
            stats.bytes_received += data.len() as u64;
            stats.packets_received += 1;
            trace!(len = data.len(), "TCP frame received");
            Ok(data)
        })
    }

    fn write(&self, buf: Vec<u8>) -> Pin<Box<dyn Future<Output = Result<usize>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            if inner.closed.load(Ordering::Acquire) {
                return Err(TransportError::ConnectionClosed);
            }
            let len = buf.len();
            let mut writer_lock = inner.writer.lock().await;
            let writer = writer_lock
                .as_mut()
                .ok_or(TransportError::ConnectionClosed)?;
            Self::write_frame(writer, &buf).await?;
            let mut stats = inner.stats.lock().await;
            stats.bytes_sent += len as u64;
            stats.packets_sent += 1;
            trace!(len, "TCP frame sent");
            Ok(len)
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

// ─── TcpListener ────────────────────────────────────────────────────────────

/// A TCP listener that accepts incoming connections as `TcpTransmission`.
pub struct TcpListenerTransport {
    listener: TcpListener,
}

impl TcpListenerTransport {
    /// Bind to a local address.
    pub async fn bind(addr: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        debug!(%addr, "TCP listener bound");
        Ok(Self { listener })
    }

    /// Accept a new incoming connection.
    pub async fn accept(&self) -> Result<TcpTransmission> {
        let (stream, remote) = self.listener.accept().await?;
        debug!(%remote, "TCP connection accepted");
        Ok(TcpTransmission::from_stream(stream, remote))
    }

    /// Return the local address of the listener.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }
}

// ─── Split reader / writer (higher level) ──────────────────────────────────

/// The read half of a split `TcpTransmission`.
///
/// Note: `TcpTransmission` already uses split internally, so this is an
/// additional split for callers who want separate owned handles.
pub struct TcpReader {
    reader: Mutex<OwnedReadHalf>,
    inner: Arc<TcpInner>,
}

impl TcpReader {
    /// Read a single framed message.
    pub async fn read(&self) -> Result<Vec<u8>> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(TransportError::ConnectionClosed);
        }
        let mut reader = self.reader.lock().await;
        let mut header = [0u8; 2];
        reader.read_exact(&mut header).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                TransportError::ConnectionClosed
            } else {
                TransportError::from(e)
            }
        })?;
        let len = u16::from_be_bytes(header) as usize;
        if len == 0 {
            self.inner.closed.store(true, Ordering::Release);
            return Err(TransportError::ConnectionClosed);
        }
        let mut data = vec![0u8; len];
        reader.read_exact(&mut data).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                TransportError::ConnectionClosed
            } else {
                TransportError::from(e)
            }
        })?;
        let mut stats = self.inner.stats.lock().await;
        stats.bytes_received += len as u64;
        stats.packets_received += 1;
        Ok(data)
    }
}

/// The write half of a split `TcpTransmission`.
pub struct TcpWriter {
    writer: Mutex<OwnedWriteHalf>,
    inner: Arc<TcpInner>,
}

impl TcpWriter {
    /// Write a single framed message.
    pub async fn write(&self, buf: Vec<u8>) -> Result<usize> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(TransportError::ConnectionClosed);
        }
        let len = buf.len();
        if len > MAX_FRAME_LEN {
            return Err(TransportError::Protocol(format!(
                "frame too large: {len} > {MAX_FRAME_LEN}"
            )));
        }
        let mut writer = self.writer.lock().await;
        let header = (len as u16).to_be_bytes();
        writer.write_all(&header).await?;
        writer.write_all(&buf).await?;
        let mut stats = self.inner.stats.lock().await;
        stats.bytes_sent += len as u64;
        stats.packets_sent += 1;
        Ok(len)
    }

    /// Shutdown the write half.
    pub async fn shutdown(&self) -> Result<()> {
        let mut writer = self.writer.lock().await;
        writer.shutdown().await?;
        self.inner.closed.store(true, Ordering::Release);
        Ok(())
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_tcp_roundtrip() {
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListenerTransport::bind(bind).await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let client = TcpTransmission::connect(listen_addr).await.unwrap();
        let server = listener.accept().await.unwrap();

        client.open().await.unwrap();
        server.open().await.unwrap();

        let client_task = tokio::spawn(async move {
            let n = client.write(b"hello from client".to_vec()).await.unwrap();
            assert_eq!(n, b"hello from client".len());
            let resp = client.read().await.unwrap();
            assert_eq!(String::from_utf8_lossy(&resp), "reply from server");
            client.close().await.unwrap();
        });

        let server_task = tokio::spawn(async move {
            let msg = server.read().await.unwrap();
            assert_eq!(String::from_utf8_lossy(&msg), "hello from client");
            let n = server.write(b"reply from server".to_vec()).await.unwrap();
            assert_eq!(n, b"reply from server".len());
            server.close().await.unwrap();
        });

        client_task.await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_tcp_concurrent_read_write() {
        // Verify read and write can happen concurrently (no deadlock)
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListenerTransport::bind(bind).await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let client = TcpTransmission::connect(listen_addr).await.unwrap();
        let server = listener.accept().await.unwrap();

        // Spawn a reader that continuously reads
        let reader_handle = tokio::spawn(async move {
            loop {
                match server.read().await {
                    Ok(data) => {
                        if data == b"ping" {
                            let _ = server.write(b"pong".to_vec()).await;
                        }
                    }
                    Err(TransportError::ConnectionClosed) => break,
                    Err(_) => break,
                }
            }
        });

        // Write concurrently (should not deadlock)
        client.write(b"ping".to_vec()).await.unwrap();
        let resp = client.read().await.unwrap();
        assert_eq!(&resp, b"pong");

        client.close().await.unwrap();
        reader_handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_tcp_stats() {
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListenerTransport::bind(bind).await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let client = TcpTransmission::connect(listen_addr).await.unwrap();
        let server = listener.accept().await.unwrap();

        client.write(b"data".to_vec()).await.unwrap();
        server.read().await.unwrap();

        let stats = client.statistics();
        assert_eq!(stats.bytes_sent, 4);
        assert_eq!(stats.packets_sent, 1);
    }

    #[tokio::test]
    async fn test_tcp_large_frame() {
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListenerTransport::bind(bind).await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let client = TcpTransmission::connect(listen_addr).await.unwrap();
        let server = listener.accept().await.unwrap();

        let large_data = vec![0xABu8; 32000];
        let data_clone = large_data.clone();

        let client_task = tokio::spawn(async move {
            client.write(large_data).await.unwrap();
        });

        let received = server.read().await.unwrap();
        assert_eq!(received.len(), 32000);
        assert_eq!(received, data_clone);

        client_task.await.unwrap();
    }
}
