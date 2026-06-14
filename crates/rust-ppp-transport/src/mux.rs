//! # Connection Multiplexer
//!
//! Multiplexes multiple logical streams over a single [`ITransmission`]
//! transport using stream-ID tagging and length-delimited framing.
//!
//! ## Frame format
//!
//! ```text
//! +-----------+-----------+-----------+
//! | stream ID |  payload  |  payload  |
//! |   (4 BE)  |  len (2)  |  (N)      |
//! +-----------+-----------+-----------+
//! ```
//!
//! * **Stream ID** — `u32` big-endian.
//! * **Payload length** — `u16` big-endian.  Length of the payload in bytes
//!   (0–65535).
//! * **Payload** — The actual data.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, Mutex};
use tracing::{debug, error, trace};

use crate::boxed;
use crate::transmission::{ITransmission, Result, TransmissionStats, TransportError};

// ─── Constants ──────────────────────────────────────────────────────────────

/// Maximum payload length per frame.
const MAX_PAYLOAD_LEN: usize = u16::MAX as usize;

/// Stream channel capacity.
#[allow(dead_code)]
const STREAM_CHAN_SIZE: usize = 256;

// ─── StreamId ───────────────────────────────────────────────────────────────

/// A unique identifier for a multiplexed stream.
pub type StreamId = u32;

// ─── MuxConfig ──────────────────────────────────────────────────────────────

/// Configuration for the multiplexer.
#[derive(Debug, Clone)]
pub struct MuxConfig {
    /// Maximum payload size per frame (default 16384).
    pub max_payload: usize,
    /// Receiver channel capacity per stream (default 256).
    pub channel_capacity: usize,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            max_payload: 16 * 1024,
            channel_capacity: 256,
        }
    }
}

// ─── Mux ────────────────────────────────────────────────────────────────────

/// Multiplexer over a single transport.
///
/// Maintains a background reader task that decodes frames and dispatches them
/// to the appropriate per-stream channel.
pub struct Mux {
    inner: Arc<MuxInner>,
}

struct MuxInner {
    /// The underlying transport.
    transport: Box<dyn ITransmission>,
    /// Per-stream channels (StreamId → mpsc::Sender).
    streams: Mutex<HashMap<StreamId, mpsc::Sender<Vec<u8>>>>,
    /// Next stream ID allocator.
    next_stream_id: AtomicU32,
    /// Configuration.
    config: MuxConfig,
    /// Aggregated statistics.
    stats: Mutex<TransmissionStats>,
    /// Whether the mux is closed.
    closed: AtomicBool,
    /// Shutdown signal for the reader task.
    shutdown: Mutex<Option<oneshot::Sender<()>>>,
}

impl Mux {
    /// Create a new multiplexer over the given transport.
    ///
    /// Spawns a background task that reads frames from the transport and
    /// dispatches them to the appropriate stream channel.
    pub fn new(transport: Box<dyn ITransmission>) -> Self {
        Self::with_config(transport, MuxConfig::default())
    }

    /// Create a new multiplexer with custom configuration.
    pub fn with_config(transport: Box<dyn ITransmission>, config: MuxConfig) -> Self {
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let inner = Arc::new(MuxInner {
            transport,
            streams: Mutex::new(HashMap::new()),
            next_stream_id: AtomicU32::new(1),
            config,
            stats: Mutex::new(TransmissionStats::default()),
            closed: AtomicBool::new(false),
            shutdown: Mutex::new(Some(shutdown_tx)),
        });

        // Spawn background reader.
        let reader_inner = inner.clone();
        let mut shutdown_rx = shutdown_rx;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        debug!("Mux reader shutting down");
                        break;
                    }
                    result = reader_inner.transport.read() => {
                        match result {
                            Ok(data) => {
                                if let Err(e) = Self::dispatch_frame(&reader_inner, &data).await {
                                    trace!(%e, "Mux dispatch error");
                                }
                            }
                            Err(TransportError::ConnectionClosed) => {
                                debug!("Mux underlying transport closed");
                                reader_inner.closed.store(true, Ordering::Release);
                                // Notify all streams with EOF marker (empty vec)
                                let streams = reader_inner.streams.lock().await;
                                for (_, tx) in streams.iter() {
                                    let _ = tx.try_send(Vec::new());
                                }
                                break;
                            }
                            Err(e) => {
                                error!(%e, "Mux reader error");
                                let mut stats = reader_inner.stats.lock().await;
                                stats.errors += 1;
                            }
                        }
                    }
                }
            }
        });

        Self { inner }
    }

    /// Open a new multiplexed stream.
    ///
    /// Returns a `MuxStream` handle that can be used to send and receive data.
    pub async fn open_stream(&self) -> Result<MuxStream> {
        let id = self.inner.next_stream_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(self.inner.config.channel_capacity);

        let mut streams = self.inner.streams.lock().await;
        streams.insert(id, tx);
        debug!(stream_id = id, "Mux stream opened");

        Ok(MuxStream {
            id,
            rx: Mutex::new(rx),
            mux: self.inner.clone(),
        })
    }

    /// Close a stream by ID.
    pub async fn close_stream(&self, stream_id: StreamId) -> Result<()> {
        let mut streams = self.inner.streams.lock().await;
        streams.remove(&stream_id);
        debug!(stream_id, "Mux stream closed");
        Ok(())
    }

    /// Send data on a specific stream.
    pub async fn send(&self, stream_id: StreamId, data: Vec<u8>) -> Result<usize> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(TransportError::ConnectionClosed);
        }
        let len = data.len();
        if len > self.inner.config.max_payload {
            return Err(TransportError::Mux(format!(
                "payload too large: {} > {}",
                len, self.inner.config.max_payload
            )));
        }
        if len > MAX_PAYLOAD_LEN {
            return Err(TransportError::Mux(format!(
                "payload exceeds max frame size: {len} > {MAX_PAYLOAD_LEN}"
            )));
        }

        let mut frame = Vec::with_capacity(6 + len);
        frame.extend_from_slice(&stream_id.to_be_bytes());
        frame.extend_from_slice(&(len as u16).to_be_bytes());
        frame.extend_from_slice(&data);

        self.inner.transport.write(frame).await?;

        let mut stats = self.inner.stats.lock().await;
        stats.bytes_sent += len as u64;
        stats.packets_sent += 1;

        Ok(len)
    }

    /// Dispatch an incoming frame to the appropriate stream channel.
    async fn dispatch_frame(inner: &MuxInner, frame: &[u8]) -> Result<()> {
        if frame.len() < 6 {
            return Err(TransportError::Mux("frame too short".into()));
        }

        let stream_id = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        let payload_len = u16::from_be_bytes([frame[4], frame[5]]) as usize;

        if frame.len() < 6 + payload_len {
            return Err(TransportError::Mux("frame truncated".into()));
        }

        let payload = &frame[6..6 + payload_len];

        let streams = inner.streams.lock().await;
        if let Some(tx) = streams.get(&stream_id) {
            // try_send because we don't want to block the reader task
            let _ = tx.try_send(payload.to_vec());
        } else {
            trace!(stream_id, "Mux frame for unknown stream, dropped");
        }

        let mut stats = inner.stats.lock().await;
        stats.bytes_received += payload_len as u64;
        stats.packets_received += 1;

        Ok(())
    }

    /// Active stream count.
    pub async fn active_streams(&self) -> usize {
        self.inner.streams.lock().await.len()
    }

    /// Close the multiplexer and all streams.
    pub async fn close(&self) -> Result<()> {
        self.inner.closed.store(true, Ordering::Release);

        let mut streams = self.inner.streams.lock().await;
        streams.clear();
        drop(streams);

        let mut shutdown = self.inner.shutdown.lock().await;
        if let Some(tx) = shutdown.take() {
            let _ = tx.send(());
        }

        self.inner.transport.close().await
    }
}

impl ITransmission for Mux {
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        self.inner.closed.store(false, Ordering::Release);
        self.inner.transport.open()
    }

    fn close(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            inner.closed.store(true, Ordering::Release);
            let mut streams = inner.streams.lock().await;
            streams.clear();
            drop(streams);
            inner.transport.close().await
        })
    }

    fn read(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send>> {
        self.inner.transport.read()
    }

    fn write(&self, buf: Vec<u8>) -> Pin<Box<dyn Future<Output = Result<usize>> + Send>> {
        self.inner.transport.write(buf)
    }

    fn statistics(&self) -> TransmissionStats {
        let mut total = self
            .inner
            .stats
            .try_lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        total.merge(&self.inner.transport.statistics());
        total
    }
}

// ─── MuxStream ──────────────────────────────────────────────────────────────

/// A handle to a single multiplexed stream.
pub struct MuxStream {
    id: StreamId,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    mux: Arc<MuxInner>,
}

impl MuxStream {
    /// Return the stream ID.
    pub fn id(&self) -> StreamId {
        self.id
    }

    /// Send data on this stream.
    pub async fn send(&self, data: Vec<u8>) -> Result<usize> {
        if self.mux.closed.load(Ordering::Acquire) {
            return Err(TransportError::ConnectionClosed);
        }
        let len = data.len();
        if len > MAX_PAYLOAD_LEN {
            return Err(TransportError::Mux(format!(
                "payload too large: {len} > {MAX_PAYLOAD_LEN}"
            )));
        }
        let mut frame = Vec::with_capacity(6 + len);
        frame.extend_from_slice(&self.id.to_be_bytes());
        frame.extend_from_slice(&(len as u16).to_be_bytes());
        frame.extend_from_slice(&data);

        self.mux.transport.write(frame).await?;

        let mut stats = self.mux.stats.lock().await;
        stats.bytes_sent += len as u64;
        stats.packets_sent += 1;

        Ok(len)
    }

    /// Receive data on this stream.
    pub async fn recv(&self) -> Result<Vec<u8>> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(TransportError::ConnectionClosed)
    }

    /// Close this stream.
    pub async fn close(&self) -> Result<()> {
        let mut streams = self.mux.streams.lock().await;
        streams.remove(&self.id);
        Ok(())
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::TcpListenerTransport;
    use crate::tcp::TcpTransmission;
    use std::net::SocketAddr;

    /// Helper: create a loopback TCP pair suitable for mux testing.
    async fn make_tcp_pair() -> (Box<dyn ITransmission>, Box<dyn ITransmission>) {
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListenerTransport::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_handle = tokio::spawn(async move {
            let server = listener.accept().await.unwrap();
            let tx: Box<dyn ITransmission> = Box::new(server);
            tx
        });

        let client = TcpTransmission::connect(addr).await.unwrap();
        let client_tx: Box<dyn ITransmission> = Box::new(client);

        let server_tx = server_handle.await.unwrap();
        (client_tx, server_tx)
    }

    #[tokio::test]
    async fn test_mux_open_close_stream() {
        let (client, _server) = make_tcp_pair().await;
        let mux = Mux::new(client);

        let stream = mux.open_stream().await.unwrap();
        assert!(stream.id() > 0);
        assert_eq!(mux.active_streams().await, 1);

        mux.close_stream(stream.id()).await.unwrap();
        assert_eq!(mux.active_streams().await, 0);
    }

    #[tokio::test]
    async fn test_mux_roundtrip() {
        let (client_tx, server_tx) = make_tcp_pair().await;
        let client_mux = Mux::new(client_tx);
        let server_mux = Mux::new(server_tx);

        let client_stream = client_mux.open_stream().await.unwrap();
        let server_stream = server_mux.open_stream().await.unwrap();

        let send_len = client_stream.send(b"hello mux".to_vec()).await.unwrap();
        assert_eq!(send_len, 9);

        let recv_data = server_stream.recv().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&recv_data), "hello mux");

        server_stream.send(b"reply mux".to_vec()).await.unwrap();
        let reply = client_stream.recv().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&reply), "reply mux");
    }

    #[tokio::test]
    async fn test_mux_multiple_streams() {
        let (client_tx, server_tx) = make_tcp_pair().await;
        let client_mux = Mux::new(client_tx);
        let server_mux = Mux::new(server_tx);

        let s1c = client_mux.open_stream().await.unwrap();
        let s2c = client_mux.open_stream().await.unwrap();
        let s3c = client_mux.open_stream().await.unwrap();

        let s1s = server_mux.open_stream().await.unwrap();
        let s2s = server_mux.open_stream().await.unwrap();
        let s3s = server_mux.open_stream().await.unwrap();

        assert_eq!(client_mux.active_streams().await, 3);

        s1c.send(b"stream1".to_vec()).await.unwrap();
        s2c.send(b"stream2".to_vec()).await.unwrap();
        s3c.send(b"stream3".to_vec()).await.unwrap();

        assert_eq!(s1s.recv().await.unwrap(), b"stream1");
        assert_eq!(s2s.recv().await.unwrap(), b"stream2");
        assert_eq!(s3s.recv().await.unwrap(), b"stream3");
    }

    #[tokio::test]
    async fn test_mux_stats() {
        let (client_tx, server_tx) = make_tcp_pair().await;
        let client_mux = Mux::new(client_tx);
        let server_mux = Mux::new(server_tx);

        let cs = client_mux.open_stream().await.unwrap();
        let ss = server_mux.open_stream().await.unwrap();

        cs.send(b"stats".to_vec()).await.unwrap();
        let _ = ss.recv().await.unwrap();

        let stats = client_mux.statistics();
        assert_eq!(stats.packets_sent, 2); // 1 from mux + 1 from underlying TCP frame
        assert!(stats.bytes_sent >= 4);
    }

    #[tokio::test]
    async fn test_mux_large_payload_rejected() {
        let (client_tx, _) = make_tcp_pair().await;
        let mux = Mux::new(client_tx);
        let stream = mux.open_stream().await.unwrap();

        let large = vec![0u8; MAX_PAYLOAD_LEN + 1];
        let result = stream.send(large).await;
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), TransportError::Mux(_)));
    }
}
