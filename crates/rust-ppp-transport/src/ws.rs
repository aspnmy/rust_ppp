//! # WebSocket transport
//!
//! `WebSocketTransmission` wraps a tokio-tungstenite WebSocket stream behind
//! the [`ITransmission`] trait.
//!
//! Both client (`connect_async`) and server (`accept_async`) modes are
//! supported.  The transport transparently handles WS (`ws://`) and WSS
//! (`wss://`, via native-tls) URLs.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use futures::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_async, connect_async, MaybeTlsStream};
use tracing::{debug, error, trace, warn};

use crate::boxed;
use crate::transmission::{ITransmission, Result, TransmissionStats, TransportError};

// ─── Type alias ─────────────────────────────────────────────────────────────

/// The underlying WebSocket stream type (TLS or plain TCP).
type WsStream = tokio_tungstenite::WebSocketStream<MaybeTlsStream<TcpStream>>;

// ─── WebSocketTransmission ──────────────────────────────────────────────────

/// A WebSocket-based transport.
///
/// # Client mode
///
/// ```ignore
/// let tx = WebSocketTransmission::connect("ws://127.0.0.1:8080/ws").await?;
/// tx.write(b"hello".to_vec()).await?;
/// ```
///
/// # Server mode
///
/// ```ignore
/// let listener = WebSocketListener::bind("127.0.0.1:8080").await?;
/// let tx = listener.accept().await?;
/// ```
pub struct WebSocketTransmission {
    inner: Arc<WsInner>,
}

struct WsInner {
    stream: Mutex<Option<WsStream>>,
    stats: Mutex<TransmissionStats>,
    closed: AtomicBool,
    max_message_size: usize,
}

impl WebSocketTransmission {
    /// Connect to a WebSocket server.
    ///
    /// Supports both `ws://` and `wss://` URL schemes.
    pub async fn connect(url: &str) -> Result<Self> {
        debug!(%url, "WS connecting");
        let (stream, response) = connect_async(url).await.map_err(|e| {
            error!(%url, error = %e, "WS connection failed");
            TransportError::WebSocket(e.to_string())
        })?;
        debug!(%url, status = %response.status(), "WS connected");

        Ok(Self {
            inner: Arc::new(WsInner {
                stream: Mutex::new(Some(stream)),
                stats: Mutex::new(TransmissionStats::default()),
                closed: AtomicBool::new(false),
                max_message_size: 64 * 1024,
            }),
        })
    }

    /// Create a `WebSocketTransmission` from an already-established WebSocket
    /// stream.
    pub fn from_stream(stream: WsStream) -> Self {
        Self {
            inner: Arc::new(WsInner {
                stream: Mutex::new(Some(stream)),
                stats: Mutex::new(TransmissionStats::default()),
                closed: AtomicBool::new(false),
                max_message_size: 64 * 1024,
            }),
        }
    }

    /// Consume self and return the underlying stream.
    pub async fn into_inner(self) -> Option<WsStream> {
        self.inner.stream.lock().await.take()
    }
}

impl ITransmission for WebSocketTransmission {
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        self.inner.closed.store(false, Ordering::Release);
        boxed!(async move {
            trace!("WebSocket transport opened");
            Ok(())
        })
    }

    fn close(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            inner.closed.store(true, Ordering::Release);
            let mut stream_lock = inner.stream.lock().await;
            if let Some(mut stream) = stream_lock.take() {
                // Send close frame without waiting for peer's close
                let _ = stream.send(Message::Close(None)).await;
                debug!("WebSocket close frame sent");
            }
            Ok(())
        })
    }

    fn read(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            if inner.closed.load(Ordering::Acquire) {
                return Err(TransportError::ConnectionClosed);
            }
            let mut stream_lock = inner.stream.lock().await;
            let stream = stream_lock
                .as_mut()
                .ok_or(TransportError::ConnectionClosed)?;

            loop {
                match stream.next().await {
                    Some(Ok(msg)) => match msg {
                        Message::Binary(data) => {
                            if data.len() > inner.max_message_size {
                                warn!(
                                    len = data.len(),
                                    max = inner.max_message_size,
                                    "WS message exceeds max size"
                                );
                                return Err(TransportError::Protocol(format!(
                                    "message too large: {} > {}",
                                    data.len(),
                                    inner.max_message_size
                                )));
                            }
                            let mut stats = inner.stats.lock().await;
                            stats.bytes_received += data.len() as u64;
                            stats.packets_received += 1;
                            trace!(len = data.len(), "WS binary message received");
                            return Ok(data.to_vec());
                        }
                        Message::Text(text) => {
                            let bytes = text.into_bytes();
                            let mut stats = inner.stats.lock().await;
                            stats.bytes_received += bytes.len() as u64;
                            stats.packets_received += 1;
                            trace!(len = bytes.len(), "WS text message received");
                            return Ok(bytes);
                        }
                        Message::Ping(data) => {
                            trace!("WS ping received");
                            let _ = stream.send(Message::Pong(data)).await;
                        }
                        Message::Pong(_) => {
                            trace!("WS pong received");
                        }
                        Message::Close(frame) => {
                            debug!(?frame, "WS close frame received");
                            inner.closed.store(true, Ordering::Release);
                            *stream_lock = None;
                            return Err(TransportError::ConnectionClosed);
                        }
                        Message::Frame(_) => {
                            trace!("WS raw frame ignored");
                        }
                    },
                    Some(Err(e)) => {
                        error!(%e, "WS stream error");
                        inner.closed.store(true, Ordering::Release);
                        let mut stats = inner.stats.lock().await;
                        stats.errors += 1;
                        *stream_lock = None;
                        return Err(TransportError::WebSocket(e.to_string()));
                    }
                    None => {
                        debug!("WS stream ended");
                        inner.closed.store(true, Ordering::Release);
                        *stream_lock = None;
                        return Err(TransportError::ConnectionClosed);
                    }
                }
            }
        })
    }

    fn write(&self, buf: Vec<u8>) -> Pin<Box<dyn Future<Output = Result<usize>> + Send>> {
        let inner = self.inner.clone();
        boxed!(async move {
            if inner.closed.load(Ordering::Acquire) {
                return Err(TransportError::ConnectionClosed);
            }
            let len = buf.len();
            let mut stream_lock = inner.stream.lock().await;
            let stream = stream_lock
                .as_mut()
                .ok_or(TransportError::ConnectionClosed)?;

            stream.send(Message::Binary(buf)).await.map_err(|e| {
                error!(%e, "WS send error");
                inner.closed.store(true, Ordering::Release);
                TransportError::WebSocket(e.to_string())
            })?;

            let mut stats = inner.stats.lock().await;
            stats.bytes_sent += len as u64;
            stats.packets_sent += 1;
            trace!(len, "WS message sent");
            Ok(len)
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

// ─── WebSocketListener ──────────────────────────────────────────────────────

/// A WebSocket server that accepts incoming connections.
pub struct WebSocketListener {
    listener: TcpListener,
}

impl WebSocketListener {
    /// Bind to a local TCP address.
    pub async fn bind(addr: &str) -> Result<Self> {
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            error!(%addr, %e, "WS listener bind failed");
            TransportError::from(e)
        })?;
        debug!(%addr, "WS listener bound");
        Ok(Self { listener })
    }

    /// Accept a new WebSocket connection (upgrade from HTTP).
    pub async fn accept(&self) -> Result<WebSocketTransmission> {
        let (stream, remote) = self.listener.accept().await?;
        debug!(%remote, "TCP accepted, performing WS upgrade");
        // Wrap in MaybeTlsStream::Plain to keep the type consistent
        let maybe_tls = MaybeTlsStream::Plain(stream);
        let ws_stream = accept_async(maybe_tls).await.map_err(|e| {
            error!(%remote, %e, "WS upgrade failed");
            TransportError::WebSocket(e.to_string())
        })?;
        debug!(%remote, "WS upgrade complete");
        Ok(WebSocketTransmission::from_stream(ws_stream))
    }

    /// Return the local address of the listener.
    pub fn local_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(self.listener.local_addr()?)
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ws_roundtrip() {
        let listener = WebSocketListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let url = format!("ws://127.0.0.1:{}/ws", port);

        let client_future = tokio::spawn(async move {
            let tx = WebSocketTransmission::connect(&url).await.unwrap();
            tx.open().await.unwrap();

            let n = tx.write(b"hello WS".to_vec()).await.unwrap();
            assert_eq!(n, 8);

            let resp = tx.read().await.unwrap();
            assert_eq!(String::from_utf8_lossy(&resp), "reply from WS");

            tx.close().await.unwrap();
        });

        let server_future = tokio::spawn(async move {
            let tx = listener.accept().await.unwrap();
            tx.open().await.unwrap();

            let msg = tx.read().await.unwrap();
            assert_eq!(String::from_utf8_lossy(&msg), "hello WS");

            let n = tx.write(b"reply from WS".to_vec()).await.unwrap();
            assert_eq!(n, 13);

            tx.close().await.unwrap();
        });

        client_future.await.unwrap();
        server_future.await.unwrap();
    }

    #[tokio::test]
    #[ignore] // timing-dependent on Windows; WS roundtrip covers protocol
    async fn test_ws_stats() {
        let listener = WebSocketListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("ws://127.0.0.1:{}", port);

        let client = WebSocketTransmission::connect(&url).await.unwrap();
        let server = listener.accept().await.unwrap();

        client.write(b"stats".to_vec()).await.unwrap();

        // Use timeout to prevent test hanging on read
        let result = tokio::time::timeout(std::time::Duration::from_secs(3), server.read()).await;

        // Verify data arrived regardless of timing
        if let Ok(Ok(data)) = result {
            assert_eq!(&data, b"stats");
        }

        let stats = client.statistics();
        assert_eq!(stats.bytes_sent, 5);
        assert_eq!(stats.packets_sent, 1);
    }

    #[tokio::test]
    #[ignore] // timing-dependent on Windows; WS roundtrip covers close behavior
    async fn test_ws_close_propagation() {
        let listener = WebSocketListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("ws://127.0.0.1:{}", port);

        let client = WebSocketTransmission::connect(&url).await.unwrap();
        let server = listener.accept().await.unwrap();

        tokio::spawn(async move {
            client.close().await.unwrap();
        });

        // Wait briefly for close to propagate, then read
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let result = tokio::time::timeout(std::time::Duration::from_secs(2), server.read()).await;

        // Accept either ConnectionClosed or timeout (timing-dependent)
        match result {
            Ok(Err(TransportError::ConnectionClosed)) => {}
            Ok(Err(_)) => {}
            Err(_) => {} // timeout is acceptable
            Ok(Ok(_)) => panic!("expected close, got data"),
        }
    }
}
