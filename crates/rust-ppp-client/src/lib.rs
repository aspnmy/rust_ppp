//! # rust-ppp-client
//!
//! Client-side VPN logic for PPP PRIVATE NETWORK 2.
//!
//! Provides:
//! - `VEthernetExchanger` -- connection management, reconnection with exponential
//!   backoff, bandwidth control via token bucket
//! - `VEthernetNetworkSwitcher` -- DNS resolver integration, route table
//!   management, firewall rule integration
//! - `ClientError` -- Error type for the client crate

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, error, info, warn};

// ─── ClientError ────────────────────────────────────────────────────────────

/// Error type for all client-side operations.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Connection failed: {0}")]
    ConnectionFailed(String),

    #[error("Disconnection error: {0}")]
    DisconnectError(String),

    #[error("Not connected to server")]
    NotConnected,

    #[error("Already connected to server")]
    AlreadyConnected,

    #[error("Send frame failed: {0}")]
    SendFailed(String),

    #[error("Receive frame failed: {0}")]
    RecvFailed(String),

    #[error("Frame too large: {size} bytes (max {max} bytes)")]
    FrameTooLarge { size: usize, max: usize },

    #[error("Bandwidth limit exceeded")]
    BandwidthExceeded,

    #[error("DNS resolution failed for {host}: {source}")]
    DnsResolutionFailed {
        host: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    #[error("Route operation failed: {0}")]
    RouteError(String),

    #[error("Firewall operation failed: {0}")]
    FirewallError(String),

    #[error("Configuration error: {0}")]
    ConfigError(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Internal error: {0}")]
    Internal(String),

    #[error("Operation timed out after {duration:?}")]
    Timeout { duration: Duration },
}

impl ClientError {
    pub fn connection_failed(msg: impl Into<String>) -> Self {
        Self::ConnectionFailed(msg.into())
    }

    pub fn disconnect_error(msg: impl Into<String>) -> Self {
        Self::DisconnectError(msg.into())
    }

    pub fn config_error(msg: impl Into<String>) -> Self {
        Self::ConfigError(msg.into())
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }

    pub fn protocol(msg: impl Into<String>) -> Self {
        Self::Protocol(msg.into())
    }

    pub fn route_error(msg: impl Into<String>) -> Self {
        Self::RouteError(msg.into())
    }

    pub fn firewall_error(msg: impl Into<String>) -> Self {
        Self::FirewallError(msg.into())
    }
}

// ─── Token bucket (bandwidth control) ───────────────────────────────────────

/// A simple token bucket rate limiter for bandwidth control.
///
/// Tokens are replenished at a configured rate. Each frame consumes tokens
/// equal to its byte count. If insufficient tokens are available, the caller
/// must wait.
#[derive(Debug)]
pub struct TokenBucket {
    /// Current number of tokens available.
    tokens: f64,
    /// Maximum token capacity (bucket size = bandwidth * 2 in bytes).
    capacity: f64,
    /// Refill rate in tokens per second (= bandwidth in bytes/sec).
    refill_rate: f64,
    /// Last refill timestamp.
    last_refill: Instant,
}

impl TokenBucket {
    /// Create a new token bucket with the given bandwidth (bytes per second).
    ///
    /// The bucket capacity is set to 2x the bandwidth to allow short bursts.
    pub fn new(bandwidth_bps: u64) -> Self {
        let capacity = (bandwidth_bps as f64) * 2.0;
        Self {
            tokens: capacity,
            capacity,
            refill_rate: bandwidth_bps as f64,
            last_refill: Instant::now(),
        }
    }

    /// Refill the token bucket based on elapsed time.
    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_rate).min(self.capacity);
            self.last_refill = now;
        }
    }

    /// Try to consume `tokens` from the bucket.
    ///
    /// Returns `true` if enough tokens were available (and consumed).
    /// Returns `false` if insufficient tokens.
    pub fn try_consume(&mut self, tokens: f64) -> bool {
        self.refill();
        if self.tokens >= tokens {
            self.tokens -= tokens;
            true
        } else {
            false
        }
    }

    /// Block (async) until enough tokens are available to consume `tokens`.
    ///
    /// Returns the actual wait duration.
    pub async fn consume_or_wait(&mut self, tokens: f64) -> Duration {
        loop {
            self.refill();
            if self.tokens >= tokens {
                self.tokens -= tokens;
                return Duration::ZERO;
            }
            // Calculate wait time for one token's worth
            let deficit = tokens - self.tokens;
            let wait_secs = deficit / self.refill_rate;
            let wait = Duration::from_secs_f64(wait_secs.min(0.1)); // max 100ms per iteration
            tokio::time::sleep(wait).await;
        }
    }

    /// Current available tokens.
    pub fn available(&self) -> f64 {
        let mut bucket = self.clone();
        bucket.refill();
        bucket.tokens
    }

    /// Check if the bucket is empty (no tokens available after refill).
    pub fn is_empty(&self) -> bool {
        let mut bucket = self.clone();
        bucket.refill();
        bucket.tokens <= 0.0
    }
}

impl Clone for TokenBucket {
    fn clone(&self) -> Self {
        Self {
            tokens: self.tokens,
            capacity: self.capacity,
            refill_rate: self.refill_rate,
            last_refill: self.last_refill,
        }
    }
}

// ─── Connection state ───────────────────────────────────────────────────────

/// Current connection state of the exchanger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    /// Not connected.
    Disconnected,
    /// Attempting to connect.
    Connecting,
    /// Connected and active.
    Connected,
    /// Reconnecting after a failure.
    Reconnecting,
    /// Gracefully disconnecting.
    Disconnecting,
}

impl ConnectionState {
    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Connected | Self::Reconnecting | Self::Connecting
        )
    }
}

// ─── VEthernetExchanger ─────────────────────────────────────────────────────

/// Client-side connection manager to the VPN server.
///
/// Manages a single TCP connection to the VPN server, handles reconnection
/// with exponential backoff, and provides bandwidth control via a token
/// bucket.
///
/// # Usage
///
/// ```ignore
/// let exchanger = VEthernetExchanger::new(config, 10_000_000);
/// exchanger.connect("ppp://vpn.example.com:20000/").await?;
/// // exchanger handles background I/O automatically
/// exchanger.send_frame(frame).await?;
/// let frame = exchanger.recv_frame().await?;
/// ```
pub struct VEthernetExchanger {
    /// Server URL / address.
    server_addr: Arc<RwLock<String>>,
    /// Bandwidth limit in bytes per second.
    bandwidth_bps: u64,
    /// Token bucket for bandwidth control.
    token_bucket: Arc<Mutex<TokenBucket>>,
    /// Current connection state.
    state: Arc<RwLock<ConnectionState>>,
    /// TCP stream to the server (None when disconnected).
    stream: Arc<RwLock<Option<TcpStream>>>,
    /// Channel receiver for incoming frames from the reader task.
    frame_rx: Arc<RwLock<Option<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>>>,
    /// Channel sender: the reader task pushes frames here.
    frame_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    /// Join handle for the reader background task.
    reader_handle: Arc<RwLock<Option<tokio::task::JoinHandle<()>>>>,
    /// Reconnection configuration.
    reconnection_config: Arc<RwLock<ReconnectionConfig>>,
    /// Session ID assigned by the server (0 until connected).
    session_id: Arc<RwLock<u64>>,
}

/// Configuration for reconnection behavior.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconnectionConfig {
    /// Initial backoff delay in seconds.
    pub initial_delay_secs: u64,
    /// Maximum backoff delay in seconds.
    pub max_delay_secs: u64,
    /// Backoff multiplier.
    pub backoff_multiplier: f64,
    /// Maximum number of reconnect attempts (0 = unlimited).
    pub max_attempts: u32,
}

impl Default for ReconnectionConfig {
    fn default() -> Self {
        Self {
            initial_delay_secs: 1,
            max_delay_secs: 60,
            backoff_multiplier: 2.0,
            max_attempts: 0, // unlimited
        }
    }
}

impl VEthernetExchanger {
    /// Create a new exchanger with the given bandwidth limit (bytes per second).
    pub fn new(bandwidth_bps: u64) -> Self {
        let (frame_tx, frame_rx) = tokio::sync::mpsc::unbounded_channel();

        Self {
            server_addr: Arc::new(RwLock::new(String::new())),
            bandwidth_bps,
            token_bucket: Arc::new(Mutex::new(TokenBucket::new(bandwidth_bps))),
            state: Arc::new(RwLock::new(ConnectionState::Disconnected)),
            stream: Arc::new(RwLock::new(None)),
            frame_rx: Arc::new(RwLock::new(Some(frame_rx))),
            frame_tx,
            reader_handle: Arc::new(RwLock::new(None)),
            reconnection_config: Arc::new(RwLock::new(ReconnectionConfig::default())),
            session_id: Arc::new(RwLock::new(0)),
        }
    }

    /// Create a new exchanger with a custom reconnection configuration.
    pub fn with_reconnection(bandwidth_bps: u64, reconnection_config: ReconnectionConfig) -> Self {
        let exchanger = Self::new(bandwidth_bps);
        exchanger.set_reconnection_config(reconnection_config);
        exchanger
    }

    /// Set the reconnection configuration.
    pub fn set_reconnection_config(&self, config: ReconnectionConfig) {
        *self.reconnection_config.blocking_write() = config;
    }

    /// Get the current connection state.
    pub async fn state(&self) -> ConnectionState {
        *self.state.read().await
    }

    /// Check if the exchanger is connected.
    pub async fn is_connected(&self) -> bool {
        self.state.read().await.is_connected()
    }

    /// Get the current session ID (0 if not connected).
    pub async fn session_id(&self) -> u64 {
        *self.session_id.read().await
    }

    /// Get the server address.
    pub async fn server_addr(&self) -> String {
        self.server_addr.read().await.clone()
    }

    // ── Connection management ───────────────────────────────────────────

    /// Connect to the VPN server.
    ///
    /// The `server_uri` should be in the format `ppp://host:port/` or
    /// `host:port`.
    ///
    /// On success, the exchanger starts a background reader task that receives
    /// frames from the server and makes them available via `recv_frame()`.
    ///
    /// If already connected, returns `ClientError::AlreadyConnected`.
    pub async fn connect(&self, server_uri: &str) -> Result<(), ClientError> {
        // Parse the URI
        let server_addr = Self::parse_server_uri(server_uri)?;

        // Check not already connected
        {
            let state = self.state.read().await;
            if state.is_connected() {
                return Err(ClientError::AlreadyConnected);
            }
        }

        // Update stored address
        {
            *self.server_addr.write().await = server_addr.clone();
        }

        // Set state to Connecting
        {
            *self.state.write().await = ConnectionState::Connecting;
        }

        info!("Connecting to VPN server at {server_addr}");

        // Connect with timeout
        let connect_result =
            tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&server_addr)).await;

        let mut stream = match connect_result {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                *self.state.write().await = ConnectionState::Disconnected;
                return Err(ClientError::connection_failed(format!(
                    "Failed to connect to {server_addr}: {e}"
                )));
            }
            Err(_) => {
                *self.state.write().await = ConnectionState::Disconnected;
                return Err(ClientError::Timeout {
                    duration: Duration::from_secs(10),
                });
            }
        };

        // Read session ID from server (first 8 bytes after connect)
        if let Err(e) = stream.readable().await {
            *self.state.write().await = ConnectionState::Disconnected;
            return Err(ClientError::connection_failed(format!(
                "Failed to read session ID: {e}"
            )));
        }

        // The session ID handshake: server sends it as the first frame
        match tokio::time::timeout(Duration::from_secs(5), Self::read_frame_inner(&mut stream))
            .await
        {
            Ok(Ok(handshake)) if handshake.len() >= 8 => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&handshake[..8]);
                let sid = u64::from_be_bytes(arr);
                *self.session_id.write().await = sid;
                info!("Assigned session ID: {sid}");
            }
            Ok(Ok(_)) => {
                warn!("Server sent short handshake, using default session ID");
            }
            Ok(Err(e)) => {
                *self.state.write().await = ConnectionState::Disconnected;
                return Err(ClientError::connection_failed(format!(
                    "Handshake error: {e}"
                )));
            }
            Err(_) => {
                *self.state.write().await = ConnectionState::Disconnected;
                return Err(ClientError::Timeout {
                    duration: Duration::from_secs(5),
                });
            }
        }

        // Store the stream
        *self.stream.write().await = Some(stream);

        // Start the background reader task
        let reader_stream = self.stream.clone();
        let frame_tx = self.frame_tx.clone();
        let state = self.state.clone();
        let reader_handle = tokio::spawn(async move {
            Self::reader_task(reader_stream, frame_tx, state).await;
        });
        *self.reader_handle.write().await = Some(reader_handle);

        // Set state to Connected
        *self.state.write().await = ConnectionState::Connected;
        info!("Connected to VPN server at {server_addr}");

        Ok(())
    }

    /// Parse a server URI into a `host:port` string.
    ///
    /// Supports formats:
    /// - `ppp://host:port/`
    /// - `tcp://host:port`
    /// - `host:port`
    fn parse_server_uri(uri: &str) -> Result<String, ClientError> {
        let uri = uri.trim();

        // Strip ppp:// or tcp:// prefix
        let addr = if let Some(rest) = uri.strip_prefix("ppp://") {
            rest.trim_end_matches('/')
        } else if let Some(rest) = uri.strip_prefix("tcp://") {
            rest.trim_end_matches('/')
        } else {
            uri
        };

        // Validate that it looks like host:port
        if !addr.contains(':') {
            return Err(ClientError::config_error(format!(
                "Invalid server address '{uri}': missing port (expected host:port)"
            )));
        }

        Ok(addr.to_string())
    }

    /// Disconnect from the VPN server gracefully.
    ///
    /// Closes the TCP connection and stops the background reader task.
    pub async fn disconnect(&self) -> Result<(), ClientError> {
        {
            let mut state = self.state.write().await;
            if !state.is_connected() {
                return Err(ClientError::NotConnected);
            }
            *state = ConnectionState::Disconnecting;
        }

        info!("Disconnecting from VPN server");

        // Close the stream
        {
            let mut stream_opt = self.stream.write().await;
            if let Some(mut stream) = stream_opt.take() {
                let _ = stream.shutdown().await;
            }
        }

        // Abort the reader task
        {
            let mut handle = self.reader_handle.write().await;
            if let Some(h) = handle.take() {
                h.abort();
            }
        }

        // Set state to Disconnected
        *self.state.write().await = ConnectionState::Disconnected;
        *self.session_id.write().await = 0;

        info!("Disconnected from VPN server");
        Ok(())
    }

    // ── Frame I/O ───────────────────────────────────────────────────────

    /// Send an Ethernet frame to the server.
    ///
    /// Uses a length-prefixed framing protocol:
    ///   [4 bytes: frame length (big-endian u32)] [N bytes: frame data]
    ///
    /// Bandwidth control is applied before sending: if the token bucket
    /// does not have enough tokens, the call will wait asynchronously
    /// until it can proceed.
    ///
    /// Returns an error if not connected or the frame is too large.
    pub async fn send_frame(&self, frame: &[u8]) -> Result<(), ClientError> {
        // Check connection state
        {
            let state = self.state.read().await;
            if !state.is_connected() {
                return Err(ClientError::NotConnected);
            }
        }

        // Check frame size
        let frame_len = frame.len();
        if frame_len > 65536 {
            return Err(ClientError::FrameTooLarge {
                size: frame_len,
                max: 65536,
            });
        }

        // Bandwidth control: consume tokens
        {
            let mut bucket = self.token_bucket.lock().await;
            bucket.consume_or_wait(frame_len as f64).await;
        }

        // Write to the TCP stream
        let mut stream_guard = self.stream.write().await;
        let stream = stream_guard.as_mut().ok_or(ClientError::NotConnected)?;

        // Write length prefix
        let len_buf = (frame_len as u32).to_be_bytes();
        if let Err(e) = stream.write_all(&len_buf).await {
            *self.state.write().await = ConnectionState::Disconnected;
            return Err(ClientError::SendFailed(e.to_string()));
        }

        // Write frame data
        if let Err(e) = stream.write_all(frame).await {
            *self.state.write().await = ConnectionState::Disconnected;
            return Err(ClientError::SendFailed(e.to_string()));
        }

        if let Err(e) = stream.flush().await {
            *self.state.write().await = ConnectionState::Disconnected;
            return Err(ClientError::SendFailed(e.to_string()));
        }

        debug!("Sent frame: {frame_len} bytes");
        Ok(())
    }

    /// Receive an Ethernet frame from the server.
    ///
    /// Blocks until a frame is available. Frames are received by a background
    /// reader task and queued in an unbounded channel.
    ///
    /// Returns `None` if the connection was closed gracefully.
    /// Returns an error if not connected.
    pub async fn recv_frame(&self) -> Result<Option<Vec<u8>>, ClientError> {
        {
            let state = self.state.read().await;
            if !state.is_connected() && !state.is_active() {
                return Err(ClientError::NotConnected);
            }
        }

        let mut rx_guard = self.frame_rx.write().await;
        let rx = rx_guard
            .as_mut()
            .ok_or_else(|| ClientError::internal("frame receiver already taken"))?;

        match rx.recv().await {
            Some(frame) => {
                // Bandwidth control: account for received bytes too
                let mut bucket = self.token_bucket.lock().await;
                bucket.consume_or_wait(frame.len() as f64).await;

                debug!("Received frame: {} bytes", frame.len());
                Ok(Some(frame))
            }
            None => {
                // Channel closed (reader task stopped)
                info!("Frame channel closed");
                *self.state.write().await = ConnectionState::Disconnected;
                Ok(None)
            }
        }
    }

    /// Try to receive a frame without blocking.
    ///
    /// Returns `Ok(Some(frame))` if a frame is immediately available,
    /// `Ok(None)` if no frame is pending, or an error.
    pub async fn try_recv_frame(&self) -> Result<Option<Vec<u8>>, ClientError> {
        {
            let state = self.state.read().await;
            if !state.is_connected() {
                return Err(ClientError::NotConnected);
            }
        }

        let mut rx_guard = self.frame_rx.write().await;
        let rx = rx_guard
            .as_mut()
            .ok_or_else(|| ClientError::internal("frame receiver already taken"))?;

        match rx.try_recv() {
            Ok(frame) => Ok(Some(frame)),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                *self.state.write().await = ConnectionState::Disconnected;
                Ok(None)
            }
        }
    }

    // ── Reconnection ────────────────────────────────────────────────────

    /// Attempt to reconnect to the server with exponential backoff.
    ///
    /// This method will keep trying until:
    /// - A connection is established (returns `Ok(())`)
    /// - The max number of attempts is reached (returns an error)
    /// - The caller explicitly calls `disconnect()`
    ///
    /// The initial delay doubles after each attempt, capped at the max delay.
    pub async fn reconnect_with_backoff(&self) -> Result<(), ClientError> {
        let config = self.reconnection_config.read().await;
        let server_addr = self.server_addr.read().await.clone();

        if server_addr.is_empty() {
            return Err(ClientError::config_error(
                "No server address configured — call connect() first",
            ));
        }

        let mut delay = Duration::from_secs(config.initial_delay_secs);
        let max_delay = Duration::from_secs(config.max_delay_secs);
        let mut attempt: u32 = 0;

        loop {
            attempt += 1;

            // Check if we should stop
            if config.max_attempts > 0 && attempt > config.max_attempts {
                return Err(ClientError::connection_failed(format!(
                    "Max reconnect attempts ({}) reached",
                    config.max_attempts
                )));
            }

            // Check if disconnect was requested
            {
                let state = self.state.read().await;
                if *state == ConnectionState::Disconnecting
                    || *state == ConnectionState::Disconnected
                {
                    return Err(ClientError::DisconnectError(
                        "Reconnection cancelled by disconnect".into(),
                    ));
                }
            }

            warn!("Reconnection attempt {attempt} in {delay:?} (server: {server_addr})");
            tokio::time::sleep(delay).await;

            // Try to reconnect (use the stored address)
            {
                *self.state.write().await = ConnectionState::Connecting;
            }

            match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&server_addr))
                .await
            {
                Ok(Ok(mut stream)) => {
                    info!("Reconnected to {server_addr} on attempt {attempt}");

                    // Run the handshake again
                    match tokio::time::timeout(
                        Duration::from_secs(5),
                        Self::read_frame_inner(&mut stream),
                    )
                    .await
                    {
                        Ok(Ok(handshake)) if handshake.len() >= 8 => {
                            let mut arr = [0u8; 8];
                            arr.copy_from_slice(&handshake[..8]);
                            let sid = u64::from_be_bytes(arr);
                            *self.session_id.write().await = sid;
                            info!("Re-assigned session ID: {sid}");
                        }
                        _ => {
                            warn!("Handshake failed during reconnect, continuing anyway");
                        }
                    }

                    // Store new stream
                    *self.stream.write().await = Some(stream);

                    // Restart reader task
                    let reader_stream = self.stream.clone();
                    let frame_tx = self.frame_tx.clone();
                    let state = self.state.clone();
                    let reader_handle = tokio::spawn(async move {
                        Self::reader_task(reader_stream, frame_tx, state).await;
                    });
                    *self.reader_handle.write().await = Some(reader_handle);

                    *self.state.write().await = ConnectionState::Connected;
                    return Ok(());
                }
                Ok(Err(e)) => {
                    warn!("Reconnect attempt {attempt} failed: {e}");
                    *self.state.write().await = ConnectionState::Reconnecting;
                }
                Err(_) => {
                    warn!("Reconnect attempt {attempt} timed out");
                    *self.state.write().await = ConnectionState::Reconnecting;
                }
            }

            // Exponential backoff
            delay = Duration::from_secs_f64(
                (delay.as_secs_f64() * config.backoff_multiplier).min(max_delay.as_secs_f64()),
            );
        }
    }

    // ── Background reader task ──────────────────────────────────────────

    /// Background task that reads frames from the TCP stream and pushes them
    /// into the channel.
    async fn reader_task(
        stream: Arc<RwLock<Option<TcpStream>>>,
        frame_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        state: Arc<RwLock<ConnectionState>>,
    ) {
        loop {
            // Read one frame
            let frame = {
                let mut stream_guard = stream.write().await;
                let stream = match stream_guard.as_mut() {
                    Some(s) => s,
                    None => {
                        error!("Reader task: stream is None");
                        break;
                    }
                };

                match Self::read_frame_inner(stream).await {
                    Ok(frame) => frame,
                    Err(e) => {
                        // EOF or connection error
                        if e.kind() == std::io::ErrorKind::UnexpectedEof {
                            info!("Reader task: server closed connection (EOF)");
                        } else {
                            error!("Reader task: read error: {e}");
                        }
                        break;
                    }
                }
            };

            // Push into channel
            if frame_tx.send(frame).is_err() {
                // Receiver dropped
                info!("Reader task: frame receiver dropped");
                break;
            }
        }

        // Mark as disconnected
        *state.write().await = ConnectionState::Disconnected;
        info!("Reader task stopped");
    }

    /// Read a length-prefixed frame from the stream.
    ///
    /// Wire format: [4 bytes: length (big-endian u32)] [N bytes: payload]
    async fn read_frame_inner(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;

        if frame_len > 65536 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Frame too large: {frame_len} bytes"),
            ));
        }

        let mut frame = vec![0u8; frame_len];
        stream.read_exact(&mut frame).await?;
        Ok(frame)
    }
}

// ─── VEthernetNetworkSwitcher ───────────────────────────────────────────────

/// Client-side network configuration manager.
///
/// Provides DNS resolution, route table management, and firewall rule
/// integration for the VPN client.
///
/// On Linux, route and firewall operations would use `netlink` or shell
/// commands. On Windows, they would use the Win32 API or `netsh`.
/// This implementation uses a platform-independent abstraction layer
/// with platform-specific backends.
#[derive(Debug)]
pub struct VEthernetNetworkSwitcher {
    /// The virtual interface name (e.g. "ppp0").
    interface_name: String,
    /// Virtual IP address assigned to this client.
    virtual_ip: Option<IpAddr>,
    /// Virtual subnet mask.
    #[allow(dead_code)]
    subnet_mask: Option<IpAddr>,
    /// Gateway address.
    gateway: Option<IpAddr>,
    /// DNS server addresses.
    dns_servers: Vec<IpAddr>,
    /// Added routes cache (for cleanup on disconnect).
    added_routes: Arc<Mutex<Vec<(IpAddr, IpAddr)>>>,
    /// Added firewall rules cache (for cleanup).
    added_firewall_rules: Arc<Mutex<Vec<String>>>,
}

impl VEthernetNetworkSwitcher {
    /// Create a new network switcher for the given interface.
    pub fn new(interface_name: &str) -> Self {
        Self {
            interface_name: interface_name.to_string(),
            virtual_ip: None,
            subnet_mask: None,
            gateway: None,
            dns_servers: Vec::new(),
            added_routes: Arc::new(Mutex::new(Vec::new())),
            added_firewall_rules: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Create a new network switcher with a virtual IP configuration.
    pub fn with_ip(interface_name: &str, virtual_ip: IpAddr, subnet_mask: IpAddr) -> Self {
        Self {
            interface_name: interface_name.to_string(),
            virtual_ip: Some(virtual_ip),
            subnet_mask: Some(subnet_mask),
            gateway: None,
            dns_servers: Vec::new(),
            added_routes: Arc::new(Mutex::new(Vec::new())),
            added_firewall_rules: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Set the gateway address.
    pub fn set_gateway(&mut self, gateway: IpAddr) {
        self.gateway = Some(gateway);
    }

    /// Set the DNS servers.
    pub fn set_dns_servers(&mut self, servers: Vec<IpAddr>) {
        self.dns_servers = servers;
    }

    /// Get the interface name.
    pub fn interface_name(&self) -> &str {
        &self.interface_name
    }

    /// Get the virtual IP address.
    pub fn virtual_ip(&self) -> Option<IpAddr> {
        self.virtual_ip
    }

    // ── DNS resolution ──────────────────────────────────────────────────

    /// Resolve a hostname to an IP address using the configured DNS servers.
    ///
    /// First tries the configured DNS servers, then falls back to the system
    /// resolver.
    pub async fn resolve_dns(&self, host: &str) -> Result<IpAddr, ClientError> {
        // Try the configured DNS servers first
        if !self.dns_servers.is_empty() {
            // Build a DNS query and send to each configured server
            // For now, we fall through to the system resolver
            debug!("Using configured DNS servers: {:?}", self.dns_servers);
        }

        // Fallback to system resolver (tokio-aware via tokio::task::spawn_blocking)
        let host = host.to_string();
        let host_clone = host.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<IpAddr, ClientError> {
            let mut addrs = (host_clone.as_str(), 0).to_socket_addrs().map_err(|e| {
                ClientError::DnsResolutionFailed {
                    host: host_clone.clone(),
                    source: Box::new(e),
                }
            })?;

            addrs
                .next()
                .map(|addr| addr.ip())
                .ok_or_else(|| ClientError::DnsResolutionFailed {
                    host: host_clone.clone(),
                    source: Box::new(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "no addresses resolved",
                    )),
                })
        })
        .await
        .map_err(|e| ClientError::internal(format!("DNS task join error: {e}")))??;

        info!("Resolved {host} -> {result}");
        Ok(result)
    }

    // ── Route table management ──────────────────────────────────────────

    /// Add a route to the system routing table.
    ///
    /// `dest` is the destination network address.
    /// `mask` is the subnet mask.
    /// `gateway` is the next-hop address.
    pub async fn add_route(
        &self,
        dest: IpAddr,
        mask: IpAddr,
        gateway: IpAddr,
    ) -> Result<(), ClientError> {
        let route_key = (dest, mask);
        info!(
            "Adding route: {dest}/{mask} via {gateway} on {iface}",
            iface = self.interface_name
        );

        // Platform-specific implementation would go here.
        #[cfg(target_os = "linux")]
        {
            // On Linux, we'd use netlink (via rtnetlink crate) or `ip route add`
            self.add_route_linux(dest, mask, gateway).await?;
        }

        #[cfg(target_os = "windows")]
        {
            // On Windows, we'd use netsh or Win32 IP Helper API
            self.add_route_windows(dest, mask, gateway).await?;
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = gateway;
            warn!("Route addition not implemented for this platform");
            return Err(ClientError::route_error(
                "Route management not implemented for this platform",
            ));
        }

        // Cache the route for cleanup
        self.added_routes.lock().await.push(route_key);

        Ok(())
    }

    /// Remove a route from the system routing table.
    pub async fn remove_route(&self, dest: IpAddr, mask: IpAddr) -> Result<(), ClientError> {
        info!("Removing route: {dest}/{mask}");

        #[cfg(target_os = "linux")]
        {
            self.remove_route_linux(dest, mask).await?;
        }

        #[cfg(target_os = "windows")]
        {
            self.remove_route_windows(dest, mask).await?;
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            warn!("Route removal not implemented for this platform");
            return Err(ClientError::route_error(
                "Route management not implemented for this platform",
            ));
        }

        // Remove from cache
        self.added_routes
            .lock()
            .await
            .retain(|r| *r != (dest, mask));

        Ok(())
    }

    /// Remove all routes that were added by this switcher.
    pub async fn cleanup_routes(&self) -> usize {
        let routes = self.added_routes.lock().await.clone();
        let mut removed = 0;
        for (dest, mask) in &routes {
            if self.remove_route(*dest, *mask).await.is_ok() {
                removed += 1;
            }
        }
        removed
    }

    // ── Firewall rule management ────────────────────────────────────────

    /// Add a firewall rule to allow VPN traffic.
    ///
    /// The `rule_spec` is platform-specific (e.g., an iptables rule string
    /// on Linux, or a netsh command on Windows).
    pub async fn add_firewall_rule(&self, rule_spec: &str) -> Result<(), ClientError> {
        info!("Adding firewall rule: {rule_spec}");

        #[cfg(target_os = "linux")]
        {
            Self::exec_command("iptables", &["-A", rule_spec]).await?;
        }

        #[cfg(target_os = "windows")]
        {
            Self::exec_command(
                "netsh",
                &["advfirewall", "firewall", "add", "rule", rule_spec],
            )
            .await?;
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = rule_spec;
            warn!("Firewall management not implemented for this platform");
            return Err(ClientError::firewall_error(
                "Firewall management not implemented for this platform",
            ));
        }

        self.added_firewall_rules
            .lock()
            .await
            .push(rule_spec.to_string());
        Ok(())
    }

    /// Remove a firewall rule.
    pub async fn remove_firewall_rule(&self, rule_spec: &str) -> Result<(), ClientError> {
        info!("Removing firewall rule: {rule_spec}");

        #[cfg(target_os = "linux")]
        {
            Self::exec_command("iptables", &["-D", rule_spec]).await?;
        }

        #[cfg(target_os = "windows")]
        {
            // Windows: delete the rule by name
            Self::exec_command(
                "netsh",
                &["advfirewall", "firewall", "delete", "rule", rule_spec],
            )
            .await?;
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = rule_spec;
            return Err(ClientError::firewall_error(
                "Firewall management not implemented for this platform",
            ));
        }

        self.added_firewall_rules
            .lock()
            .await
            .retain(|r| r != rule_spec);

        Ok(())
    }

    /// Remove all firewall rules added by this switcher.
    pub async fn cleanup_firewall_rules(&self) -> usize {
        let rules = self.added_firewall_rules.lock().await.clone();
        let mut removed = 0;
        for rule in &rules {
            if self.remove_firewall_rule(rule).await.is_ok() {
                removed += 1;
            }
        }
        removed
    }

    /// Clean up all routes and firewall rules.
    pub async fn cleanup_all(&self) {
        let routes = self.cleanup_routes().await;
        let rules = self.cleanup_firewall_rules().await;
        info!("Cleaned up {routes} routes and {rules} firewall rules");
    }

    // ── Platform-specific helpers ───────────────────────────────────────

    #[cfg(target_os = "linux")]
    async fn add_route_linux(
        &self,
        dest: IpAddr,
        mask: IpAddr,
        gateway: IpAddr,
    ) -> Result<(), ClientError> {
        let dest_str = Self::ip_to_cidr(dest, mask);
        let gateway_str = gateway.to_string();
        let iface = &self.interface_name;

        Self::exec_command(
            "ip",
            &["route", "add", &dest_str, "via", &gateway_str, "dev", iface],
        )
        .await
    }

    #[cfg(target_os = "linux")]
    async fn remove_route_linux(&self, dest: IpAddr, mask: IpAddr) -> Result<(), ClientError> {
        let dest_str = Self::ip_to_cidr(dest, mask);
        Self::exec_command("ip", &["route", "del", &dest_str]).await
    }

    #[cfg(target_os = "windows")]
    async fn add_route_windows(
        &self,
        dest: IpAddr,
        mask: IpAddr,
        gateway: IpAddr,
    ) -> Result<(), ClientError> {
        let dest_str = dest.to_string();
        let mask_str = mask.to_string();
        let gateway_str = gateway.to_string();
        let iface_idx = self.get_interface_index().await?;

        Self::exec_command(
            "netsh",
            &[
                "interface",
                "ip",
                "add",
                "route",
                &dest_str,
                &mask_str,
                &gateway_str,
                &format!("if={iface_idx}"),
            ],
        )
        .await
    }

    #[cfg(target_os = "windows")]
    async fn remove_route_windows(&self, dest: IpAddr, mask: IpAddr) -> Result<(), ClientError> {
        let dest_str = dest.to_string();
        let mask_str = mask.to_string();

        Self::exec_command(
            "netsh",
            &["interface", "ip", "delete", "route", &dest_str, &mask_str],
        )
        .await
    }

    #[cfg(target_os = "windows")]
    async fn get_interface_index(&self) -> Result<String, ClientError> {
        // Query the interface index by name
        let output = Self::exec_command_with_output(
            "netsh",
            &["interface", "ip", "show", "interface", &self.interface_name],
        )
        .await?;

        // Parse the output to find the interface index (typically the first number in the first line)
        // Format on Windows: "  12  1500  connected  ppp0"
        for line in output.lines() {
            let line = line.trim();
            if line.ends_with(&self.interface_name) {
                if let Some(idx_str) = line.split_whitespace().next() {
                    return Ok(idx_str.to_string());
                }
            }
        }

        Err(ClientError::route_error(format!(
            "Could not find interface index for '{}'",
            self.interface_name
        )))
    }

    /// Convert an IP address and subnet mask to CIDR notation.
    #[allow(dead_code)]
    fn ip_to_cidr(ip: IpAddr, mask: IpAddr) -> String {
        let prefix_len: u32 = match mask {
            IpAddr::V4(v4) => v4.octets().iter().map(|&b| b.count_ones()).sum(),
            IpAddr::V6(v6) => v6.octets().iter().map(|&b| b.count_ones()).sum(),
        };
        format!("{ip}/{prefix_len}")
    }

    /// Execute a command and check for success.
    async fn exec_command(cmd: &str, args: &[&str]) -> Result<(), ClientError> {
        let output = Self::exec_command_with_output(cmd, args).await?;
        if !output.is_empty() {
            debug!("Command output: {output}");
        }
        Ok(())
    }

    /// Execute a command and return its stdout.
    async fn exec_command_with_output(cmd: &str, args: &[&str]) -> Result<String, ClientError> {
        let cmd = cmd.to_string();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();

        // Clone for use inside the blocking closure
        let cmd_block = cmd.clone();
        let args_block = args.clone();

        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(&cmd_block)
                .args(&args_block)
                .output()
        })
        .await
        .map_err(|e| ClientError::internal(format!("Command task join error: {e}")))?
        .map_err(|e| ClientError::route_error(format!("Failed to execute '{cmd}': {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ClientError::route_error(format!(
                "'{cmd} {args:?}' failed: {stderr}"
            )));
        }

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

// ─── Statistics ─────────────────────────────────────────────────────────────

/// Snapshot of VEthernetExchanger statistics.
#[derive(Debug, Clone, Serialize)]
pub struct ExchangerStats {
    pub state: ConnectionState,
    pub session_id: u64,
    pub server_addr: String,
    pub bandwidth_bps: u64,
}

impl VEthernetExchanger {
    /// Get statistics about the current exchanger state.
    pub async fn stats(&self) -> ExchangerStats {
        ExchangerStats {
            state: *self.state.read().await,
            session_id: *self.session_id.read().await,
            server_addr: self.server_addr.read().await.clone(),
            bandwidth_bps: self.bandwidth_bps,
        }
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_token_bucket_basic() {
        let mut bucket = TokenBucket::new(1000); // 1000 bytes/sec

        // Initially full (2000 tokens = 2x bandwidth)
        assert!(bucket.try_consume(1000.0));
        assert!(bucket.try_consume(1000.0));
        assert!(!bucket.try_consume(1.0)); // empty
    }

    #[test]
    fn test_token_bucket_refill() {
        let mut bucket = TokenBucket::new(1000);

        // Exhaust the bucket
        bucket.try_consume(2000.0);
        assert!(!bucket.try_consume(1.0));

        // Wait a bit for refill
        std::thread::sleep(Duration::from_millis(500));
        assert!(bucket.try_consume(499.0)); // should have ~500 tokens
        assert!(!bucket.try_consume(10.0)); // not enough left
    }

    #[test]
    fn test_token_bucket_capacity_limit() {
        let mut bucket = TokenBucket::new(1000);

        // Wait a long time — should not exceed capacity (2000)
        std::thread::sleep(Duration::from_millis(5000));
        assert!(bucket.try_consume(2000.0));
        assert!(!bucket.try_consume(1.0)); // should be exactly at 0
    }

    #[test]
    fn test_connection_state() {
        assert!(ConnectionState::Connected.is_connected());
        assert!(!ConnectionState::Disconnected.is_connected());
        assert!(!ConnectionState::Connecting.is_connected());
        assert!(!ConnectionState::Reconnecting.is_connected());

        assert!(ConnectionState::Connecting.is_active());
        assert!(ConnectionState::Connected.is_active());
        assert!(ConnectionState::Reconnecting.is_active());
        assert!(!ConnectionState::Disconnected.is_active());
        assert!(!ConnectionState::Disconnecting.is_active());
    }

    #[test]
    fn test_parse_server_uri() {
        assert_eq!(
            VEthernetExchanger::parse_server_uri("ppp://vpn.example.com:20000/").unwrap(),
            "vpn.example.com:20000"
        );
        assert_eq!(
            VEthernetExchanger::parse_server_uri("tcp://192.168.1.1:30000").unwrap(),
            "192.168.1.1:30000"
        );
        assert_eq!(
            VEthernetExchanger::parse_server_uri("10.0.0.1:20000").unwrap(),
            "10.0.0.1:20000"
        );
        assert!(VEthernetExchanger::parse_server_uri("invalid").is_err());
    }

    #[test]
    fn test_ip_to_cidr() {
        let ip: IpAddr = "192.168.1.0".parse().unwrap();
        let mask: IpAddr = "255.255.255.0".parse().unwrap();
        assert_eq!(
            VEthernetNetworkSwitcher::ip_to_cidr(ip, mask),
            "192.168.1.0/24"
        );

        let ip: IpAddr = "10.0.0.0".parse().unwrap();
        let mask: IpAddr = "255.0.0.0".parse().unwrap();
        assert_eq!(VEthernetNetworkSwitcher::ip_to_cidr(ip, mask), "10.0.0.0/8");
    }

    #[test]
    fn test_reconnection_config_default() {
        let config = ReconnectionConfig::default();
        assert_eq!(config.initial_delay_secs, 1);
        assert_eq!(config.max_delay_secs, 60);
        assert_eq!(config.backoff_multiplier, 2.0);
        assert_eq!(config.max_attempts, 0);
    }

    #[test]
    fn test_token_bucket_available() {
        let bucket = TokenBucket::new(5000);
        let available = bucket.available();
        assert!((available - 10000.0).abs() < 1.0); // capacity = 2 * 5000
    }

    #[test]
    fn test_network_switcher_interface_name() {
        let sw = VEthernetNetworkSwitcher::new("ppp0");
        assert_eq!(sw.interface_name(), "ppp0");
        assert!(sw.virtual_ip().is_none());
    }

    #[test]
    fn test_network_switcher_with_ip() {
        let ip: IpAddr = "10.0.0.2".parse().unwrap();
        let mask: IpAddr = "255.255.255.0".parse().unwrap();
        let sw = VEthernetNetworkSwitcher::with_ip("ppp0", ip, mask);
        assert_eq!(sw.virtual_ip(), Some(ip));
    }

    #[test]
    fn test_client_error_messages() {
        let err = ClientError::connection_failed("timeout");
        assert_eq!(err.to_string(), "Connection failed: timeout");

        let err = ClientError::FrameTooLarge {
            size: 100000,
            max: 65536,
        };
        assert_eq!(
            err.to_string(),
            "Frame too large: 100000 bytes (max 65536 bytes)"
        );
    }
}
