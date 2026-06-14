//! # rust-ppp-server
//!
//! Server-side VPN logic for PPP PRIVATE NETWORK 2.
//!
//! Provides:
//! - `VirtualEthernetSwitcher` -- NAT table, client tracking, Ethernet frame forwarding
//! - `VirtualEthernetManagedServer` -- Accepts TCP connections, session management
//! - `VirtualEthernetNamespaceCache` -- TTL-based expiring cache for IP namespace lookups
//! - `VirtualInternetControlMessageProtocol (ICMP)` -- ICMP Echo (ping) handling
//! - `ServerError` -- Error type for the server crate

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

// ─── ServerError ────────────────────────────────────────────────────────────

/// Error type for all server-side operations.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Listener bind error on {address}: {source}")]
    Bind {
        address: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Session not found: {0}")]
    SessionNotFound(u64),

    #[error("Client already registered: session={session_id}, address={address}")]
    ClientAlreadyRegistered {
        session_id: u64,
        address: SocketAddr,
    },

    #[error("Transport error: {0}")]
    Transport(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Buffer too large: {size} bytes (max {max} bytes)")]
    BufferTooLarge { size: usize, max: usize },

    #[error("Namespace cache full: {capacity} entries")]
    NamespaceCacheFull { capacity: usize },

    #[error("ICMP error: {0}")]
    Icmp(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl ServerError {
    /// Create a Bind error shorthand.
    pub fn bind(address: impl Into<String>, source: std::io::Error) -> Self {
        Self::Bind {
            address: address.into(),
            source,
        }
    }

    /// Create a Transport error shorthand.
    pub fn transport(msg: impl Into<String>) -> Self {
        Self::Transport(msg.into())
    }

    /// Create a Protocol error shorthand.
    pub fn protocol(msg: impl Into<String>) -> Self {
        Self::Protocol(msg.into())
    }

    /// Create a Config error shorthand.
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    /// Create an Internal error shorthand.
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }
}

// ─── NAT table entry ────────────────────────────────────────────────────────

/// A single NAT mapping entry.
///
/// Maps `(client_ip, client_port)` -> `(original_ip, original_port)` so that
/// return traffic can be routed back to the correct origin.
#[derive(Debug, Clone)]
pub struct NatEntry {
    /// The original source IP address (before DNAT).
    pub original_ip: std::net::IpAddr,
    /// The original source port.
    pub original_port: u16,
    /// When this entry was created.
    pub created_at: Instant,
    /// Session ID that owns this mapping.
    pub session_id: u64,
}

// ─── Client connection info ─────────────────────────────────────────────────

/// Tracks a connected client on the server.
#[derive(Debug, Clone)]
pub struct ClientConnection {
    /// Unique session identifier.
    pub session_id: u64,
    /// The remote address of the client.
    pub address: SocketAddr,
    /// When the client connected.
    pub connected_at: Instant,
    /// Last activity timestamp.
    pub last_active: Instant,
    /// Node ID assigned to this client (from config).
    pub node_id: u32,
    /// Application-level metadata.
    pub metadata: HashMap<String, String>,
}

impl ClientConnection {
    /// Create a new client connection record.
    pub fn new(session_id: u64, address: SocketAddr, node_id: u32) -> Self {
        let now = Instant::now();
        Self {
            session_id,
            address,
            connected_at: now,
            last_active: now,
            node_id,
            metadata: HashMap::new(),
        }
    }

    /// Update the last-active timestamp.
    pub fn touch(&mut self) {
        self.last_active = Instant::now();
    }

    /// Check if this connection has been idle for longer than `timeout`.
    pub fn is_idle(&self, timeout: Duration) -> bool {
        self.last_active.elapsed() > timeout
    }
}

// ─── VirtualEthernetSwitcher ────────────────────────────────────────────────

/// Server-side Ethernet frame switch.
///
/// Maintains the NAT table and client connection table, and is responsible for
/// forwarding Ethernet frames between connected clients.
#[derive(Debug)]
pub struct VirtualEthernetSwitcher {
    /// NAT table: (client_ip, client_port) -> NatEntry
    nat_table: HashMap<(u32, u16), NatEntry>,
    /// Reverse NAT: session_id -> Vec<(client_ip, client_port)>
    reverse_nat: HashMap<u64, Vec<(u32, u16)>>,
    /// Client connection table: session_id -> ClientConnection
    clients: HashMap<u64, ClientConnection>,
    /// Node ID of this server instance.
    node_id: u32,
    /// Maximum number of clients.
    max_clients: usize,
    /// NAT table entry TTL.
    nat_ttl: Duration,
}

impl VirtualEthernetSwitcher {
    /// Create a new switcher with default settings.
    pub fn new(node_id: u32) -> Self {
        Self {
            nat_table: HashMap::new(),
            reverse_nat: HashMap::new(),
            clients: HashMap::new(),
            node_id,
            max_clients: 1024,
            nat_ttl: Duration::from_secs(300),
        }
    }

    /// Create a new switcher with custom capacity and NAT TTL.
    pub fn with_capacity(node_id: u32, max_clients: usize, nat_ttl: Duration) -> Self {
        Self {
            nat_table: HashMap::with_capacity(max_clients * 4),
            reverse_nat: HashMap::with_capacity(max_clients),
            clients: HashMap::with_capacity(max_clients),
            node_id,
            max_clients,
            nat_ttl,
        }
    }

    // ── Client management ───────────────────────────────────────────────

    /// Register a new client connection.
    ///
    /// Returns an error if the session ID is already registered or the client
    /// table is full.
    pub fn register_client(
        &mut self,
        session_id: u64,
        address: SocketAddr,
    ) -> Result<(), ServerError> {
        if self.clients.contains_key(&session_id) {
            return Err(ServerError::ClientAlreadyRegistered {
                session_id,
                address,
            });
        }
        if self.clients.len() >= self.max_clients {
            return Err(ServerError::NamespaceCacheFull {
                capacity: self.max_clients,
            });
        }
        let client = ClientConnection::new(session_id, address, self.node_id);
        self.clients.insert(session_id, client);
        info!("Client registered: session={session_id}, address={address}");
        Ok(())
    }

    /// Unregister a client and clean up its NAT entries.
    pub fn unregister_client(&mut self, session_id: u64) -> Result<(), ServerError> {
        // Remove reverse NAT entries
        if let Some(entries) = self.reverse_nat.remove(&session_id) {
            for key in &entries {
                self.nat_table.remove(key);
            }
        }
        // Remove client
        self.clients
            .remove(&session_id)
            .ok_or(ServerError::SessionNotFound(session_id))?;
        info!("Client unregistered: session={session_id}");
        Ok(())
    }

    /// Check if a client is registered.
    pub fn has_client(&self, session_id: u64) -> bool {
        self.clients.contains_key(&session_id)
    }

    /// Get client connection info.
    pub fn get_client(&self, session_id: u64) -> Option<&ClientConnection> {
        self.clients.get(&session_id)
    }

    /// Get a mutable reference to a client connection.
    pub fn get_client_mut(&mut self, session_id: u64) -> Option<&mut ClientConnection> {
        self.clients.get_mut(&session_id)
    }

    /// Get the number of connected clients.
    pub fn get_client_count(&self) -> usize {
        self.clients.len()
    }

    /// Get an iterator over all connected session IDs.
    pub fn client_sessions(&self) -> impl Iterator<Item = u64> + '_ {
        self.clients.keys().copied()
    }

    /// Touch (update last-active) for a client.
    pub fn touch_client(&mut self, session_id: u64) {
        if let Some(client) = self.clients.get_mut(&session_id) {
            client.touch();
        }
    }

    /// Remove idle clients that have exceeded the timeout.
    pub fn remove_idle_clients(&mut self, timeout: Duration) -> Vec<u64> {
        let mut removed = Vec::new();
        let session_ids: Vec<u64> = self.clients.keys().copied().collect();
        for sid in session_ids {
            if let Some(client) = self.clients.get(&sid) {
                if client.is_idle(timeout) {
                    let _ = self.unregister_client(sid);
                    removed.push(sid);
                }
            }
        }
        removed
    }

    // ── NAT table ───────────────────────────────────────────────────────

    /// Add a NAT mapping.
    pub fn add_nat_entry(
        &mut self,
        client_ip: u32,
        client_port: u16,
        original_ip: std::net::IpAddr,
        original_port: u16,
        session_id: u64,
    ) {
        let key = (client_ip, client_port);
        let entry = NatEntry {
            original_ip,
            original_port,
            created_at: Instant::now(),
            session_id,
        };
        self.nat_table.insert(key, entry);
        self.reverse_nat.entry(session_id).or_default().push(key);
    }

    /// Look up a NAT entry.
    pub fn lookup_nat(&self, client_ip: u32, client_port: u16) -> Option<&NatEntry> {
        self.nat_table.get(&(client_ip, client_port))
    }

    /// Remove a NAT entry. Returns the entry if it existed.
    pub fn remove_nat(&mut self, client_ip: u32, client_port: u16) -> Option<NatEntry> {
        let key = (client_ip, client_port);
        let entry = self.nat_table.remove(&key);
        // Also clean up reverse NAT
        if let Some(ref e) = entry {
            if let Some(entries) = self.reverse_nat.get_mut(&e.session_id) {
                entries.retain(|k| *k != key);
            }
        }
        entry
    }

    /// Remove expired NAT entries. Returns the number of entries removed.
    pub fn remove_expired_nat(&mut self) -> usize {
        let expired_keys: Vec<_> = self
            .nat_table
            .iter()
            .filter(|(_, entry)| entry.created_at.elapsed() > self.nat_ttl)
            .map(|(k, _)| *k)
            .collect();

        for key in &expired_keys {
            let entry = self.nat_table.remove(key);
            if let Some(e) = entry {
                if let Some(entries) = self.reverse_nat.get_mut(&e.session_id) {
                    entries.retain(|k| k != key);
                }
            }
        }
        expired_keys.len()
    }

    /// Get the number of NAT entries.
    pub fn nat_count(&self) -> usize {
        self.nat_table.len()
    }

    // ── Frame forwarding ────────────────────────────────────────────────

    /// Forward an Ethernet frame from one client to all other connected clients.
    ///
    /// Returns a vector of `(session_id, frame)` pairs that represent which
    /// clients the frame should be forwarded to and the (potentially modified)
    /// frame data.
    pub fn forward_frame(&self, frame: Vec<u8>, from_session: u64) -> Vec<(u64, Vec<u8>)> {
        self.clients
            .keys()
            .filter(|&&sid| sid != from_session)
            .map(|&sid| (sid, frame.clone()))
            .collect()
    }

    /// Forward a frame to a specific client.
    pub fn forward_to(&self, frame: Vec<u8>, to_session: u64) -> Option<(u64, Vec<u8>)> {
        if self.clients.contains_key(&to_session) {
            Some((to_session, frame))
        } else {
            None
        }
    }

    /// Broadcast a frame to all connected clients.
    pub fn broadcast(&self, frame: Vec<u8>) -> Vec<(u64, Vec<u8>)> {
        self.clients
            .keys()
            .map(|&sid| (sid, frame.clone()))
            .collect()
    }

    // ── Statistics ──────────────────────────────────────────────────────

    /// Get statistics about the current switcher state.
    pub fn stats(&self) -> SwitcherStats {
        SwitcherStats {
            client_count: self.clients.len(),
            max_clients: self.max_clients,
            nat_entries: self.nat_table.len(),
            node_id: self.node_id,
        }
    }
}

/// Statistics snapshot for VirtualEthernetSwitcher.
#[derive(Debug, Clone, Serialize)]
pub struct SwitcherStats {
    pub client_count: usize,
    pub max_clients: usize,
    pub nat_entries: usize,
    pub node_id: u32,
}

// ─── VirtualEthernetNamespaceCache ──────────────────────────────────────────

/// TTL-based expiring cache for IP namespace lookups.
///
/// Namespaces represent virtual network segments; this cache allows fast
/// lookups of which namespace an IP address belongs to without querying
/// the underlying routing table each time.
#[derive(Debug)]
pub struct VirtualEthernetNamespaceCache {
    /// Internal cache: namespace_key -> (value, expiry)
    cache: HashMap<u64, CacheEntry>,
    /// Default TTL for cache entries.
    default_ttl: Duration,
    /// Maximum number of entries.
    capacity: usize,
    /// Number of cache hits.
    hits: u64,
    /// Number of cache misses.
    misses: u64,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    value: Vec<u8>,
    expiry: Instant,
}

impl VirtualEthernetNamespaceCache {
    /// Create a new cache with default settings (TTL=60s, capacity=10,000).
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
            default_ttl: Duration::from_secs(60),
            capacity: 10_000,
            hits: 0,
            misses: 0,
        }
    }

    /// Create a new cache with custom TTL and capacity.
    pub fn with_options(default_ttl: Duration, capacity: usize) -> Self {
        Self {
            cache: HashMap::with_capacity(capacity.min(1000)),
            default_ttl,
            capacity,
            hits: 0,
            misses: 0,
        }
    }

    /// Insert a value with the default TTL.
    pub fn insert(&mut self, key: u64, value: Vec<u8>) -> Result<(), ServerError> {
        self.insert_with_ttl(key, value, self.default_ttl)
    }

    /// Insert a value with a specific TTL.
    pub fn insert_with_ttl(
        &mut self,
        key: u64,
        value: Vec<u8>,
        ttl: Duration,
    ) -> Result<(), ServerError> {
        if self.cache.len() >= self.capacity && !self.cache.contains_key(&key) {
            // Try to evict expired entries first
            self.evict_expired();
            if self.cache.len() >= self.capacity {
                return Err(ServerError::NamespaceCacheFull {
                    capacity: self.capacity,
                });
            }
        }
        let entry = CacheEntry {
            value,
            expiry: Instant::now() + ttl,
        };
        self.cache.insert(key, entry);
        Ok(())
    }

    /// Look up a key. Returns `None` if the key is not present or expired.
    pub fn get(&mut self, key: &u64) -> Option<&[u8]> {
        // Check for expired entry first -- avoids borrow conflict with remove()
        let now = Instant::now();
        let expired = self.cache.get(key).is_some_and(|e| e.expiry <= now);
        if expired {
            self.cache.remove(key);
            self.misses += 1;
            return None;
        }
        // Fresh lookup (no borrow conflict because we didn't hold any reference)
        match self.cache.get(key) {
            Some(entry) => {
                self.hits += 1;
                Some(&entry.value)
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }

    /// Check if a key exists and is not expired.
    pub fn contains_key(&mut self, key: &u64) -> bool {
        self.get(key).is_some()
    }

    /// Remove a key from the cache. Returns the value if it existed.
    pub fn remove(&mut self, key: &u64) -> Option<Vec<u8>> {
        self.cache.remove(key).map(|e| e.value)
    }

    /// Clear the entire cache.
    pub fn clear(&mut self) {
        self.cache.clear();
        self.hits = 0;
        self.misses = 0;
    }

    /// Remove all expired entries. Returns the number removed.
    pub fn evict_expired(&mut self) -> usize {
        let now = Instant::now();
        let expired: Vec<u64> = self
            .cache
            .iter()
            .filter(|(_, entry)| entry.expiry <= now)
            .map(|(k, _)| *k)
            .collect();
        for key in &expired {
            self.cache.remove(key);
        }
        expired.len()
    }

    /// Get the number of valid (non-expired) entries.
    pub fn len(&self) -> usize {
        let now = Instant::now();
        self.cache.values().filter(|e| e.expiry > now).count()
    }

    /// Check if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Get cache hit ratio.
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            1.0
        } else {
            self.hits as f64 / total as f64
        }
    }

    /// Number of cache hits.
    pub fn hits(&self) -> u64 {
        self.hits
    }

    /// Number of cache misses.
    pub fn misses(&self) -> u64 {
        self.misses
    }

    /// Get the remaining TTL for a key (if present and not expired).
    pub fn remaining_ttl(&self, key: &u64) -> Option<Duration> {
        self.cache.get(key).and_then(|entry| {
            let remaining = entry.expiry.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                None
            } else {
                Some(remaining)
            }
        })
    }
}

impl Default for VirtualEthernetNamespaceCache {
    fn default() -> Self {
        Self::new()
    }
}

// ─── ICMP: VirtualInternetControlMessageProtocol ────────────────────────────

/// ICMP protocol handler for the VPN server.
///
/// Handles ICMP Echo requests (ping) and generates ICMP error messages
/// (Destination Unreachable, etc.) for the virtual Ethernet network.
pub struct VirtualInternetControlMessageProtocol;

impl VirtualInternetControlMessageProtocol {
    /// Minimum ICMP header size (type + code + checksum).
    pub const ICMP_HEADER_LEN: usize = 8;

    // ICMP types
    pub const ICMP_TYPE_ECHO_REPLY: u8 = 0;
    pub const ICMP_TYPE_DEST_UNREACH: u8 = 3;
    pub const ICMP_TYPE_ECHO_REQUEST: u8 = 8;

    // ICMP Destination Unreachable codes
    pub const ICMP_CODE_NET_UNREACH: u8 = 0;
    pub const ICMP_CODE_HOST_UNREACH: u8 = 1;
    pub const ICMP_CODE_PORT_UNREACH: u8 = 3;

    /// Handle an incoming ICMP packet.
    ///
    /// Returns `Some(payload)` if a reply should be sent, `None` if the packet
    /// should be dropped silently.
    pub fn handle_icmp(packet: &[u8]) -> Result<Option<Vec<u8>>, ServerError> {
        if packet.len() < Self::ICMP_HEADER_LEN {
            return Err(ServerError::Icmp(format!(
                "Packet too short: {} bytes (need {} bytes)",
                packet.len(),
                Self::ICMP_HEADER_LEN
            )));
        }

        let icmp_type = packet[0];
        let icmp_code = packet[1];

        match icmp_type {
            Self::ICMP_TYPE_ECHO_REQUEST => {
                if icmp_code != 0 {
                    return Err(ServerError::Icmp(format!(
                        "Unsupported Echo code: {icmp_code}"
                    )));
                }
                let reply = Self::build_echo_reply(packet)?;
                Ok(Some(reply))
            }
            Self::ICMP_TYPE_ECHO_REPLY => {
                // Echo replies are forwarded transparently -- no action needed.
                Ok(None)
            }
            _ => {
                // Unknown ICMP type -- optionally generate Destination Unreachable
                debug!("Unhandled ICMP type: {icmp_type}, code: {icmp_code}");
                Ok(None)
            }
        }
    }

    /// Build an ICMP Echo Reply from an Echo Request.
    fn build_echo_reply(request: &[u8]) -> Result<Vec<u8>, ServerError> {
        let total_len = request.len();
        let mut reply = Vec::with_capacity(total_len);

        // Type = Echo Reply (0), Code = 0
        reply.push(Self::ICMP_TYPE_ECHO_REPLY);
        reply.push(0u8);
        // Checksum placeholder (bytes 2-3) -- will compute below
        reply.push(0u8);
        reply.push(0u8);
        // Copy identifier, sequence number and payload (skip type, code, checksum)
        if total_len > 4 {
            reply.extend_from_slice(&request[4..]);
        }

        // Compute checksum over the reply
        let checksum = Self::compute_checksum(&reply);
        reply[2] = (checksum >> 8) as u8;
        reply[3] = (checksum & 0xFF) as u8;

        Ok(reply)
    }

    /// Build an ICMP Destination Unreachable message.
    ///
    /// `original_packet` should be the IP header + first 8 bytes of the
    /// original datagram that triggered the error.
    pub fn build_dest_unreachable(
        code: u8,
        original_packet: &[u8],
    ) -> Result<Vec<u8>, ServerError> {
        let payload_len = original_packet.len().min(28); // IP hdr + 8 bytes
        let total_len = Self::ICMP_HEADER_LEN + payload_len;
        let mut packet = Vec::with_capacity(total_len);

        // Type = Destination Unreachable (3), code as specified
        packet.push(Self::ICMP_TYPE_DEST_UNREACH);
        packet.push(code);
        // Checksum placeholder
        packet.push(0u8);
        packet.push(0u8);
        // Unused (4 bytes), must be zero
        packet.extend_from_slice(&[0u8; 4]);
        // Copy original datagram payload
        packet.extend_from_slice(&original_packet[..payload_len]);

        // Compute checksum
        let checksum = Self::compute_checksum(&packet);
        packet[2] = (checksum >> 8) as u8;
        packet[3] = (checksum & 0xFF) as u8;

        Ok(packet)
    }

    /// Compute the ICMP checksum (Internet checksum / one's complement sum).
    pub fn compute_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;

        // Sum 16-bit words
        while i + 1 < data.len() {
            let word = ((data[i] as u32) << 8) | (data[i + 1] as u32);
            sum = sum.wrapping_add(word);
            i += 2;
        }

        // Handle odd byte
        if i < data.len() {
            sum = sum.wrapping_add((data[i] as u32) << 8);
        }

        // Fold 32-bit sum to 16 bits
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        !(sum as u16)
    }

    /// Validate an ICMP packet checksum.
    ///
    /// Returns `true` if the checksum is valid.
    pub fn validate_checksum(packet: &[u8]) -> bool {
        if packet.len() < Self::ICMP_HEADER_LEN {
            return false;
        }
        Self::compute_checksum(packet) == 0
    }
}

// ─── Session handle ─────────────────────────────────────────────────────────

/// Represents a handle to an active client session on the server.
///
/// Each session is backed by a bi-directional TCP stream.
pub struct SessionHandle {
    /// Unique session ID.
    pub session_id: u64,
    /// The client's remote address.
    pub remote_addr: SocketAddr,
    /// TCP stream for this session.
    pub stream: Option<tokio::sync::Mutex<TcpStream>>,
    /// Channel for sending frames to this session's handler task.
    pub tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
}

impl SessionHandle {
    /// Create a new session handle.
    pub fn new(
        session_id: u64,
        remote_addr: SocketAddr,
        stream: TcpStream,
        tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    ) -> Self {
        Self {
            session_id,
            remote_addr,
            stream: Some(tokio::sync::Mutex::new(stream)),
            tx,
        }
    }

    /// Send a frame to this session.
    pub fn send(&self, frame: Vec<u8>) -> Result<(), ServerError> {
        self.tx
            .send(frame)
            .map_err(|_| ServerError::internal("session channel closed"))
    }

    /// Check if this session is still active.
    pub fn is_active(&self) -> bool {
        !self.tx.is_closed()
    }
}

// ─── Server configuration ───────────────────────────────────────────────────

/// Configuration for the VirtualEthernetManagedServer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// The address to listen on (e.g. "0.0.0.0:20000").
    pub listen_addr: String,
    /// Node ID for this server instance.
    pub node_id: u32,
    /// Maximum number of concurrent client connections.
    pub max_clients: usize,
    /// Idle timeout in seconds -- clients idle longer are disconnected.
    pub idle_timeout_secs: u64,
    /// TCP connection backlog.
    pub tcp_backlog: u32,
    /// Maximum frame size in bytes.
    pub max_frame_size: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:20000".into(),
            node_id: 1,
            max_clients: 1024,
            idle_timeout_secs: 300,
            tcp_backlog: 511,
            max_frame_size: 65536,
        }
    }
}

// ─── VirtualEthernetManagedServer ───────────────────────────────────────────

/// The main VPN server that accepts client connections and manages sessions.
///
/// Uses the `VirtualEthernetSwitcher` to track clients and forward Ethernet
/// frames between them.
///
/// # Usage
///
/// ```ignore
/// let config = ServerConfig::default();
/// let server = VirtualEthernetManagedServer::new(config);
/// server.run().await?;
/// ```
pub struct VirtualEthernetManagedServer {
    /// Server configuration.
    config: ServerConfig,
    /// The Ethernet switcher (NAT + client tracking).
    switcher: Arc<RwLock<VirtualEthernetSwitcher>>,
    /// Active session handles.
    sessions: Arc<RwLock<HashMap<u64, SessionHandle>>>,
    /// Namespace cache.
    namespace_cache: Arc<RwLock<VirtualEthernetNamespaceCache>>,
    /// Shutdown signal receiver.
    shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl VirtualEthernetManagedServer {
    /// Create a new server with the given configuration.
    pub fn new(config: ServerConfig) -> Self {
        let node_id = config.node_id;
        let switcher = VirtualEthernetSwitcher::with_capacity(
            node_id,
            config.max_clients,
            Duration::from_secs(config.idle_timeout_secs),
        );

        Self {
            config,
            switcher: Arc::new(RwLock::new(switcher)),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            namespace_cache: Arc::new(RwLock::new(VirtualEthernetNamespaceCache::new())),
            shutdown: None,
        }
    }

    /// Create a new server with a custom namespace cache.
    pub fn with_namespace_cache(
        config: ServerConfig,
        namespace_cache: VirtualEthernetNamespaceCache,
    ) -> Self {
        let node_id = config.node_id;
        let switcher = VirtualEthernetSwitcher::with_capacity(
            node_id,
            config.max_clients,
            Duration::from_secs(config.idle_timeout_secs),
        );

        Self {
            config,
            switcher: Arc::new(RwLock::new(switcher)),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            namespace_cache: Arc::new(RwLock::new(namespace_cache)),
            shutdown: None,
        }
    }

    /// Set a shutdown signal. When the sender is dropped or a message is sent,
    /// the server will gracefully shut down.
    pub fn with_shutdown(mut self, rx: tokio::sync::oneshot::Receiver<()>) -> Self {
        self.shutdown = Some(rx);
        self
    }

    /// Get a reference to the switcher (for inspection / stats).
    pub fn switcher(&self) -> &Arc<RwLock<VirtualEthernetSwitcher>> {
        &self.switcher
    }

    /// Get a reference to the namespace cache.
    pub fn namespace_cache(&self) -> &Arc<RwLock<VirtualEthernetNamespaceCache>> {
        &self.namespace_cache
    }

    /// Get the current server configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    // ── Main run loop ───────────────────────────────────────────────────

    /// Run the server. Binds to the configured address and starts accepting
    /// client connections in a loop.
    ///
    /// Each accepted connection spawns a new task that handles the session.
    pub async fn run(&mut self) -> Result<(), ServerError> {
        let addr = &self.config.listen_addr;
        info!("Starting VPN server on {addr}");

        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| ServerError::bind(addr, e))?;
        info!("Server listening on {addr}");

        let mut next_session_id: u64 = 1;
        let _sessions = self.sessions.clone();
        let switcher = self.switcher.clone();
        let _namespace_cache = self.namespace_cache.clone();
        let idle_timeout = Duration::from_secs(self.config.idle_timeout_secs);

        // Spawn the idle-cleanup background task
        let cleanup_switcher = switcher.clone();
        let _idle_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                let mut sw = cleanup_switcher.write().await;
                let removed = sw.remove_idle_clients(idle_timeout);
                if !removed.is_empty() {
                    info!(
                        "Idle cleanup removed {} clients: {:?}",
                        removed.len(),
                        removed
                    );
                }
                let expired = sw.remove_expired_nat();
                if expired > 0 {
                    debug!("Removed {expired} expired NAT entries");
                }
            }
        });

        let result = self.accept_loop(&listener, &mut next_session_id).await;

        // Shutdown: the idle_handle will be aborted when the runtime drops it
        result
    }

    async fn accept_loop(
        &mut self,
        listener: &TcpListener,
        next_session_id: &mut u64,
    ) -> Result<(), ServerError> {
        let mut shutdown_rx = self.shutdown.take();

        loop {
            // Check for shutdown signal
            if let Some(ref mut rx) = shutdown_rx {
                if rx.try_recv().is_ok() {
                    info!("Shutdown signal received, stopping accept loop");
                    break;
                }
            }

            // Accept a new connection with a short timeout (so we can check shutdown)
            let accept_fut = listener.accept();
            let accept_result = if shutdown_rx.is_some() {
                tokio::select! {
                    result = accept_fut => result,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                }
            } else {
                accept_fut.await
            };

            let (stream, remote_addr) = match accept_result {
                Ok(conn) => conn,
                Err(e) => {
                    error!("Accept error: {e}");
                    continue;
                }
            };

            let session_id = *next_session_id;
            *next_session_id += 1;

            info!("New connection: session={session_id}, address={remote_addr}");

            // Register with the switcher
            {
                let mut sw = self.switcher.write().await;
                if let Err(e) = sw.register_client(session_id, remote_addr) {
                    warn!("Failed to register client: {e}");
                    continue;
                }
            }

            // Create a channel for sending frames to this session
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

            // Create session handle
            let sessions_clone = self.sessions.clone();
            let session_handle = SessionHandle::new(session_id, remote_addr, stream, tx);
            sessions_clone
                .write()
                .await
                .insert(session_id, session_handle);

            // Spawn session handler
            let sw = self.switcher.clone();
            let ns = self.namespace_cache.clone();
            let sessions_for_task = self.sessions.clone();
            let max_frame_size = self.config.max_frame_size;
            let node_id = self.config.node_id;

            tokio::spawn(async move {
                if let Err(e) = Self::handle_session(
                    session_id,
                    remote_addr,
                    sw,
                    ns,
                    sessions_for_task,
                    &mut rx,
                    max_frame_size,
                    node_id,
                )
                .await
                {
                    error!("Session {session_id} error: {e}");
                }
            });
        }

        // Clean up all sessions on shutdown
        let mut sess = self.sessions.write().await;
        let count = sess.len();
        sess.clear();
        info!("Cleaned up {count} sessions on shutdown");

        Ok(())
    }

    // ── Per-session handler ─────────────────────────────────────────────

    /// Handle a single client session.
    ///
    /// Reads frames from the TCP stream and forwards them via the switcher.
    /// Also listens for frames on the channel (from other sessions) and writes
    /// them to the TCP stream.
    #[allow(clippy::too_many_arguments)]
    async fn handle_session(
        session_id: u64,
        remote_addr: SocketAddr,
        switcher: Arc<RwLock<VirtualEthernetSwitcher>>,
        _namespace_cache: Arc<RwLock<VirtualEthernetNamespaceCache>>,
        sessions: Arc<RwLock<HashMap<u64, SessionHandle>>>,
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        max_frame_size: usize,
        _node_id: u32,
    ) -> Result<(), ServerError> {
        // Take ownership of the TCP stream from the session handle
        let stream = {
            let mut sess = sessions.write().await;
            let handle = sess
                .get_mut(&session_id)
                .ok_or(ServerError::SessionNotFound(session_id))?;
            handle
                .stream
                .take()
                .ok_or_else(|| ServerError::internal("stream already taken"))?
        };
        let mut stream = stream.into_inner();

        loop {
            tokio::select! {
                // Read incoming frame from the client
                read_result = Self::read_client_frame(&mut stream, max_frame_size) => {
                    match read_result {
                        Ok(Some(frame)) => {
                            // Touch client activity
                            {
                                let mut sw = switcher.write().await;
                                sw.touch_client(session_id);
                            }

                            // Forward frame to other clients
                            let forwards = {
                                let sw = switcher.read().await;
                                sw.forward_frame(frame, session_id)
                            };

                            // Send forwarded frames to destination sessions
                            for (target_sid, fwd_frame) in forwards {
                                let sess = sessions.read().await;
                                if let Some(handle) = sess.get(&target_sid) {
                                    if let Err(e) = handle.send(fwd_frame) {
                                        debug!("Failed to forward to session {target_sid}: {e}");
                                    }
                                }
                            }
                        }
                        Ok(None) => {
                            // Connection closed by client
                            info!("Session {session_id} disconnected (EOF)");
                            break;
                        }
                        Err(e) => {
                            error!("Session {session_id} read error: {e}");
                            break;
                        }
                    }
                }

                // Write forwarded frame to the client
                write_result = rx.recv() => {
                    match write_result {
                        Some(frame) => {
                            if let Err(e) = Self::write_frame(&mut stream, &frame).await {
                                error!("Session {session_id} write error: {e}");
                                break;
                            }
                        }
                        None => {
                            // Channel closed -- server is shutting down
                            info!("Session {session_id}: forwarding channel closed");
                            break;
                        }
                    }
                }
            }
        }

        // Cleanup: unregister from switcher and remove session handle
        {
            let mut sw = switcher.write().await;
            let _ = sw.unregister_client(session_id);
        }
        {
            let mut sess = sessions.write().await;
            sess.remove(&session_id);
        }

        info!("Session {session_id} ({remote_addr}) cleaned up");
        Ok(())
    }

    /// Read one framed frame from the client stream.
    ///
    /// Wire format: [4 bytes: frame length (big-endian u32)] [N bytes: frame data]
    ///
    /// Returns `Ok(None)` on clean EOF.
    async fn read_client_frame(
        stream: &mut TcpStream,
        max_size: usize,
    ) -> Result<Option<Vec<u8>>, ServerError> {
        let mut len_buf = [0u8; 4];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        }

        let frame_len = u32::from_be_bytes(len_buf) as usize;

        if frame_len == 0 {
            return Ok(Some(Vec::new()));
        }
        if frame_len > max_size {
            return Err(ServerError::BufferTooLarge {
                size: frame_len,
                max: max_size,
            });
        }

        let mut frame = vec![0u8; frame_len];
        stream.read_exact(&mut frame).await?;
        Ok(Some(frame))
    }

    /// Write one framed frame to the client stream.
    async fn write_frame(stream: &mut TcpStream, frame: &[u8]) -> Result<(), ServerError> {
        use tokio::io::AsyncWriteExt;

        let frame_len = frame.len();
        if frame_len > 65536 {
            return Err(ServerError::BufferTooLarge {
                size: frame_len,
                max: 65536,
            });
        }

        let len_buf = (frame_len as u32).to_be_bytes();
        stream.write_all(&len_buf).await?;
        stream.write_all(frame).await?;
        stream.flush().await?;
        Ok(())
    }

    // ── Statistics ──────────────────────────────────────────────────────

    /// Get server statistics.
    pub async fn stats(&self) -> ServerStats {
        let sw = self.switcher.read().await;
        let sw_stats = sw.stats();
        let sessions = self.sessions.read().await;
        let active_sessions = sessions.len();

        ServerStats {
            active_sessions,
            client_count: sw_stats.client_count,
            max_clients: sw_stats.max_clients,
            nat_entries: sw_stats.nat_entries,
            node_id: sw_stats.node_id,
        }
    }
}

/// Server statistics snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct ServerStats {
    pub active_sessions: usize,
    pub client_count: usize,
    pub max_clients: usize,
    pub nat_entries: usize,
    pub node_id: u32,
}

// ─── From AppConfiguration ──────────────────────────────────────────────────

impl From<rust_ppp_core::AppConfiguration> for ServerConfig {
    fn from(cfg: rust_ppp_core::AppConfiguration) -> Self {
        Self {
            listen_addr: format!("{}:{}", cfg.ip.public, cfg.tcp.listen.port),
            node_id: cfg.server.node,
            max_clients: 1024,
            idle_timeout_secs: cfg.tcp.inactive.timeout,
            tcp_backlog: cfg.tcp.backlog,
            max_frame_size: 65536,
        }
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_switcher_register_and_unregister() {
        let mut sw = VirtualEthernetSwitcher::new(1);
        let addr: SocketAddr = "192.168.1.100:40000".parse().unwrap();

        assert_eq!(sw.get_client_count(), 0);
        sw.register_client(1, addr).unwrap();
        assert_eq!(sw.get_client_count(), 1);
        assert!(sw.has_client(1));
        assert!(!sw.has_client(99));

        sw.unregister_client(1).unwrap();
        assert_eq!(sw.get_client_count(), 0);
    }

    #[test]
    fn test_switcher_duplicate_register() {
        let mut sw = VirtualEthernetSwitcher::new(1);
        let addr: SocketAddr = "192.168.1.100:40000".parse().unwrap();
        sw.register_client(1, addr).unwrap();
        assert!(sw.register_client(1, addr).is_err());
    }

    #[test]
    fn test_switcher_unregister_nonexistent() {
        let mut sw = VirtualEthernetSwitcher::new(1);
        assert!(sw.unregister_client(999).is_err());
    }

    #[test]
    fn test_switcher_forward_frame() {
        let mut sw = VirtualEthernetSwitcher::new(1);
        let addr1: SocketAddr = "10.0.0.1:40000".parse().unwrap();
        let addr2: SocketAddr = "10.0.0.2:40000".parse().unwrap();
        sw.register_client(1, addr1).unwrap();
        sw.register_client(2, addr2).unwrap();

        let frame = vec![0x00, 0x01, 0x02, 0x03];
        let forwards = sw.forward_frame(frame.clone(), 1);
        assert_eq!(forwards.len(), 1);
        assert_eq!(forwards[0].0, 2);
        assert_eq!(forwards[0].1, frame);
    }

    #[test]
    fn test_switcher_broadcast() {
        let mut sw = VirtualEthernetSwitcher::new(1);
        sw.register_client(1, "10.0.0.1:40000".parse().unwrap())
            .unwrap();
        sw.register_client(2, "10.0.0.2:40000".parse().unwrap())
            .unwrap();
        sw.register_client(3, "10.0.0.3:40000".parse().unwrap())
            .unwrap();

        let frame = vec![0xAA, 0xBB];
        let broadcasts = sw.broadcast(frame);
        assert_eq!(broadcasts.len(), 3);
    }

    #[test]
    fn test_switcher_forward_to_specific() {
        let mut sw = VirtualEthernetSwitcher::new(1);
        sw.register_client(1, "10.0.0.1:40000".parse().unwrap())
            .unwrap();
        sw.register_client(2, "10.0.0.2:40000".parse().unwrap())
            .unwrap();

        let frame = vec![0xDE, 0xAD];
        let result = sw.forward_to(frame.clone(), 2);
        assert!(result.is_some());
        assert_eq!(result.unwrap().0, 2);

        let result = sw.forward_to(frame, 999);
        assert!(result.is_none());
    }

    #[test]
    fn test_nat_table() {
        let mut sw = VirtualEthernetSwitcher::new(1);
        sw.register_client(1, "10.0.0.1:40000".parse().unwrap())
            .unwrap();

        let original_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        sw.add_nat_entry(0x0A000001, 12345, original_ip, 53, 1);

        let entry = sw.lookup_nat(0x0A000001, 12345);
        assert!(entry.is_some());
        assert_eq!(entry.unwrap().original_port, 53);

        let entry = sw.remove_nat(0x0A000001, 12345);
        assert!(entry.is_some());

        let entry = sw.lookup_nat(0x0A000001, 12345);
        assert!(entry.is_none());
    }

    #[test]
    fn test_namespace_cache() {
        let mut cache = VirtualEthernetNamespaceCache::with_options(Duration::from_secs(60), 100);

        assert!(cache.insert(42, vec![1, 2, 3]).is_ok());
        assert_eq!(cache.len(), 1);

        let val = cache.get(&42);
        assert!(val.is_some());
        assert_eq!(val.unwrap(), &[1, 2, 3]);

        // Non-existent key
        assert!(cache.get(&99).is_none());
    }

    #[test]
    fn test_namespace_cache_ttl_expiry() {
        let mut cache = VirtualEthernetNamespaceCache::with_options(Duration::from_millis(10), 100);

        cache.insert(1, vec![0xFF]).unwrap();
        assert!(cache.contains_key(&1));

        std::thread::sleep(Duration::from_millis(20));
        assert!(!cache.contains_key(&1));
    }

    #[test]
    fn test_namespace_cache_eviction() {
        let mut cache = VirtualEthernetNamespaceCache::with_options(Duration::from_millis(10), 10);

        for i in 0..5 {
            cache.insert(i, vec![i as u8]).unwrap();
        }
        assert_eq!(cache.len(), 5);

        std::thread::sleep(Duration::from_millis(20));

        let evicted = cache.evict_expired();
        assert_eq!(evicted, 5);
        assert_eq!(cache.len(), 0);

        // Insert into empty cache
        cache.insert(100, vec![100]).unwrap();
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_icmp_checksum() {
        // Simple test: checksum of all zeros should be 0xFFFF (one's complement)
        let data = [0u8; 8];
        let checksum = VirtualInternetControlMessageProtocol::compute_checksum(&data);
        assert_eq!(checksum, 0xFFFF);
    }

    #[test]
    fn test_icmp_echo_reply() {
        // Build a minimal Echo Request (type=8, code=0)
        let mut request = vec![
            8u8, 0, 0, 0, // type, code, checksum (ignored)
            0x12, 0x34, // identifier
            0x00, 0x01, // sequence number
            0x41, 0x42, 0x43, // payload "ABC"
        ];
        // Set a valid checksum
        let cs = VirtualInternetControlMessageProtocol::compute_checksum(&request);
        request[2] = (cs >> 8) as u8;
        request[3] = (cs & 0xFF) as u8;

        let reply = VirtualInternetControlMessageProtocol::handle_icmp(&request).unwrap();
        assert!(reply.is_some());
        let reply = reply.unwrap();

        // Reply should be type 0 (Echo Reply)
        assert_eq!(reply[0], 0);
        assert_eq!(reply[1], 0);
        // Identifier and sequence should match (offset 4 after type+code+checksum)
        assert_eq!(reply[4], 0x12);
        assert_eq!(reply[5], 0x34);
        assert_eq!(reply[6], 0x00);
        assert_eq!(reply[7], 0x01);
        // Payload should be preserved
        assert_eq!(&reply[8..], &[0x41, 0x42, 0x43]);
        // Checksum should be valid
        assert!(VirtualInternetControlMessageProtocol::validate_checksum(
            &reply
        ));
    }

    #[test]
    fn test_icmp_dest_unreachable() {
        let original = [
            0x45, 0x00, 0x00, 0x3C, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0xC0, 0xA8,
            0x01, 0x01, 0xC0, 0xA8, 0x01, 0x02,
        ];
        let packet = VirtualInternetControlMessageProtocol::build_dest_unreachable(
            VirtualInternetControlMessageProtocol::ICMP_CODE_HOST_UNREACH,
            &original,
        )
        .unwrap();

        assert_eq!(packet[0], 3); // Type: Dest Unreachable
        assert_eq!(packet[1], 1); // Code: Host Unreachable
        assert!(VirtualInternetControlMessageProtocol::validate_checksum(
            &packet
        ));
    }

    #[test]
    fn test_icmp_short_packet() {
        let result = VirtualInternetControlMessageProtocol::handle_icmp(&[0x08]);
        assert!(result.is_err());
    }

    #[test]
    fn test_server_config_default() {
        let cfg = ServerConfig::default();
        assert_eq!(cfg.listen_addr, "0.0.0.0:20000");
        assert_eq!(cfg.node_id, 1);
        assert_eq!(cfg.max_clients, 1024);
        assert_eq!(cfg.max_frame_size, 65536);
    }

    #[test]
    fn test_client_connection_idle() {
        let mut client = ClientConnection::new(1, "10.0.0.1:40000".parse().unwrap(), 1);
        // Just created — should not be idle with any non-zero timeout
        assert!(!client.is_idle(Duration::from_millis(100)));
        std::thread::sleep(Duration::from_millis(10));
        client.touch();
        // After touch, should still not be idle with 1s timeout
        assert!(!client.is_idle(Duration::from_secs(1)));
    }

    #[test]
    fn test_switcher_stats() {
        let mut sw = VirtualEthernetSwitcher::new(1);
        sw.register_client(1, "10.0.0.1:40000".parse().unwrap())
            .unwrap();

        let stats = sw.stats();
        assert_eq!(stats.client_count, 1);
        assert_eq!(stats.node_id, 1);
    }

    #[test]
    fn test_cache_hit_ratio() {
        let mut cache = VirtualEthernetNamespaceCache::new();
        cache.insert(1, vec![0x01]).unwrap();
        let _ = cache.get(&1);
        let _ = cache.get(&2);
        let _ = cache.get(&1);
        let _ = cache.get(&3);
        assert_eq!(cache.hits(), 2);
        assert_eq!(cache.misses(), 2);
        assert!((cache.hit_ratio() - 0.5).abs() < 0.001);
    }

    #[test]
    fn test_remaining_ttl() {
        let mut cache = VirtualEthernetNamespaceCache::with_options(Duration::from_secs(60), 100);
        cache.insert(1, vec![0x01]).unwrap();
        let ttl = cache.remaining_ttl(&1);
        assert!(ttl.is_some());
        assert!(ttl.unwrap().as_secs() <= 60);

        assert!(cache.remaining_ttl(&999).is_none());
    }

    #[test]
    fn test_remove_expired_nat() {
        let mut sw = VirtualEthernetSwitcher::with_capacity(1, 1024, Duration::from_millis(10));
        sw.register_client(1, "10.0.0.1:40000".parse().unwrap())
            .unwrap();
        sw.add_nat_entry(
            0x0A000001,
            12345,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            1,
        );
        assert_eq!(sw.nat_count(), 1);

        std::thread::sleep(Duration::from_millis(20));
        let removed = sw.remove_expired_nat();
        assert_eq!(removed, 1);
        assert_eq!(sw.nat_count(), 0);
    }
}
