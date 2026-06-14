//! # ITransmission trait and associated types
//!
//! Defines the abstract transmission interface used by all transports
//! (UDP, TCP, WebSocket, Aggligator, Mux).
//!
//! Uses manual `Pin<Box<dyn Future>>` return types to avoid the
//! `async-trait` crate dependency.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

// ─── Result alias ───────────────────────────────────────────────────────────

/// Convenience alias using the crate-level error type.
pub type Result<T> = std::result::Result<T, TransportError>;

// ─── TransportError ─────────────────────────────────────────────────────────

/// Unified error type for all transport operations.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// Wrapped `std::io::Error`.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// The transport connection has been closed.
    #[error("Connection closed")]
    ConnectionClosed,

    /// Invalid internal state.
    #[error("Invalid state: {0}")]
    InvalidState(String),

    /// Protocol-level error (framing, unexpected data, etc.).
    #[error("Protocol error: {0}")]
    Protocol(String),

    /// Operation timed out.
    #[error("Timeout")]
    Timeout,

    /// WebSocket-specific error.
    #[error("WebSocket error: {0}")]
    WebSocket(String),

    /// DNS resolution failure.
    #[error("DNS error: {0}")]
    Dns(String),

    /// Aggligator-specific error.
    #[error("Aggligator error: {0}")]
    Aggligator(String),

    /// Multiplexer-specific error.
    #[error("Mux error: {0}")]
    Mux(String),

    /// TLS / native-tls error.
    #[error("TLS error: {0}")]
    Tls(String),
}

impl TransportError {
    /// Returns `true` if the error indicates the connection is permanently lost.
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            TransportError::ConnectionClosed | TransportError::Io(_) | TransportError::Tls(_)
        )
    }
}

// ─── TransmissionStats ──────────────────────────────────────────────────────

/// Statistics counters for a transport connection.
#[derive(Debug, Clone, Default)]
pub struct TransmissionStats {
    /// Total bytes sent (payload, before framing overhead).
    pub bytes_sent: u64,
    /// Total bytes received (payload, after framing).
    pub bytes_received: u64,
    /// Total packets / frames sent.
    pub packets_sent: u64,
    /// Total packets / frames received.
    pub packets_received: u64,
    /// Total error count (timeouts, protocol violations, etc.).
    pub errors: u64,
}

impl TransmissionStats {
    /// Reset all counters to zero.
    pub fn reset(&mut self) {
        self.bytes_sent = 0;
        self.bytes_received = 0;
        self.packets_sent = 0;
        self.packets_received = 0;
        self.errors = 0;
    }

    /// Merge another stats struct into this one (additive).
    pub fn merge(&mut self, other: &TransmissionStats) {
        self.bytes_sent += other.bytes_sent;
        self.bytes_received += other.bytes_received;
        self.packets_sent += other.packets_sent;
        self.packets_received += other.packets_received;
        self.errors += other.errors;
    }
}

impl fmt::Display for TransmissionStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TX {}B/{}pkts RX {}B/{}pkts err {}",
            self.bytes_sent,
            self.packets_sent,
            self.bytes_received,
            self.packets_received,
            self.errors,
        )
    }
}

// ─── ITransmission trait ────────────────────────────────────────────────────

/// Abstract asynchronous transport interface.
///
/// Each implementation owns its internal state (typically behind `Arc<…>`) so
/// that `&self` methods can return `'static` futures without borrowing issues.
///
/// # Lifetime note
///
/// Because we avoid the `async-trait` macro, `read` and `write` take / return
/// owned `Vec<u8>` rather than borrowing a `&mut [u8]`. Callers who already
/// have a mutable buffer can swap / reuse via `Vec::clear()` / `Vec::resize()`.
pub trait ITransmission: Send + Sync {
    /// Open / connect the transport.
    ///
    /// For connection-oriented transports (TCP, WebSocket) this establishes the
    /// connection. For connectionless transports (UDP) this is typically a no-op
    /// that binds the socket.
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>>;

    /// Close the transport and release resources.
    fn close(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>>;

    /// Read a single frame / datagram from the transport.
    ///
    /// Returns the received payload as an owned `Vec<u8>`.
    fn read(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send>>;

    /// Write a single frame / datagram to the transport.
    ///
    /// Returns the number of bytes written (which may be less than `buf.len()`
    /// only on partial writes).
    fn write(&self, buf: Vec<u8>) -> Pin<Box<dyn Future<Output = Result<usize>> + Send>>;

    /// Snapshot of current transmission statistics.
    fn statistics(&self) -> TransmissionStats;
}

// ─── Helper: Boxed future constructor ───────────────────────────────────────

/// Convenience: wrap a future into a pinned box.
///
/// Usage: `boxed!(async move { ... })`
#[macro_export]
macro_rules! boxed {
    ($expr:expr) => {
        Box::pin($expr)
    };
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stats_default() {
        let s = TransmissionStats::default();
        assert_eq!(s.bytes_sent, 0);
        assert_eq!(s.bytes_received, 0);
    }

    #[test]
    fn test_stats_merge() {
        let mut a = TransmissionStats {
            bytes_sent: 100,
            bytes_received: 200,
            packets_sent: 10,
            packets_received: 20,
            errors: 1,
        };
        let b = TransmissionStats {
            bytes_sent: 50,
            bytes_received: 60,
            packets_sent: 5,
            packets_received: 6,
            errors: 0,
        };
        a.merge(&b);
        assert_eq!(a.bytes_sent, 150);
        assert_eq!(a.packets_received, 26);
        assert_eq!(a.errors, 1);
    }

    #[test]
    fn test_stats_reset() {
        let mut s = TransmissionStats {
            bytes_sent: 100,
            ..Default::default()
        };
        s.reset();
        assert_eq!(s.bytes_sent, 0);
    }

    #[test]
    fn test_error_fatal() {
        assert!(TransportError::ConnectionClosed.is_fatal());
        assert!(TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset"
        ))
        .is_fatal());
        assert!(!TransportError::Timeout.is_fatal());
        assert!(!TransportError::Protocol("bad frame".into()).is_fatal());
    }
}
