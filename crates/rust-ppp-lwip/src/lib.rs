//! `rust-ppp-lwip` — lwIP-compatible embedded TCP/IP stack based on smoltcp.
//!
//! This crate provides a lightweight, thread-safe TCP/IP stack suitable for
//! PPP-based VPN applications. It wraps [smoltcp] with APIs modelled after
//! lwIP's netconn / raw socket interfaces.
//!
//! # Modules
//!
//! * [`error`] — `LwipError` type using `thiserror`.
//! * [`stack`] — `LwipStack`: wraps smoltcp `Interface` + `SocketSet`.
//! * [`socket`] — `LwipSocket`: polling-based TCP socket abstraction.
//! * [`frame`] — Frame-level helpers: checksums, IP/UDP/ICMP parse/build,
//!   fragmentation and reassembly.

pub mod error;
pub mod frame;
pub mod socket;
pub mod stack;

// ---------------------------------------------------------------------------
// Re-exports for convenience
// ---------------------------------------------------------------------------

pub use error::{LwipError, Result as LwipResult};
pub use socket::LwipSocket;
pub use stack::{InterfaceId, LwipStack};

// Re-export key smoltcp types that are part of our public API.
pub use smoltcp::time::Instant;
pub use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address, Ipv6Address};
