//! # rust-ppp-transport
//!
//! Transmission layer for PPP PRIVATE NETWORK 2.
//!
//! Provides abstract and concrete transports:
//!
//! * [`ITransmission`] — abstract async transport trait
//! * [`UdpTransmission`] — UDP datagram transport
//! * [`TcpTransmission`] — TCP stream transport with length-delimited framing
//! * [`WebSocketTransmission`] — WebSocket transport (WS / WSS)
//! * [`Aggligator`] — UDP multi-path aggregator with health checking
//! * [`Mux`] — connection multiplexer over a single transport
//!
//! All transports implement [`ITransmission`] and can be used polymorphically.

pub mod aggligator;
pub mod mux;
pub mod tcp;
pub mod transmission;
pub mod udp;
pub mod ws;

// Re-exports for convenient use.
pub use aggligator::{Aggligator, PathState};
pub use mux::{Mux, MuxConfig, MuxStream, StreamId};
pub use tcp::{TcpListenerTransport, TcpReader, TcpTransmission, TcpWriter};
pub use transmission::{ITransmission, Result, TransmissionStats, TransportError};
pub use udp::UdpTransmission;
pub use ws::{WebSocketListener, WebSocketTransmission};
