//! # rust-ppp-core
//!
//! Core types, configuration, and cryptography primitives for rust_ppp2.

pub mod config;
pub mod crypto;
pub mod types;

// Re-exports for convenient use by dependents.
pub use config::AppConfiguration;
pub use crypto::{delta_decode, delta_encode, derive_key, random_iv, shuffle_data, unshuffle_data};
pub use crypto::{CipherKind, Ciphertext, CryptoError};
pub use types::{htonl, htons, ntohl, ntohs};
pub use types::{Buffer, Int128, Stopwatch};
