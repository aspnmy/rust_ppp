//! # rust-ppp-tap
//!
//! Cross-platform TUN/TAP virtual ethernet adapter abstraction.
//!
//! Provides a unified [`ITap`] trait and platform-specific implementations:
//!
//! | Platform | Backend | Type |
//! |----------|---------|------|
//! | Linux    | `tun` crate | `AsyncDevice` |
//! | macOS    | `tun` crate | utun |
//! | Windows  | `wintun` crate | Wintun adapter |
//! | Other    | [`NullTap`] | No-op / error |

use async_trait::async_trait;
use std::net::Ipv4Addr;
use thiserror::Error;

// ─── Error type ─────────────────────────────────────────────────────────────

/// Errors that can occur during TAP device operations.
#[derive(Debug, Error)]
pub enum TapError {
    /// Underlying IO error.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Platform-specific device error.
    #[error("TAP device error: {0}")]
    Device(String),

    /// TAP mode is not supported on this platform.
    #[error("TAP mode is not supported on this platform")]
    NotSupported,

    /// Supplied buffer is too small for the next packet.
    #[error("buffer too small: need at least {0} bytes")]
    BufferTooSmall(usize),

    /// Configuration error.
    #[error("configuration error: {0}")]
    Config(String),
}

/// Convenience alias for `Result<T, TapError>`.
pub type Result<T> = std::result::Result<T, TapError>;

// ─── ITap trait ─────────────────────────────────────────────────────────────

/// Unified cross-platform TUN/TAP device interface.
///
/// Each platform provides a concrete implementation via [`TapBuilder::build`].
#[async_trait]
pub trait ITap: Send + Sync {
    /// Read a packet into `buf`. Returns the number of bytes actually read.
    async fn read(&self, buf: &mut [u8]) -> Result<usize>;

    /// Write a packet from `buf`. Returns the number of bytes actually written.
    async fn write(&self, buf: &[u8]) -> Result<usize>;

    /// Returns the MTU (Maximum Transmission Unit) in bytes.
    fn mtu(&self) -> usize;

    /// Returns the OS-level interface name (e.g. `"tap0"`, `"utun4"`, `"\\.\WINTUN"`).
    fn name(&self) -> &str;
}

// ─── TapBuilder ─────────────────────────────────────────────────────────────

/// Builder for creating a TUN/TAP device.
///
/// # Examples
///
/// ```ignore
/// let tap = TapBuilder::new()
///     .name("ppp0")
///     .mtu(1500)
///     .tap(false)       // TUN mode (L3, default)
///     .ip("10.0.0.1".parse().ok())
///     .mask("255.255.255.0".parse().ok())
///     .build()
///     .await?;
/// ```
#[derive(Debug, Clone)]
pub struct TapBuilder {
    name: String,
    mtu: usize,
    tap: bool,
    ip: Option<Ipv4Addr>,
    mask: Option<Ipv4Addr>,
}

impl Default for TapBuilder {
    fn default() -> Self {
        Self {
            name: String::new(),
            mtu: 1500,
            tap: false,
            ip: None,
            mask: None,
        }
    }
}

impl TapBuilder {
    /// Create a new builder with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the device name. An empty string lets the platform choose a name.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Set the MTU (default: 1500).
    pub fn mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu;
        self
    }

    /// Set TAP mode (`true`) vs TUN mode (`false`, the default).
    ///
    /// TAP devices operate at Layer 2 (Ethernet frames).
    /// TUN devices operate at Layer 3 (IP packets).
    /// Not all platforms support TAP mode.
    pub fn tap(mut self, tap: bool) -> Self {
        self.tap = tap;
        self
    }

    /// Set the interface IPv4 address.
    pub fn ip(mut self, ip: Option<Ipv4Addr>) -> Self {
        self.ip = ip;
        self
    }

    /// Set the interface netmask.
    pub fn mask(mut self, mask: Option<Ipv4Addr>) -> Self {
        self.mask = mask;
        self
    }

    /// Build the TUN/TAP device.
    ///
    /// Returns a boxed platform-specific [`ITap`] implementation.
    pub async fn build(&self) -> Result<Box<dyn ITap>> {
        build_tap(self).await
    }
}

// ─── Platform dispatch ──────────────────────────────────────────────────────
// Each cfg selects exactly one `tap_impl` module.

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tap_unix.rs"]
mod tap_impl;

#[cfg(target_os = "windows")]
#[path = "tap_windows.rs"]
mod tap_impl;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
#[path = "tap_null.rs"]
mod tap_impl;

use tap_impl::build_tap;

// ─── Re-exports ─────────────────────────────────────────────────────────────

/// The platform-specific concrete tap device type.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use tap_impl::TapDevice as NativeTap;

/// The platform-specific concrete tap device type (Windows).
#[cfg(target_os = "windows")]
pub use tap_impl::TapDevice as NativeTap;

/// No-op device returned on unsupported platforms.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub use tap_impl::NullTap;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub use tap_impl::NullTap as NativeTap;

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tap_builder_defaults() {
        let b = TapBuilder::new();
        assert_eq!(b.mtu, 1500);
        assert!(!b.tap);
        assert!(b.name.is_empty());
        assert!(b.ip.is_none());
        assert!(b.mask.is_none());
    }

    #[test]
    fn test_tap_builder_configure() {
        let b = TapBuilder::new()
            .name("ppp0")
            .mtu(9000)
            .tap(true)
            .ip("10.0.0.1".parse().ok())
            .mask("255.255.255.0".parse().ok());

        assert_eq!(b.name, "ppp0");
        assert_eq!(b.mtu, 9000);
        assert!(b.tap);
        assert_eq!(b.ip, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(b.mask, Some("255.255.255.0".parse().unwrap()));
    }
}
