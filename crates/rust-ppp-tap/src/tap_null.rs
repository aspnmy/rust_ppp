//! Fallback no-op TUN/TAP implementation for unsupported platforms.
//!
//! All operations return [`TapError::NotSupported`].

use super::*;
use async_trait::async_trait;

/// No-op tap device that always returns errors.
///
/// Used on platforms that do not have a TUN/TAP backend implementation.
pub struct NullTap;

unsafe impl Send for NullTap {}
unsafe impl Sync for NullTap {}

#[async_trait]
impl ITap for NullTap {
    async fn read(&self, _buf: &mut [u8]) -> Result<usize> {
        Err(TapError::NotSupported)
    }

    async fn write(&self, _buf: &[u8]) -> Result<usize> {
        Err(TapError::NotSupported)
    }

    fn mtu(&self) -> usize {
        0
    }

    fn name(&self) -> &str {
        "null"
    }
}

/// Build a [`NullTap`] device.
pub(super) async fn build_tap(_builder: &TapBuilder) -> Result<Box<dyn ITap>> {
    Err(TapError::NotSupported)
}
