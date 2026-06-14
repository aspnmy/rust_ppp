//! Unix (Linux / macOS) TUN/TAP implementation using the `tun` crate.

use super::*;
use async_trait::async_trait;
use tun::AbstractDevice;

/// Concrete TUN/TAP device on Linux and macOS.
///
/// Wraps a `tun::AsyncDevice` which implements tokio's `AsyncRead` / `AsyncWrite`.
pub struct TapDevice {
    dev: tokio::sync::Mutex<tun::AsyncDevice>,
    mtu: usize,
    name: String,
}

unsafe impl Send for TapDevice {}
unsafe impl Sync for TapDevice {}

#[async_trait]
impl ITap for TapDevice {
    async fn read(&self, buf: &mut [u8]) -> Result<usize> {
        use tokio::io::AsyncReadExt;
        let mut dev = self.dev.lock().await;
        let n = dev.read(buf).await.map_err(TapError::Io)?;
        Ok(n)
    }

    async fn write(&self, buf: &[u8]) -> Result<usize> {
        use tokio::io::AsyncWriteExt;
        let mut dev = self.dev.lock().await;
        let n = dev.write(buf).await.map_err(TapError::Io)?;
        Ok(n)
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn name(&self) -> &str {
        &self.name
    }
}

/// Build a TUN/TAP device using the `tun` crate (v0.8.x API).
pub(super) async fn build_tap(builder: &TapBuilder) -> Result<Box<dyn ITap>> {
    let mut config = tun::Configuration::default();

    // Set device name if provided
    if !builder.name.is_empty() {
        config.tun_name(&builder.name);
    }

    // Set MTU
    config.mtu(builder.mtu as u16);

    // TAP (L2) vs TUN (L3) — set layer on Linux for TAP mode
    #[cfg(target_os = "linux")]
    {
        if builder.tap {
            config.layer(tun::Layer::L2);
        }
        config.up();
    }

    #[cfg(target_os = "macos")]
    {
        if builder.tap {
            return Err(TapError::NotSupported);
        }
        config.up();
    }

    // Set IP address if provided
    if let Some(ip) = builder.ip {
        config.address(ip);
    }
    if let Some(mask) = builder.mask {
        config.netmask(mask);
    }

    // Create the async device
    let dev = tun::create_as_async(&config)
        .map_err(|e| TapError::Device(format!("failed to create TUN device: {e}")))?;

    let name = dev
        .tun_name()
        .map_err(|e| TapError::Device(format!("failed to get TUN device name: {e}")))?;
    tracing::info!("created TUN/TAP device: name={name}, mtu={}", builder.mtu);

    Ok(Box::new(TapDevice {
        dev: tokio::sync::Mutex::new(dev),
        mtu: builder.mtu,
        name,
    }))
}
