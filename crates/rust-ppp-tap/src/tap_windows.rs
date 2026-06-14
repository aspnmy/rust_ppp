//! Windows TUN implementation using the `wintun` crate.
//!
//! wintun only supports TUN (Layer 3) mode.  The wintun receive API is blocking,
//! so we offload reads onto `tokio::task::spawn_blocking`.

use super::*;
use async_trait::async_trait;
use std::sync::Arc;
use wintun::{Adapter, Session};

/// Concrete TUN device on Windows.
pub struct TapDevice {
    adapter_name: String,
    /// wintun session behind an Arc (required by the crate's API).
    session: Arc<Session>,
    mtu: usize,
}

// Safety: Arc<Session> is Send + Sync.
unsafe impl Send for TapDevice {}
unsafe impl Sync for TapDevice {}

#[async_trait]
impl ITap for TapDevice {
    async fn read(&self, buf: &mut [u8]) -> Result<usize> {
        // We use try_receive in a polling loop inside spawn_blocking.
        // An alternative is receive_blocking which blocks the OS thread.
        let session = self.session.clone();
        let pkt = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            loop {
                match session.try_receive() {
                    Ok(Some(packet)) => {
                        let data = packet.bytes().to_vec();
                        // Packet is released on drop
                        drop(packet);
                        return Ok(data);
                    }
                    Ok(None) => {
                        // No packet available -- busy-poll briefly then yield.
                        // In production, use receive_blocking or a select-based
                        // approach with the read wait event.
                        std::thread::yield_now();
                        continue;
                    }
                    Err(e) => {
                        return Err(TapError::Device(format!("wintun receive error: {e}")));
                    }
                }
            }
        })
        .await
        .map_err(|e| TapError::Device(format!("blocking task panicked: {e}")))??;

        let n = pkt.len();
        if n > buf.len() {
            return Err(TapError::BufferTooSmall(n));
        }
        buf[..n].copy_from_slice(&pkt);
        Ok(n)
    }

    async fn write(&self, buf: &[u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // wintun::MAX_PACKET_SIZE doesn't exist; allocate with the required size.
        let size = buf.len() as u16;
        let session = self.session.clone();
        let data = buf.to_vec();

        tokio::task::spawn_blocking(move || -> Result<usize> {
            let mut packet = session
                .allocate_send_packet(size)
                .map_err(|e| TapError::Device(format!("wintun alloc packet failed: {e}")))?;
            packet.bytes_mut().copy_from_slice(&data);
            session.send_packet(packet);
            Ok(data.len())
        })
        .await
        .map_err(|e| TapError::Device(format!("blocking task panicked: {e}")))?
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn name(&self) -> &str {
        &self.adapter_name
    }
}

/// Build a wintun adapter.
///
/// wintun only supports TUN (Layer 3) mode.  If `builder.tap` is `true`,
/// [`TapError::NotSupported`] is returned.
pub(super) async fn build_tap(builder: &TapBuilder) -> Result<Box<dyn ITap>> {
    if builder.tap {
        return Err(TapError::NotSupported);
    }

    let name = if builder.name.is_empty() {
        "rust-ppp2".to_string()
    } else {
        builder.name.clone()
    };

    // Load the wintun DLL (must be available in the search path).
    let wintun = unsafe { wintun::load() }
        .map_err(|e| TapError::Device(format!("failed to load wintun.dll: {e}")))?;

    // Try to open an existing adapter first; create if it doesn't exist.
    let adapter: Arc<Adapter> = match Adapter::open(&wintun, &name) {
        Ok(a) => a,
        Err(_) => Adapter::create(&wintun, &name, "Wintun", None)
            .map_err(|e| TapError::Device(format!("failed to create wintun adapter: {e}")))?,
    };

    // Set MTU if configured.
    if builder.mtu != 1500 {
        adapter
            .set_mtu(builder.mtu)
            .map_err(|e| TapError::Device(format!("failed to set MTU: {e}")))?;
    }

    // Set IP address if configured.
    if let Some(ip) = builder.ip {
        adapter
            .set_address(ip)
            .map_err(|e| TapError::Device(format!("failed to set IP address: {e}")))?;
    }

    // Start a session with the default ring capacity.
    let session: Arc<Session> = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| TapError::Device(format!("failed to start wintun session: {e}")))?,
    );

    tracing::info!("created wintun adapter: name={name}, mtu={}", builder.mtu);

    Ok(Box::new(TapDevice {
        adapter_name: name,
        session,
        mtu: builder.mtu,
    }))
}
