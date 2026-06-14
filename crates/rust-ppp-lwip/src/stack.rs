//! Core TCP/IP stack wrapping smoltcp `Interface` + `SocketSet`.
//!
//! Provides a virtual PPP device and a thread-safe `LwipStack` that manages
//! the interface, device, and socket collection.

use crate::error::{LwipError, Result};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpCidr, Ipv4Address, Ipv4Cidr};
use std::collections::VecDeque;
use std::sync::Mutex;

/// Opaque handle identifying an added interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InterfaceId(u8);

// ============================================================================
// Virtual PPP Device
// ============================================================================

/// A virtual network device for PPP (IP medium).
///
/// Ingress packets are fed via `feed()`; egress packets are collected
/// via `pop_tx()`.
struct PppDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl PppDevice {
    fn new(mtu: usize) -> Self {
        PppDevice {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }

    fn feed(&mut self, packet: Vec<u8>) {
        self.rx_queue.push_back(packet);
    }

    fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }

    #[allow(dead_code)]
    fn rx_len(&self) -> usize {
        self.rx_queue.len()
    }

    #[allow(dead_code)]
    fn tx_len(&self) -> usize {
        self.tx_queue.len()
    }
}

struct PppRxToken {
    buffer: Vec<u8>,
}

impl RxToken for PppRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.buffer)
    }
}

struct PppTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    mtu: usize,
}

impl<'a> TxToken for PppTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = Vec::with_capacity(len.min(self.mtu));
        buffer.resize(len, 0);
        let result = f(&mut buffer);
        self.queue.push_back(buffer);
        result
    }
}

impl Device for PppDevice {
    type RxToken<'a> = PppRxToken;
    type TxToken<'a> = PppTxToken<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = self.mtu;
        caps.medium = Medium::Ip;
        caps
    }

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buffer = self.rx_queue.pop_front()?;
        let rx = PppRxToken { buffer };
        let tx = PppTxToken {
            queue: &mut self.tx_queue,
            mtu: self.mtu,
        };
        Some((rx, tx))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(PppTxToken {
            queue: &mut self.tx_queue,
            mtu: self.mtu,
        })
    }
}

// ============================================================================
// LwipStack
// ============================================================================

/// A thread-safe TCP/IP stack wrapping smoltcp.
///
/// * Uses a virtual IP-medium device (no Ethernet framing).
/// * Owns one `Interface` and one `SocketSet`.
/// * All state is protected by an internal `Mutex`.
pub struct LwipStack {
    inner: Mutex<LwipStackCore>,
}

pub(crate) struct LwipStackCore {
    pub(crate) iface: Interface,
    device: LwipStackDevice,
    pub(crate) sockets: SocketSet<'static>,
}

struct LwipStackDevice {
    ppp: PppDevice,
}

impl LwipStack {
    /// Create a new `LwipStack` with the given MTU.
    pub fn new(mtu: usize) -> Self {
        let mut device = PppDevice::new(mtu);
        let config = Config::new(HardwareAddress::Ip);
        let iface = Interface::new(config, &mut device, Instant::ZERO);
        let sockets = SocketSet::new(vec![]);

        LwipStack {
            inner: Mutex::new(LwipStackCore {
                iface,
                device: LwipStackDevice { ppp: device },
                sockets,
            }),
        }
    }

    /// Add an IP interface with the given address, gateway, netmask, and MTU.
    pub fn add_interface(
        &mut self,
        ip: Ipv4Address,
        gateway: Ipv4Address,
        mask: Ipv4Address,
        mtu: usize,
    ) -> Result<InterfaceId> {
        let mut core = self
            .inner
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;

        let prefix_len = mask_to_prefix_len(mask);

        // Add IP address
        core.iface.update_ip_addrs(|addrs| {
            if addrs
                .iter()
                .any(|a| matches!(a, IpCidr::Ipv4(c) if c.address() == ip))
            {
                return;
            }
            let cidr = Ipv4Cidr::new(ip, prefix_len);
            if let Err(e) = addrs.push(IpCidr::Ipv4(cidr)) {
                tracing::warn!("failed to add IP address: {:?}", e);
            }
        });

        // Add default route via gateway
        if gateway != Ipv4Address::UNSPECIFIED && gateway != ip {
            core.iface.routes_mut().add_default_ipv4_route(gateway).ok();
        }

        core.device.ppp.mtu = mtu;
        Ok(InterfaceId(0))
    }

    /// Drive the stack: process incoming packets, handle timers, and send
    /// queued outbound packets.
    ///
    /// Returns `true` if any socket readiness might have changed.
    pub fn poll(&mut self) -> Result<bool> {
        let mut core = self
            .inner
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;

        let now = Instant::now();
        // Use raw pointers to break the borrow checker limitation:
        // Interface::poll needs &mut Interface, &mut Device, &mut SocketSet
        // simultaneously, all fields of the same struct.
        let iface_ptr: *mut Interface = &mut core.iface;
        let device_ptr: *mut PppDevice = &mut core.device.ppp;
        let sockets_ptr: *mut SocketSet<'_> = &mut core.sockets;

        // SAFETY: The Mutex ensures exclusive access. The pointers are
        // derived from non-overlapping fields of the same struct.
        let result = unsafe { (*iface_ptr).poll(now, &mut *device_ptr, &mut *sockets_ptr) };
        Ok(result)
    }

    /// Feed an incoming IP packet into the stack.
    pub fn feed(&mut self, packet: Vec<u8>) -> Result<()> {
        let mut core = self
            .inner
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;
        core.device.ppp.feed(packet);
        Ok(())
    }

    /// Pop a transmitted IP packet from the stack's egress queue.
    pub fn pop_tx(&mut self) -> Result<Option<Vec<u8>>> {
        let mut core = self
            .inner
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;
        Ok(core.device.ppp.pop_tx())
    }

    /// Read-only access to the inner `Interface`.
    pub fn with_interface<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&Interface) -> R,
    {
        let core = self
            .inner
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;
        Ok(f(&core.iface))
    }

    /// Execute a closure with mutable access to the inner core.
    pub(crate) fn with_core_mut<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut LwipStackCore) -> R,
    {
        let mut core = self
            .inner
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;
        Ok(f(&mut core))
    }

    /// Execute a closure with read-only access to the inner core.
    #[allow(dead_code)]
    pub(crate) fn with_core<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&LwipStackCore) -> R,
    {
        let core = self
            .inner
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;
        Ok(f(&core))
    }

    // ------------------------------------------------------------------
    // SocketSet helpers (used by LwipSocket)
    // ------------------------------------------------------------------

    pub(crate) fn socket_add<T: smoltcp::socket::AnySocket<'static>>(
        core: &mut LwipStackCore,
        socket: T,
    ) -> SocketHandle {
        core.sockets.add(socket)
    }

    pub(crate) fn socket_get_mut<T: smoltcp::socket::AnySocket<'static>>(
        core: &mut LwipStackCore,
        handle: SocketHandle,
    ) -> &mut T {
        core.sockets.get_mut(handle)
    }

    #[allow(dead_code)]
    pub(crate) fn socket_get<T: smoltcp::socket::AnySocket<'static>>(
        core: &LwipStackCore,
        handle: SocketHandle,
    ) -> &T {
        core.sockets.get(handle)
    }

    #[allow(dead_code)]
    pub(crate) fn socket_remove(
        core: &mut LwipStackCore,
        handle: SocketHandle,
    ) -> smoltcp::socket::Socket<'static> {
        core.sockets.remove(handle)
    }

    /// Poll with a timestamp and return whether socket readiness changed.
    #[allow(dead_code)]
    pub(crate) fn poll_core(core: &mut LwipStackCore, timestamp: Instant) -> bool {
        let iface_ptr: *mut Interface = &mut core.iface;
        let device_ptr: *mut PppDevice = &mut core.device.ppp;
        let sockets_ptr: *mut SocketSet<'_> = &mut core.sockets;
        unsafe { (*iface_ptr).poll(timestamp, &mut *device_ptr, &mut *sockets_ptr) }
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn mask_to_prefix_len(mask: Ipv4Address) -> u8 {
    let bytes = mask.as_bytes();
    bytes.iter().map(|&b| b.leading_ones() as u8).sum()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::Ipv4Address;

    #[test]
    fn test_mask_conversion() {
        assert_eq!(mask_to_prefix_len(Ipv4Address::new(255, 255, 255, 0)), 24);
        assert_eq!(mask_to_prefix_len(Ipv4Address::new(255, 255, 0, 0)), 16);
        assert_eq!(mask_to_prefix_len(Ipv4Address::new(255, 0, 0, 0)), 8);
        assert_eq!(mask_to_prefix_len(Ipv4Address::new(0, 0, 0, 0)), 0);
        assert_eq!(mask_to_prefix_len(Ipv4Address::new(255, 255, 255, 255)), 32);
    }

    #[test]
    fn test_stack_create_and_add_interface() {
        let mut stack = LwipStack::new(1500);
        let iface_id = stack
            .add_interface(
                Ipv4Address::new(10, 0, 0, 1),
                Ipv4Address::new(10, 0, 0, 254),
                Ipv4Address::new(255, 255, 255, 0),
                1500,
            )
            .expect("add_interface should succeed");
        assert_eq!(iface_id, InterfaceId(0));

        stack
            .with_interface(|iface| {
                let addrs = iface.ip_addrs();
                assert!(
                    addrs.iter().any(|a| {
                        matches!(a, IpCidr::Ipv4(c) if c.address() == Ipv4Address::new(10, 0, 0, 1))
                    }),
                    "IP address not found"
                );
            })
            .expect("with_interface should succeed");
    }

    #[test]
    fn test_device_queue_operations() {
        let mut device = PppDevice::new(1500);
        assert_eq!(device.rx_len(), 0);
        assert_eq!(device.tx_len(), 0);

        device.feed(vec![0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 1]);
        assert_eq!(device.rx_len(), 1);

        let popped = device.pop_tx();
        assert!(popped.is_none());

        assert_eq!(device.rx_len(), 1);
    }

    #[test]
    fn test_poll_empty_stack() {
        let mut stack = LwipStack::new(1500);
        let result = stack.poll().expect("poll should not fail");
        assert!(!result);
    }
}
