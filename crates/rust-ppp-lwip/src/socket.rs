//! Socket abstraction matching the lwIP netconn API.
//!
//! Provides a polling-based `LwipSocket` that can be driven by the caller
//! via repeated `poll()` calls on the parent `LwipStack`.

use crate::error::{LwipError, Result};
use crate::stack::LwipStack;
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{self, Socket as TcpSocket};
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};
use std::sync::{Arc, Mutex};

/// Buffer size for TCP socket storage (64 KiB per direction).
const TCP_BUFFER_SIZE: usize = 65536;

/// Internal state of the LwipSocket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum LwipSocketState {
    Closed,
    Listening(u16),
    Connecting,
    Connected,
    Closing,
}

/// A polling-based TCP socket that mimics the lwIP netconn API.
///
/// # Usage
///
/// 1. Create a `LwipSocket` with a reference to a `LwipStack`.
/// 2. Call `bind()` and `listen()` for a server socket, or `connect()` for a client.
/// 3. Drive the stack with `stack.poll()`, then call `accept()` / `send()` / `recv()`.
///
/// # Notes
///
/// * `send()` / `recv()` return `Err(LwipError::WouldBlock)` when no data is available.
/// * `accept()` returns `Err(LwipError::WouldBlock)` when no connection is pending.
pub struct LwipSocket {
    /// Handle to the underlying smoltcp TCP socket.
    handle: Option<SocketHandle>,
    /// Reference to the parent stack.
    stack: Arc<Mutex<LwipStack>>,
    /// High-level socket state.
    state: LwipSocketState,
    /// Local port (for re-binding if accept takes over).
    local_port: u16,
}

impl LwipSocket {
    /// Create a new `LwipSocket` associated with the given `LwipStack`.
    pub fn new(stack: Arc<Mutex<LwipStack>>) -> Self {
        LwipSocket {
            handle: None,
            stack,
            state: LwipSocketState::Closed,
            local_port: 0,
        }
    }

    /// Bind the socket to the given local (address, port) pair.
    pub fn bind(&mut self, endpoint: (IpAddress, u16)) -> Result<()> {
        if self.state != LwipSocketState::Closed {
            return Err(LwipError::SocketInUse);
        }

        let (_addr, port) = endpoint;
        if port == 0 {
            return Err(LwipError::BindFailed("port must not be zero".into()));
        }

        self.local_port = port;
        self.state = LwipSocketState::Listening(port);
        Ok(())
    }

    /// Start listening for incoming connections.
    ///
    /// The socket must have been previously bound via `bind()`.
    /// `backlog` is currently ignored (smoltcp uses buffer capacity).
    pub fn listen(&mut self, _backlog: usize) -> Result<()> {
        if !matches!(self.state, LwipSocketState::Listening(_)) {
            return Err(LwipError::NotListening);
        }

        let port = self.local_port;

        let stack = self
            .stack
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;

        let mut listen_result = Ok(());
        let mut new_handle = None;

        let _ = stack.with_core_mut(|core| {
            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]);
            let mut tcp_socket = TcpSocket::new(rx_buf, tx_buf);

            let listen_endpoint = IpListenEndpoint { addr: None, port };

            match tcp_socket.listen(listen_endpoint) {
                Ok(()) => {
                    let handle = LwipStack::socket_add(core, tcp_socket);
                    new_handle = Some(handle);
                }
                Err(e) => {
                    listen_result = Err(LwipError::BindFailed(format!("listen failed: {:?}", e)));
                }
            }
        });

        self.handle = new_handle;
        listen_result?;
        self.state = LwipSocketState::Listening(port);
        Ok(())
    }

    /// Accept an incoming connection.
    ///
    /// Returns the new `LwipSocket` for the connection and the remote endpoint.
    /// Call `stack.poll()` before this to ensure the stack has processed
    /// incoming packets.
    pub fn accept(&mut self) -> Result<(Self, (IpAddress, u16))> {
        let handle = self.handle.ok_or(LwipError::NotListening)?;

        let stack = self
            .stack
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;

        let mut accept_result: std::result::Result<
            (SocketHandle, SocketHandle, (IpAddress, u16)),
            LwipError,
        > = Err(LwipError::WouldBlock);

        let _ = stack.with_core_mut(|core| {
            let socket: &mut TcpSocket = LwipStack::socket_get_mut(core, handle);

            if socket.state() != tcp::State::Established {
                return;
            }

            let remote = match socket.remote_endpoint() {
                Some(ep) => (ep.addr, ep.port),
                None => return,
            };

            // Create a new listening socket to accept further connections
            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]);
            let mut new_listener = TcpSocket::new(rx_buf, tx_buf);

            let listen_endpoint = IpListenEndpoint {
                addr: None,
                port: self.local_port,
            };

            match new_listener.listen(listen_endpoint) {
                Ok(()) => {
                    let new_handle = LwipStack::socket_add(core, new_listener);
                    accept_result = Ok((handle, new_handle, remote));
                }
                Err(e) => {
                    accept_result =
                        Err(LwipError::BindFailed(format!("re-listen failed: {:?}", e)));
                }
            }
        });

        let (old_handle, new_handle, remote_tuple) = accept_result?;

        // Replace our handle with the new listener
        self.handle = Some(new_handle);

        // Create a LwipSocket for the accepted connection (using old_handle)
        let client_socket = Self {
            handle: Some(old_handle),
            stack: self.stack.clone(),
            state: LwipSocketState::Connected,
            local_port: remote_tuple.1,
        };

        Ok((client_socket, remote_tuple))
    }

    /// Connect to a remote endpoint.
    pub fn connect(&mut self, remote: (IpAddress, u16)) -> Result<()> {
        if !matches!(self.state, LwipSocketState::Closed)
            && !matches!(self.state, LwipSocketState::Listening(0))
        {
            return Err(LwipError::SocketInUse);
        }

        let (remote_addr, remote_port) = remote;

        let stack = self
            .stack
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;

        let mut connect_result = Ok(());
        let mut new_handle = None;

        let _ = stack.with_core_mut(|core| {
            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER_SIZE]);
            let mut tcp_socket = TcpSocket::new(rx_buf, tx_buf);

            let remote_endpoint = IpEndpoint {
                addr: remote_addr,
                port: remote_port,
            };

            let local_endpoint = if self.local_port != 0 {
                IpListenEndpoint {
                    addr: None,
                    port: self.local_port,
                }
            } else {
                IpListenEndpoint {
                    addr: None,
                    port: 0,
                }
            };

            let cx = core.iface.context();
            match tcp_socket.connect(cx, remote_endpoint, local_endpoint) {
                Ok(()) => {
                    let handle = LwipStack::socket_add(core, tcp_socket);
                    new_handle = Some(handle);
                }
                Err(e) => {
                    connect_result =
                        Err(LwipError::ConnectFailed(format!("connect failed: {:?}", e)));
                }
            }
        });

        self.handle = new_handle;
        connect_result?;
        self.state = LwipSocketState::Connecting;
        Ok(())
    }

    /// Send data on the connected socket.
    ///
    /// Returns the number of bytes actually sent.
    pub fn send(&mut self, data: &[u8]) -> Result<usize> {
        let handle = self.handle.ok_or(LwipError::NotConnected)?;

        let stack = self
            .stack
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;

        stack.with_core_mut(|core| {
            let socket: &mut TcpSocket = LwipStack::socket_get_mut(core, handle);

            if !socket.is_open() {
                return Err(LwipError::NotConnected);
            }

            if !socket.can_send() {
                return Err(LwipError::WouldBlock);
            }

            socket
                .send_slice(data)
                .map_err(|e| LwipError::Internal(format!("send_slice failed: {:?}", e)))
        })?
    }

    /// Receive data from the connected socket.
    ///
    /// Returns the number of bytes received into `buf`.
    /// Returns `Err(LwipError::WouldBlock)` if no data is available.
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<usize> {
        let handle = self.handle.ok_or(LwipError::NotConnected)?;

        let stack = self
            .stack
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;

        stack.with_core_mut(|core| {
            let socket: &mut TcpSocket = LwipStack::socket_get_mut(core, handle);

            if !socket.is_open() {
                return Err(LwipError::NotConnected);
            }

            if !socket.can_recv() {
                return Err(LwipError::WouldBlock);
            }

            match socket.recv_slice(buf) {
                Ok(n) => Ok(n),
                Err(tcp::RecvError::Finished) => Ok(0),
                Err(tcp::RecvError::InvalidState) => Err(LwipError::WouldBlock),
            }
        })?
    }

    /// Close the socket gracefully (TCP FIN).
    pub fn close(&mut self) -> Result<()> {
        let handle = match self.handle.take() {
            Some(h) => h,
            None => return Ok(()),
        };

        let stack = self
            .stack
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;

        let _ = stack.with_core_mut(|core| {
            let socket: &mut TcpSocket = LwipStack::socket_get_mut(core, handle);
            socket.close();
        });

        self.state = LwipSocketState::Closed;
        Ok(())
    }

    /// Abort the connection immediately (TCP RST).
    pub fn abort(&mut self) -> Result<()> {
        let handle = match self.handle.take() {
            Some(h) => h,
            None => return Ok(()),
        };

        let stack = self
            .stack
            .lock()
            .map_err(|e| LwipError::Internal(format!("mutex lock failed: {}", e)))?;

        let _ = stack.with_core_mut(|core| {
            let socket: &mut TcpSocket = LwipStack::socket_get_mut(core, handle);
            socket.abort();
        });

        self.state = LwipSocketState::Closed;
        Ok(())
    }

    /// Check if the socket is connected.
    pub fn is_connected(&self) -> bool {
        self.state == LwipSocketState::Connected
    }

    /// Check if the socket is listening.
    pub fn is_listening(&self) -> bool {
        matches!(self.state, LwipSocketState::Listening(_))
    }

    /// Get the local port, if bound.
    pub fn local_port(&self) -> u16 {
        self.local_port
    }
}

impl Drop for LwipSocket {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::LwipStack;
    use smoltcp::wire::Ipv4Address;

    fn make_stack() -> Arc<Mutex<LwipStack>> {
        let mut stack = LwipStack::new(1500);
        stack
            .add_interface(
                Ipv4Address::new(10, 0, 0, 1),
                Ipv4Address::new(10, 0, 0, 254),
                Ipv4Address::new(255, 255, 255, 0),
                1500,
            )
            .expect("add_interface");
        Arc::new(Mutex::new(stack))
    }

    #[test]
    fn test_socket_create() {
        let stack = make_stack();
        let socket = LwipSocket::new(stack);
        assert_eq!(socket.state, LwipSocketState::Closed);
        assert!(socket.handle.is_none());
    }

    #[test]
    fn test_socket_bind_and_listen() {
        let stack = make_stack();
        let mut socket = LwipSocket::new(stack);

        socket
            .bind((IpAddress::v4(10, 0, 0, 1), 8080))
            .expect("bind should succeed");
        assert_eq!(socket.local_port(), 8080);

        socket.listen(5).expect("listen should succeed");
        assert!(socket.is_listening());
        assert!(socket.handle.is_some());
    }

    #[test]
    fn test_socket_close() {
        let stack = make_stack();
        let mut socket = LwipSocket::new(stack);

        socket.bind((IpAddress::v4(10, 0, 0, 1), 8080)).unwrap();
        socket.listen(5).unwrap();
        assert!(socket.is_listening());

        socket.close().expect("close should succeed");
        assert!(!socket.is_listening());
    }

    #[test]
    fn test_socket_bind_invalid_port() {
        let stack = make_stack();
        let mut socket = LwipSocket::new(stack);

        let err = socket
            .bind((IpAddress::v4(10, 0, 0, 1), 0))
            .expect_err("bind with port 0 should fail");
        assert!(matches!(err, LwipError::BindFailed(_)));
    }
}
