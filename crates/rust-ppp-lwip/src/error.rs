use thiserror::Error;

/// Errors that can occur in the lwIP-compatible TCP/IP stack.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum LwipError {
    /// The requested operation requires the stack to be initialized first.
    #[error("stack not initialized")]
    NotInitialized,

    /// The socket handle does not refer to a valid socket.
    #[error("socket not found")]
    SocketNotFound,

    /// The socket is already in use and cannot be reconfigured.
    #[error("socket already in use")]
    SocketInUse,

    /// Binding to the specified endpoint failed.
    #[error("bind failed: {0}")]
    BindFailed(String),

    /// Connecting to the remote endpoint failed.
    #[error("connect failed: {0}")]
    ConnectFailed(String),

    /// The remote peer refused the connection.
    #[error("connection refused")]
    ConnectionRefused,

    /// The operation would block; call `poll()` and retry.
    #[error("would block")]
    WouldBlock,

    /// The socket is not in the connected state.
    #[error("not connected")]
    NotConnected,

    /// The socket is not listening for incoming connections.
    #[error("not listening")]
    NotListening,

    /// The provided buffer is too small for the received data.
    #[error("buffer too small")]
    BufferTooSmall,

    /// A checksum verification failed.
    #[error("checksum mismatch")]
    ChecksumMismatch,

    /// The packet is malformed or invalid.
    #[error("invalid packet: {0}")]
    InvalidPacket(String),

    /// An error occurred during IP fragmentation or reassembly.
    #[error("fragmentation error: {0}")]
    FragmentationError(String),

    /// An internal error occurred.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Convenience alias for `Result<T, LwipError>`.
pub type Result<T> = std::result::Result<T, LwipError>;
