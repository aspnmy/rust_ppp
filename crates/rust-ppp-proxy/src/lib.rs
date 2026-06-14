//! # rust-ppp-proxy
//!
//! HTTP / SOCKS5 proxy implementations for the PPP private network.
//!
//! ## Features
//!
//! - **HttpProxy** — HTTP CONNECT tunnel proxy using hyper v1
//! - **Socks5Proxy** — SOCKS5 (RFC 1928) proxy, no-auth, CONNECT only
//!
//! Both proxies bind a TCP listener and forward traffic bidirectionally
//! via `tokio::io::copy_bidirectional`.

use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tracing::{error, info, warn};

// ─── Error type ─────────────────────────────────────────────────────────────

/// Errors that can occur during proxy operations.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// IO error (bind, connect, read, write).
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid proxy protocol data.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Unsupported command / address type.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// HTTP proxy error.
    #[error("HTTP proxy error: {0}")]
    Http(String),

    /// The proxy has been shut down.
    #[error("proxy shut down")]
    Shutdown,
}

/// Convenience alias.
pub type Result<T> = std::result::Result<T, ProxyError>;

// ═════════════════════════════════════════════════════════════════════════════
// HTTP Proxy
// ═════════════════════════════════════════════════════════════════════════════

/// HTTP proxy configuration.
#[derive(Debug, Clone)]
pub struct HttpProxyConfig {
    /// Bind address (e.g. `"127.0.0.1"`).
    pub bind: String,
    /// Bind port (e.g. `8080`).
    pub port: u16,
}

impl Default for HttpProxyConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".into(),
            port: 8080,
        }
    }
}

/// An HTTP CONNECT tunnel proxy.
///
/// Uses hyper v1 to serve HTTP requests.  Handles:
/// - `CONNECT` method -- establishes a raw TCP tunnel to the target
/// - Other methods -- returns 501 Not Implemented
pub struct HttpProxy {
    config: HttpProxyConfig,
    shutdown: Arc<tokio::sync::Notify>,
}

impl HttpProxy {
    /// Create a new HTTP proxy with the given config.
    pub fn new(config: HttpProxyConfig) -> Self {
        Self {
            config,
            shutdown: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Run the proxy server (blocking async).
    ///
    /// Returns when the shutdown signal is received.
    pub async fn run(&self) -> Result<()> {
        let addr: SocketAddr = format!("{}:{}", self.config.bind, self.config.port)
            .parse()
            .map_err(|e| ProxyError::Http(format!("invalid bind address: {e}")))?;

        let listener = TcpListener::bind(addr).await?;
        info!("HTTP proxy listening on {addr}");

        loop {
            tokio::select! {
                _ = self.shutdown.notified() => {
                    info!("HTTP proxy shutting down");
                    return Ok(());
                }
                result = listener.accept() => {
                    let (stream, peer) = match result {
                        Ok(v) => v,
                        Err(e) => {
                            error!("HTTP proxy accept error: {e}");
                            continue;
                        }
                    };
                    info!("HTTP proxy connection from {peer}");
                    tokio::spawn(handle_http_connection(stream));
                }
            }
        }
    }

    /// Signal the proxy to shut down gracefully.
    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }
}

/// Handle a single HTTP proxy connection.
async fn handle_http_connection(stream: TcpStream) {
    let io = hyper_util::rt::TokioIo::new(stream);

    let svc = hyper::service::service_fn(handle_http_request);

    if let Err(e) = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(io, svc)
        .with_upgrades()
        .await
    {
        if !e.to_string().contains("connection closed") {
            warn!("HTTP proxy connection error: {e}");
        }
    }
}

/// Route a single HTTP request.
async fn handle_http_request(
    req: hyper::Request<hyper::body::Incoming>,
) -> std::result::Result<hyper::Response<hyper_body_boxed::BoxBody>, hyper::Error> {
    match req.method() {
        &hyper::Method::CONNECT => handle_connect(req).await,
        _ => {
            // Forward proxy for non-CONNECT methods is not yet implemented.
            let mut resp = hyper::Response::new(hyper_body_boxed::empty());
            *resp.status_mut() = hyper::StatusCode::NOT_IMPLEMENTED;
            Ok(resp)
        }
    }
}

/// Helper module for boxed response body type.
mod hyper_body_boxed {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};

    pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;

    pub fn empty() -> BoxBody {
        Full::new(Bytes::new())
            .map_err(|e: std::convert::Infallible| match e {})
            .boxed()
    }

    pub fn full(s: &str) -> BoxBody {
        Full::new(Bytes::from(s.to_string()))
            .map_err(|e: std::convert::Infallible| match e {})
            .boxed()
    }
}

/// Handle a CONNECT tunnel request.
async fn handle_connect(
    req: hyper::Request<hyper::body::Incoming>,
) -> std::result::Result<hyper::Response<hyper_body_boxed::BoxBody>, hyper::Error> {
    // Parse target host:port from the URI.
    let target = req.uri().to_string();
    let (host, port) = parse_connect_target(&target);

    let addr = format!("{}:{}", host, port);

    // Connect to the target server.
    let mut upstream = match TcpStream::connect(&addr).await {
        Ok(s) => s,
        Err(e) => {
            warn!("CONNECT upstream connect failed ({addr}): {e}");
            let mut resp = hyper::Response::new(hyper_body_boxed::full("Bad Gateway"));
            *resp.status_mut() = hyper::StatusCode::BAD_GATEWAY;
            return Ok(resp);
        }
    };

    // Obtain the upgrade future before returning.
    // `hyper::upgrade::on()` returns an `OnUpgrade` future (not Result).
    let upgraded = hyper::upgrade::on(req);

    // Send 200 OK to the client (triggers the upgrade on the hyper side).
    let mut resp = hyper::Response::new(hyper_body_boxed::empty());
    *resp.status_mut() = hyper::StatusCode::OK;

    // Spawn the relay task.  The `upgraded` future resolves only after
    // hyper has sent the 200 response to the client.
    tokio::spawn(async move {
        match upgraded.await {
            Ok(client_conn) => {
                // TokioIo<Upgraded> bridges hyper::rt traits → tokio::io traits.
                // TcpStream already implements tokio::io::AsyncRead + AsyncWrite.
                let mut client_io = hyper_util::rt::TokioIo::new(client_conn);
                if let Err(e) = tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await {
                    if !e.to_string().contains("connection reset")
                        && !e.to_string().contains("broken pipe")
                        && !e.to_string().contains("Connection reset")
                    {
                        warn!("CONNECT tunnel relay error: {e}");
                    }
                }
            }
            Err(e) => {
                warn!("CONNECT upgrade future failed: {e}");
            }
        }
    });

    Ok(resp)
}

/// Parse "host:port" from a CONNECT target string.
fn parse_connect_target(target: &str) -> (String, u16) {
    let t = target.trim_start_matches("https://");
    match t.split_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
        None => (t.to_string(), 443),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// SOCKS5 Proxy
// ═════════════════════════════════════════════════════════════════════════════

/// SOCKS5 proxy configuration.
#[derive(Debug, Clone)]
pub struct Socks5ProxyConfig {
    /// Bind address (e.g. `"127.0.0.1"`).
    pub bind: String,
    /// Bind port (e.g. `1080`).
    pub port: u16,
}

impl Default for Socks5ProxyConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".into(),
            port: 1080,
        }
    }
}

/// A SOCKS5 proxy server (RFC 1928).
///
/// Supports:
/// - No-auth (0x00) authentication
/// - CONNECT (0x01) command
/// - IPv4 (0x01) and Domain name (0x03) address types
pub struct Socks5Proxy {
    config: Socks5ProxyConfig,
    shutdown: Arc<tokio::sync::Notify>,
}

impl Socks5Proxy {
    /// Create a new SOCKS5 proxy with the given config.
    pub fn new(config: Socks5ProxyConfig) -> Self {
        Self {
            config,
            shutdown: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Run the proxy server (blocking async).
    ///
    /// Returns when the shutdown signal is received.
    pub async fn run(&self) -> Result<()> {
        let addr: SocketAddr = format!("{}:{}", self.config.bind, self.config.port)
            .parse()
            .map_err(|e| ProxyError::Protocol(format!("invalid bind address: {e}")))?;

        let listener = TcpListener::bind(addr).await?;
        info!("SOCKS5 proxy listening on {addr}");

        loop {
            tokio::select! {
                _ = self.shutdown.notified() => {
                    info!("SOCKS5 proxy shutting down");
                    return Ok(());
                }
                result = listener.accept() => {
                    let (stream, peer) = match result {
                        Ok(v) => v,
                        Err(e) => {
                            error!("SOCKS5 proxy accept error: {e}");
                            continue;
                        }
                    };
                    info!("SOCKS5 proxy connection from {peer}");
                    tokio::spawn(handle_socks5_connection(stream));
                }
            }
        }
    }

    /// Signal the proxy to shut down gracefully.
    pub fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }
}

/// Handle a single SOCKS5 connection.
async fn handle_socks5_connection(stream: TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = [0u8; 1024];
    let mut stream = stream;

    // ── Step 1: Read greeting ──────────────────────────────────────────
    // VER(1) + NMETHODS(1) + METHODS(NMETHODS)
    if stream.read_exact(&mut buf[..2]).await.is_err() {
        return;
    }
    let ver = buf[0];
    let nmethods = buf[1] as usize;

    if ver != 5 {
        let _ = stream.write_all(&[0xFF, 0x00]).await;
        return;
    }

    if nmethods == 0 || nmethods > buf.len() - 2 {
        let _ = stream.write_all(&[5, 0xFF]).await;
        return;
    }
    if stream.read_exact(&mut buf[..nmethods]).await.is_err() {
        return;
    }

    let has_no_auth = buf[..nmethods].contains(&0x00);
    if has_no_auth {
        if stream.write_all(&[5, 0x00]).await.is_err() {
            return;
        }
    } else {
        let _ = stream.write_all(&[5, 0xFF]).await;
        return;
    }

    // ── Step 2: Read request ───────────────────────────────────────────
    if stream.read_exact(&mut buf[..4]).await.is_err() {
        return;
    }
    let cmd = buf[1];
    let atyp = buf[3];

    if cmd != 0x01 {
        send_socks5_reply(&mut stream, 0x07).await; // Command not supported
        return;
    }

    let dst_addr = match atyp {
        0x01 => {
            if stream.read_exact(&mut buf[..4]).await.is_err() {
                return;
            }
            format!("{}.{}.{}.{}", buf[0], buf[1], buf[2], buf[3])
        }
        0x03 => {
            if stream.read_exact(&mut buf[..1]).await.is_err() {
                return;
            }
            let dlen = buf[0] as usize;
            if dlen == 0 || dlen > buf.len() - 1 {
                send_socks5_reply(&mut stream, 0x08).await;
                return;
            }
            if stream.read_exact(&mut buf[..dlen]).await.is_err() {
                return;
            }
            String::from_utf8_lossy(&buf[..dlen]).to_string()
        }
        _ => {
            send_socks5_reply(&mut stream, 0x08).await; // Address type not supported
            return;
        }
    };

    if stream.read_exact(&mut buf[..2]).await.is_err() {
        return;
    }
    let dst_port = u16::from_be_bytes([buf[0], buf[1]]);

    // ── Step 3: Connect to target ──────────────────────────────────────
    let target_addr = format!("{dst_addr}:{dst_port}");
    let upstream = match TcpStream::connect(&target_addr).await {
        Ok(s) => s,
        Err(e) => {
            warn!("SOCKS5 upstream connect failed ({target_addr}): {e}");
            send_socks5_reply(&mut stream, 0x05).await; // Connection refused
            return;
        }
    };

    // ── Step 4: Send success reply ─────────────────────────────────────
    send_socks5_success_reply(&mut stream, &upstream).await;

    // ── Step 5: Relay traffic bidirectionally ──────────────────────────
    if let Err(e) =
        tokio::io::copy_bidirectional(&mut stream, &mut tokio::io::BufWriter::new(upstream)).await
    {
        if !e.to_string().contains("connection reset") && !e.to_string().contains("broken pipe") {
            warn!("SOCKS5 relay error: {e}");
        }
    }
}

/// Send a SOCKS5 reply with the given response code.
async fn send_socks5_reply(stream: &mut TcpStream, rep: u8) {
    use tokio::io::AsyncWriteExt;
    let _ = stream
        .write_all(&[5, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;
}

/// Send a SOCKS5 success reply, using the local address of the upstream
/// connection for the bind address.
async fn send_socks5_success_reply(stream: &mut TcpStream, upstream: &TcpStream) {
    use tokio::io::AsyncWriteExt;

    let bnd_addr = upstream
        .local_addr()
        .ok()
        .map(|a| a.ip())
        .unwrap_or_else(|| std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

    let bnd_port = upstream.local_addr().ok().map(|a| a.port()).unwrap_or(0);

    match bnd_addr {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            let _ = stream
                .write_all(&[
                    5,
                    0x00,
                    0x00,
                    0x01,
                    octets[0],
                    octets[1],
                    octets[2],
                    octets[3],
                    (bnd_port >> 8) as u8,
                    (bnd_port & 0xFF) as u8,
                ])
                .await;
        }
        std::net::IpAddr::V6(v6) => {
            let octets = v6.octets();
            let mut reply = vec![5, 0x00, 0x00, 0x04];
            reply.extend_from_slice(&octets);
            reply.extend_from_slice(&bnd_port.to_be_bytes());
            let _ = stream.write_all(&reply).await;
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Public parsing helpers (useful for testing)
// ═════════════════════════════════════════════════════════════════════════════

/// The parsed result of a SOCKS5 greeting.
#[derive(Debug, PartialEq)]
pub struct Socks5Greeting {
    pub ver: u8,
    pub methods: Vec<u8>,
}

/// Parse a SOCKS5 greeting from raw bytes.
///
/// Returns `None` if the buffer is too short or the version is wrong.
pub fn parse_socks5_greeting(buf: &[u8]) -> Option<Socks5Greeting> {
    if buf.len() < 2 {
        return None;
    }
    let ver = buf[0];
    if ver != 5 {
        return None;
    }
    let nmethods = buf[1] as usize;
    if buf.len() < 2 + nmethods {
        return None;
    }
    let methods = buf[2..2 + nmethods].to_vec();
    Some(Socks5Greeting { ver, methods })
}

/// A parsed SOCKS5 request.
#[derive(Debug, PartialEq)]
pub struct Socks5Request {
    pub cmd: u8,
    pub atyp: u8,
    pub dst_addr: String,
    pub dst_port: u16,
}

/// Parse a SOCKS5 request from raw bytes.
///
/// Returns `None` if the buffer is too short or contains an unsupported address type.
pub fn parse_socks5_request(buf: &[u8]) -> Option<Socks5Request> {
    if buf.len() < 4 {
        return None;
    }
    let ver = buf[0];
    if ver != 5 {
        return None;
    }
    let cmd = buf[1];
    let atyp = buf[3];

    let mut offset = 4;

    match atyp {
        0x01 => {
            // IPv4
            if buf.len() < offset + 6 {
                return None;
            }
            let addr = format!(
                "{}.{}.{}.{}",
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3]
            );
            offset += 4;
            let port = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
            Some(Socks5Request {
                cmd,
                atyp,
                dst_addr: addr,
                dst_port: port,
            })
        }
        0x03 => {
            // Domain name
            if buf.len() < offset + 1 {
                return None;
            }
            let dlen = buf[offset] as usize;
            offset += 1;
            if buf.len() < offset + dlen + 2 {
                return None;
            }
            let addr = String::from_utf8_lossy(&buf[offset..offset + dlen]).to_string();
            offset += dlen;
            let port = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
            Some(Socks5Request {
                cmd,
                atyp,
                dst_addr: addr,
                dst_port: port,
            })
        }
        _ => None,
    }
}

/// Parse an HTTP proxy URL (e.g. "http://example.com:8080/path") into host and port.
///
/// This handles the absolute-form URI used by HTTP forward proxies.
pub fn parse_proxy_url(url: &str) -> Option<(String, u16)> {
    // Strip scheme
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);

    // Split host:port from path
    let host_port = rest.split_once('/').map(|(hp, _)| hp).unwrap_or(rest);

    if host_port.is_empty() {
        return None;
    }

    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (host_port.to_string(), 80u16),
    };

    Some((host, port))
}

// ═════════════════════════════════════════════════════════════════════════════
// Tests
// ═════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    // ─── SOCKS5 greeting parsing ───────────────────────────────────────

    #[test]
    fn test_parse_greeting_no_auth() {
        let buf = [5, 2, 0x00, 0x02];
        let g = parse_socks5_greeting(&buf).unwrap();
        assert_eq!(
            g,
            Socks5Greeting {
                ver: 5,
                methods: vec![0x00, 0x02]
            }
        );
    }

    #[test]
    fn test_parse_greeting_empty() {
        assert!(parse_socks5_greeting(&[]).is_none());
        assert!(parse_socks5_greeting(&[5]).is_none());
    }

    #[test]
    fn test_parse_greeting_wrong_version() {
        assert!(parse_socks5_greeting(&[4, 1, 0x00]).is_none());
    }

    #[test]
    fn test_parse_greeting_truncated_methods() {
        assert!(parse_socks5_greeting(&[5, 3, 0x00, 0x01]).is_none());
    }

    #[test]
    fn test_parse_greeting_no_methods() {
        let g = parse_socks5_greeting(&[5, 0]).unwrap();
        assert_eq!(
            g,
            Socks5Greeting {
                ver: 5,
                methods: vec![]
            }
        );
    }

    // ─── SOCKS5 request parsing ────────────────────────────────────────

    #[test]
    fn test_parse_request_ipv4() {
        let buf = [5, 0x01, 0x00, 0x01, 192, 168, 1, 1, 0x1F, 0x90];
        let req = parse_socks5_request(&buf).unwrap();
        assert_eq!(
            req,
            Socks5Request {
                cmd: 0x01,
                atyp: 0x01,
                dst_addr: "192.168.1.1".into(),
                dst_port: 8080,
            }
        );
    }

    #[test]
    fn test_parse_request_domain() {
        let mut buf = vec![5, 0x01, 0x00, 0x03, 11];
        buf.extend_from_slice(b"example.com");
        buf.extend_from_slice(&[0x01, 0xBB]);
        let req = parse_socks5_request(&buf).unwrap();
        assert_eq!(
            req,
            Socks5Request {
                cmd: 0x01,
                atyp: 0x03,
                dst_addr: "example.com".into(),
                dst_port: 443,
            }
        );
    }

    #[test]
    fn test_parse_request_domain_with_dots() {
        let domain = b"sub.domain.with.long.name.com";
        let mut buf = vec![5, 0x01, 0x00, 0x03, domain.len() as u8];
        buf.extend_from_slice(domain);
        buf.extend_from_slice(&[0x00, 0x50]);
        let req = parse_socks5_request(&buf).unwrap();
        assert_eq!(req.cmd, 0x01);
        assert_eq!(req.atyp, 0x03);
        assert_eq!(req.dst_addr, "sub.domain.with.long.name.com");
        assert_eq!(req.dst_port, 80);
    }

    #[test]
    fn test_parse_request_unsupported_atyp() {
        let buf = [5, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0];
        assert!(parse_socks5_request(&buf).is_none());
    }

    #[test]
    fn test_parse_request_truncated() {
        assert!(parse_socks5_request(&[5, 0x01]).is_none());
        assert!(parse_socks5_request(&[5, 0x01, 0x00, 0x01]).is_none());
        assert!(parse_socks5_request(&[5, 0x01, 0x00, 0x01, 192, 168]).is_none());
    }

    #[test]
    fn test_parse_request_wrong_version() {
        let buf = [4, 0x01, 0x00, 0x01, 192, 168, 0, 1, 0, 80];
        assert!(parse_socks5_request(&buf).is_none());
    }

    // ─── HTTP proxy URL parsing ────────────────────────────────────────

    #[test]
    fn test_parse_proxy_url_http() {
        let (host, port) = parse_proxy_url("http://example.com:8080/path").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 8080);
    }

    #[test]
    fn test_parse_proxy_url_https() {
        let (host, port) = parse_proxy_url("https://example.com").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 80);
    }

    #[test]
    fn test_parse_proxy_url_default_port() {
        let (host, port) = parse_proxy_url("http://example.com/some/path").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 80);
    }

    #[test]
    fn test_parse_proxy_url_no_scheme() {
        let (host, port) = parse_proxy_url("example.com:3000").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 3000);
    }

    #[test]
    fn test_parse_proxy_url_ip() {
        let (host, port) = parse_proxy_url("http://192.168.1.1:9090").unwrap();
        assert_eq!(host, "192.168.1.1");
        assert_eq!(port, 9090);
    }

    #[test]
    fn test_parse_proxy_url_empty() {
        assert!(parse_proxy_url("").is_none());
    }

    #[test]
    fn test_parse_proxy_url_no_host() {
        assert!(parse_proxy_url("http:///path").is_none());
    }

    // ─── SOCKS5 roundtrip tests ────────────────────────────────────────

    #[test]
    fn test_socks5_greeting_roundtrip() {
        let client_greeting = [5, 2, 0x00, 0x01];
        let parsed = parse_socks5_greeting(&client_greeting).unwrap();
        assert_eq!(parsed.ver, 5);
        assert!(parsed.methods.contains(&0x00));

        let server_selection = if parsed.methods.contains(&0x00) {
            [5, 0x00]
        } else {
            [5, 0xFF]
        };
        assert_eq!(server_selection, [5, 0x00]);
    }

    #[test]
    fn test_socks5_request_roundtrip() {
        let raw = [5, 0x01, 0x00, 0x01, 10, 0, 0, 1, 0x00, 0x50];
        let req = parse_socks5_request(&raw).unwrap();
        assert_eq!(req.cmd, 0x01);
        assert_eq!(req.dst_addr, "10.0.0.1");
        assert_eq!(req.dst_port, 80);
    }

    #[test]
    fn test_parse_connect_target() {
        assert_eq!(
            parse_connect_target("example.com:443"),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            parse_connect_target("example.com"),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            parse_connect_target("https://example.com:8080"),
            ("example.com".to_string(), 8080)
        );
    }
}
