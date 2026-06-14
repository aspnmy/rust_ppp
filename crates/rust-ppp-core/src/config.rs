use serde::{Deserialize, Serialize};

// ─── Key configuration ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyConfig {
    pub kf: u64,
    pub kx: u32,
    pub kl: u32,
    pub kh: u32,
    pub sb: u32,
    pub protocol: String,
    pub protocol_key: String,
    pub transport: String,
    pub transport_key: String,
    pub masked: bool,
    pub plaintext: bool,
    #[serde(rename = "delta-encode")]
    pub delta_encode: bool,
    #[serde(rename = "shuffle-data")]
    pub shuffle_data: bool,
}

impl Default for KeyConfig {
    fn default() -> Self {
        Self {
            kf: 154543927,
            kx: 128,
            kl: 10,
            kh: 12,
            sb: 1000,
            protocol: "aes-128-cfb".into(),
            protocol_key: "CHANGE_ME_PROTOCOL_KEY".into(),
            transport: "aes-256-cfb".into(),
            transport_key: "CHANGE_ME_TRANSPORT_KEY".into(),
            masked: false,
            plaintext: false,
            delta_encode: false,
            shuffle_data: false,
        }
    }
}

// ─── IP configuration ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IpConfig {
    pub public: String,
    pub interface: String,
}

impl Default for IpConfig {
    fn default() -> Self {
        Self {
            public: "0.0.0.0".into(),
            interface: "0.0.0.0".into(),
        }
    }
}

// ─── Virtual memory configuration ───────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VmemConfig {
    pub size: u32,
    pub path: String,
}

impl Default for VmemConfig {
    fn default() -> Self {
        Self {
            size: 4096,
            path: "./{}".into(),
        }
    }
}

// ─── Inactive timeout helper ────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InactiveConfig {
    pub timeout: u64,
}

impl Default for InactiveConfig {
    fn default() -> Self {
        Self { timeout: 300 }
    }
}

// ─── TCP configuration ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TcpConnectConfig {
    pub timeout: u64,
}

impl Default for TcpConnectConfig {
    fn default() -> Self {
        Self { timeout: 5 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TcpListenConfig {
    pub port: u16,
}

impl Default for TcpListenConfig {
    fn default() -> Self {
        Self { port: 20000 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TcpConfig {
    pub inactive: InactiveConfig,
    pub connect: TcpConnectConfig,
    pub listen: TcpListenConfig,
    pub turbo: bool,
    pub backlog: u32,
    pub fast_open: bool,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            inactive: InactiveConfig::default(),
            connect: TcpConnectConfig::default(),
            listen: TcpListenConfig::default(),
            turbo: true,
            backlog: 511,
            fast_open: true,
        }
    }
}

// ─── UDP configuration ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UdpDnsConfig {
    pub timeout: u64,
    pub ttl: u64,
    pub redirect: String,
}

impl Default for UdpDnsConfig {
    fn default() -> Self {
        Self {
            timeout: 4,
            ttl: 60,
            redirect: "0.0.0.0".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UdpListenConfig {
    pub port: u16,
}

impl Default for UdpListenConfig {
    fn default() -> Self {
        Self { port: 20000 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UdpStaticConfig {
    pub keep_alived: Vec<u64>,
    pub dns: bool,
    pub quic: bool,
    pub icmp: bool,
    pub aggligator: u32,
    pub servers: Vec<String>,
}

impl Default for UdpStaticConfig {
    fn default() -> Self {
        Self {
            keep_alived: vec![1, 5],
            dns: true,
            quic: true,
            icmp: true,
            aggligator: 4,
            servers: vec!["127.0.0.1:20000".into()],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UdpConfig {
    pub inactive: InactiveConfig,
    pub dns: UdpDnsConfig,
    pub listen: UdpListenConfig,
    #[serde(rename = "static")]
    pub static_config: UdpStaticConfig,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            inactive: InactiveConfig { timeout: 72 },
            dns: UdpDnsConfig::default(),
            listen: UdpListenConfig::default(),
            static_config: UdpStaticConfig::default(),
        }
    }
}

// ─── Mux configuration ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MuxConfig {
    pub connect: InactiveConfig,
    pub inactive: InactiveConfig,
    pub keep_alived: Vec<u64>,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            connect: InactiveConfig { timeout: 20 },
            inactive: InactiveConfig { timeout: 60 },
            keep_alived: vec![1, 20],
        }
    }
}

// ─── WebSocket configuration ────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WsListenConfig {
    pub ws: u16,
    pub wss: u16,
}

impl Default for WsListenConfig {
    fn default() -> Self {
        Self {
            ws: 20080,
            wss: 20443,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SslConfig {
    pub certificate_file: String,
    pub certificate_chain_file: String,
    pub certificate_key_file: String,
    pub certificate_key_password: String,
    pub ciphersuites: String,
}

impl Default for SslConfig {
    fn default() -> Self {
        Self {
            certificate_file: String::new(),
            certificate_chain_file: String::new(),
            certificate_key_file: String::new(),
            certificate_key_password: String::new(),
            ciphersuites:
                "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WebSocketConfig {
    pub host: String,
    pub path: String,
    pub listen: WsListenConfig,
    pub ssl: SslConfig,
    pub verify_peer: bool,
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        Self {
            host: "example.com".into(),
            path: "/tun".into(),
            listen: WsListenConfig::default(),
            ssl: SslConfig::default(),
            verify_peer: true,
        }
    }
}

// ─── Server configuration ───────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub log: String,
    pub node: u32,
    pub subnet: bool,
    pub mapping: bool,
    pub backend: String,
    pub backend_key: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            log: "./ppp.log".into(),
            node: 1,
            subnet: true,
            mapping: true,
            backend: String::new(),
            backend_key: String::new(),
        }
    }
}

// ─── Client configuration ───────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpProxyConfig {
    pub bind: String,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SocksProxyConfig {
    pub bind: String,
    pub port: u16,
}

impl Default for SocksProxyConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".into(),
            port: 1080,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReconnectionConfig {
    pub timeout: u64,
}

impl Default for ReconnectionConfig {
    fn default() -> Self {
        Self { timeout: 5 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    pub guid: String,
    pub server: String,
    pub bandwidth: u64,
    pub reconnections: ReconnectionConfig,
    pub http_proxy: HttpProxyConfig,
    pub socks_proxy: SocksProxyConfig,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            guid: "{00000000-0000-0000-0000-000000000000}".into(),
            server: "ppp://127.0.0.1:20000/".into(),
            bandwidth: 10000,
            reconnections: ReconnectionConfig::default(),
            http_proxy: HttpProxyConfig::default(),
            socks_proxy: SocksProxyConfig::default(),
        }
    }
}

// ─── Root configuration ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfiguration {
    pub concurrent: u32,
    pub cdn: Vec<u16>,
    pub key: KeyConfig,
    pub ip: IpConfig,
    pub vmem: VmemConfig,
    pub tcp: TcpConfig,
    pub udp: UdpConfig,
    pub mux: MuxConfig,
    pub websocket: WebSocketConfig,
    pub server: ServerConfig,
    pub client: ClientConfig,
}

impl Default for AppConfiguration {
    fn default() -> Self {
        Self {
            concurrent: 1,
            cdn: vec![80, 443],
            key: KeyConfig::default(),
            ip: IpConfig::default(),
            vmem: VmemConfig::default(),
            tcp: TcpConfig::default(),
            udp: UdpConfig::default(),
            mux: MuxConfig::default(),
            websocket: WebSocketConfig::default(),
            server: ServerConfig::default(),
            client: ClientConfig::default(),
        }
    }
}

impl AppConfiguration {
    /// Load from a JSON file path.
    pub fn from_file<P: AsRef<std::path::Path>>(path: P) -> Result<Self, ConfigError> {
        let data = std::fs::read_to_string(path.as_ref())?;
        Ok(serde_json::from_str(&data)?)
    }

    /// Load from a JSON string.
    pub fn from_json(json: &str) -> Result<Self, ConfigError> {
        Ok(serde_json::from_str(json)?)
    }

    /// Serialize to pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, ConfigError> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// ─── Errors ─────────────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_default() {
        let cfg = AppConfiguration::default();
        assert_eq!(cfg.concurrent, 1);
        assert_eq!(cfg.tcp.listen.port, 20000);
        assert_eq!(cfg.udp.listen.port, 20000);
        assert_eq!(cfg.key.protocol, "aes-128-cfb");
        assert_eq!(cfg.key.transport, "aes-256-cfb");
    }

    #[test]
    fn test_config_parse_from_json() {
        let json = r#"{
            "concurrent": 2,
            "cdn": [80, 443, 8080],
            "key": {
                "kf": 123,
                "kx": 256,
                "kl": 20,
                "kh": 24,
                "sb": 2000,
                "protocol": "aes-256-gcm",
                "protocol-key": "test-protocol-key",
                "transport": "chacha20-poly1305",
                "transport-key": "test-transport-key",
                "masked": true,
                "plaintext": false,
                "delta-encode": true,
                "shuffle-data": true
            },
            "tcp": {
                "listen": { "port": 30000 }
            }
        }"#;
        let cfg = AppConfiguration::from_json(json).unwrap();
        assert_eq!(cfg.concurrent, 2);
        assert_eq!(cfg.cdn, vec![80, 443, 8080]);
        assert_eq!(cfg.key.kf, 123);
        assert_eq!(cfg.key.protocol, "aes-256-gcm");
        assert_eq!(cfg.key.transport, "chacha20-poly1305");
        assert!(cfg.key.masked);
        assert!(cfg.key.delta_encode);
        assert!(cfg.key.shuffle_data);
        assert_eq!(cfg.tcp.listen.port, 30000);
        // Non-overridden fields keep defaults
        assert_eq!(cfg.udp.listen.port, 20000);
    }

    #[test]
    fn test_config_roundtrip() {
        let cfg = AppConfiguration::default();
        let json = cfg.to_json_pretty().unwrap();
        let parsed = AppConfiguration::from_json(&json).unwrap();
        assert_eq!(cfg.concurrent, parsed.concurrent);
        assert_eq!(cfg.key.kf, parsed.key.kf);
        assert_eq!(cfg.tcp.listen.port, parsed.tcp.listen.port);
    }
}
