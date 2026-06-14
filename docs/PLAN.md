# rust_ppp2 项目计划

## 项目概述

将 `openppp2`（C++17 VPN）逐步重构为 Rust 实现。采用 **Cargo workspace** 多 crate 架构，阶段式推进，最后替换 lwIP 为独立子项目。

## 项目结构

```
rust_ppp2/
├── Cargo.toml                    # Workspace root + pppd binary
├── src/main.rs                   # 入口：pppd 守护进程
├── crates/
│   ├── rust-ppp-core/             # 核心：配置、加密原语、通用类型
│   ├── rust-ppp-protocol/         # 协议：VirtualEthernetPacket 序列化
│   ├── rust-ppp-transport/        # 传输层：UDP聚合/TCP/WebSocket
│   ├── rust-ppp-tap/              # TUN/TAP 虚拟以太网适配器
│   ├── rust-ppp-server/           # 服务端：交换机+托管服务器
│   ├── rust-ppp-client/           # 客户端：交换器+网络切换
│   ├── rust-ppp-proxy/            # HTTP/SOCKS5 代理
│   └── rust-ppp-lwip/             # ⭐ lwIP 替代品（独立子项目）
├── docs/
│   ├── PLAN.md                   # 本文件 — 主计划
│   └── lwip-spec.md              # lwIP 替换技术规格
├── scripts/                      # 辅助脚本
└── tests/                        # 集成测试
```

## 依赖关系图

```
pppd (binary)
  ├── rust-ppp-core      ← 零依赖，最先完成
  ├── rust-ppp-protocol  ← 依赖 rust-ppp-core
  ├── rust-ppp-transport ← 依赖 rust-ppp-core
  ├── rust-ppp-tap       ← 依赖 rust-ppp-core
  ├── rust-ppp-proxy     ← 依赖 rust-ppp-core
  ├── rust-ppp-lwip      ← ⭐ 完全独立，可单独发布
  ├── rust-ppp-server    ← 依赖 rust-ppp-core, rust-ppp-protocol, rust-ppp-transport, rust-ppp-tap, rust-ppp-lwip
  └── rust-ppp-client    ← 依赖 rust-ppp-core, rust-ppp-protocol, rust-ppp-transport, rust-ppp-tap, rust-ppp-proxy, rust-ppp-lwip
```

---

## 分阶段实施计划

### Phase 0：基础设施搭建（预估：1 周）

**目标**：项目骨架编译通过，工具链就绪

- [ ] 确认 workspace 所有 crate 编译通过
- [ ] 配置 CI（GitHub Actions）
- [ ] 配置 `.gitignore`、`rust-toolchain.toml`
- [ ] 配置 clippy / rustfmt
- [ ] 建立代码规范和贡献指南
- [ ] 移植 `appsettings.json` 解析测试用例

**里程碑**：`cargo build` 通过，`cargo test` 有第一个测试

---

### Phase 1：核心层 — ppp-core（预估：2-3 周）

**目标**：配置、加密、通用类型全部就绪

#### 1.1 配置系统（~1 周）

从 C++ `AppConfiguration.h` 移植：

```rust
// crates/rust-ppp-core/src/config/
pub struct AppConfiguration {
    pub server: ServerConfig,     // 服务端配置
    pub client: ClientConfig,     // 客户端配置
    pub key: KeyConfig,           // 加密密钥配置
    pub tcp: TcpConfig,           // TCP 配置
    pub udp: UdpConfig,           // UDP 配置
    pub websocket: WebSocketConfig,
    pub mux: MuxConfig,
    pub ip: IpConfig,
    pub vmem: VmemConfig,
    pub cdn: Vec<u16>,
    pub concurrent: u32,
}
```

- [ ] 使用 `serde::Deserialize` 实现 JSON 反序列化
- [ ] 支持所有现有 `appsettings.json` 字段
- [ ] 提供 `Default` 实现
- [ ] 写入/读取测试（与 C++ 版本对比）

#### 1.2 加密系统（~1 周）

从 C++ `Ciphertext` / OpenSSL EVP 移植：

```rust
// crates/rust-ppp-core/src/crypto/
pub enum CipherKind {
    Aes128Cfb,
    Aes256Cfb,
    Aes256Gcm,
    Chacha20Poly1305,
}

pub struct Ciphertext {
    kind: CipherKind,
    key: Vec<u8>,
    iv: Vec<u8>,
}

impl Ciphertext {
    pub fn encrypt(&self, input: &[u8]) -> Vec<u8>;
    pub fn decrypt(&self, input: &[u8]) -> Result<Vec<u8>>;
}
```

- [ ] AES-128-CFB（`aes` + `cfb-mode` crate）
- [ ] AES-256-CFB
- [ ] AES-256-GCM（`aes-gcm` crate）
- [ ] ChaCha20-Poly1305（`chacha20poly1305` crate）
- [ ] Delta encode/decode
- [ ] Shuffle data（数据洗牌）
- [ ] Masked/plaintext 模式
- [ ] 字节序转换（与 C++ 版本互操作测试）

#### 1.3 通用类型（~1 周）

```rust
// crates/rust-ppp-core/src/types/
pub struct Int128(u64, u64);           // 128-bit 整数
pub struct Buffer(Box<[u8]>);          // 带对齐的缓冲区
pub struct Stopwatch;                  // 性能计时
```

- [ ] `Int128` 哈希支持（用于 unordered_map key）
- [ ] 缓冲区交换分配器（`BufferswapAllocator`）
- [ ] `Stopwatch` 计时器
- [ ] 网络字节序辅助函数

**里程碑**：JSON 配置可解析，加密解密与 C++ 版本双向兼容

---

### Phase 2：协议层 — ppp-protocol（预估：2 周）

**目标**：VirtualEthernetPacket 完整实现，Pack/Unpack 与 C++ 二进制兼容

```rust
// crates/rust-ppp-protocol/src/packet/
pub struct VirtualEthernetPacket {
    pub payload: Bytes,
    pub length: i32,
    pub protocol: i32,
    pub id: i32,
    pub source_ip: Ipv4Addr,
    pub source_port: u16,
    pub destination_ip: Ipv4Addr,
    pub destination_port: u16,
}

impl VirtualEthernetPacket {
    pub fn pack(&self, config: &AppConfig, cipher: &Ciphertext) -> Vec<u8>;
    pub fn unpack(data: &[u8], config: &AppConfig, cipher: &Ciphertext) -> Result<Self>;
}
```

- [ ] 帧结构定义（`#[repr(C)]` + 手动序列化，保证二进制兼容）
- [ ] `Pack` / `PackBy` / `Unpack` / `UnpackBy` 完整实现
- [ ] 加密载荷打包（protocol cipher + transport cipher 双层加密）
- [ ] Session ID 管理
- [ ] `FillBytesToPayload` 填充
- [ ] 协议日志（`VirtualEthernetLogger`）
- [ ] ICMP/UDP/IP 帧辅助函数

**里程碑**：编码/解码与 C++ 版本输出一致

---

### Phase 3：传输层 — ppp-transport（预估：3-4 周）

**目标**：UDP 聚合、TCP、WebSocket 传输通道全部可用

#### 3.1 UDP Aggligator（~2 周）

```rust
// crates/rust-ppp-transport/src/aggligator/
pub struct Aggligator {
    sockets: Vec<UdpSocket>,
    config: AggligatorConfig,
}

impl Aggligator {
    pub async fn send(&self, data: &[u8], path: usize) -> Result<()>;
    pub async fn recv(&self) -> Result<(Vec<u8>, usize)>;  // (data, path_index)
    pub fn available_paths(&self) -> usize;
}
```

- [ ] 多路径 UDP socket 管理
- [ ] 路径健康检测
- [ ] 数据分片与重组
- [ ] 路径选择策略（负载均衡 / 冗余）

#### 3.2 ITcpipTransmission & IWebsocketTransmission（~1-2 周）

```rust
// crates/rust-ppp-transport/src/
#[async_trait]
pub trait ITransmission: Send + Sync {
    async fn open(&self) -> Result<()>;
    async fn close(&self) -> Result<()>;
    async fn read(&self, buf: &mut [u8]) -> Result<usize>;
    async fn write(&self, buf: &[u8]) -> Result<usize>;
    fn statistics(&self) -> TransmissionStats;
}
```

- [ ] UDP 传输实现
- [ ] TCP 传输实现
- [ ] WebSocket (WS) 传输实现
- [ ] WebSocket Secure (WSS) 传输实现（rustls）
- [ ] 传输统计（`ITransmissionStatistics`）
- [ ] QoS 支持（`ITransmissionQoS`）
- [ ] 连接复用（Mux）

**里程碑**：端到端 UDP/TCP/WS 传输通道可用

---

### Phase 4：TUN/TAP + 虚拟以太网（预估：3 周）

**目标**：虚拟网卡接口可用，流量可进出

```rust
// crates/rust-ppp-tap/src/
pub trait ITap: Send {
    async fn read(&self, buf: &mut [u8]) -> Result<usize>;
    async fn write(&self, buf: &[u8]) -> Result<usize>;
    fn mtu(&self) -> usize;
    fn name(&self) -> &str;
}

// Linux: tun crate
// macOS: utun crate
// Windows: wintun crate
```

- [ ] `ITap` trait 定义
- [ ] Linux TUN/TAP 实现（`tun` crate）
- [ ] Windows TUN 实现（`wintun` crate）
- [ ] macOS TUN 实现（`utun` crate）
- [ ] Android TUN 实现
- [ ] `VEthernet` / `VNetstack` 虚拟以太网层
- [ ] MTU 管理、帧封装

**里程碑**：虚拟网卡可读写，IP 帧可在 TUN/TAP 和传输层之间流转

---

### Phase 5：服务端 — ppp-server（预估：4-5 周）

**目标**：服务端完整功能，可接受客户端连接

```rust
// crates/rust-ppp-server/src/
pub struct VirtualEthernetSwitcher { ... }
pub struct VirtualEthernetManagedServer { ... }
pub struct VirtualEthernetExchanger { ... }
pub struct VirtualEthernetNamespaceCache { ... }
pub struct VirtualInternetControlMessageProtocol { ... }
```

- [ ] `VirtualEthernetSwitcher` — 虚拟以太网交换机
  - [ ] NAT 表管理
  - [ ] 客户端连接表
  - [ ] 防火墙集成
  - [ ] QoS 调度
- [ ] `VirtualEthernetManagedServer` — 托管服务器
  - [ ] 连接接受循环
  - [ ] 会话管理
  - [ ] 统计收集
- [ ] `VirtualEthernetNamespaceCache` — 命名空间缓存
- [ ] `VirtualEthernetDatagramPort` / `Static` — 数据报端口
- [ ] `VirtualInternetControlMessageProtocol` — ICMP 协议处理
- [ ] `VirtualEthernetNetworkTcpipConnection` — TCP/IP 连接跟踪

**里程碑**：服务端可接受客户端连接，转发以太网帧

---

### Phase 6：客户端 — ppp-client + ppp-proxy（预估：4-5 周）

**目标**：客户端完整功能，可连接服务端暴露代理

```rust
// crates/rust-ppp-client/src/
pub struct VEthernetExchanger { ... }
pub struct VEthernetNetworkSwitcher { ... }
pub struct VEthernetNetworkTcpipStack { ... }
pub struct VEthernetDatagramPort { ... }

// crates/rust-ppp-proxy/src/
pub struct HttpProxy { ... }
pub struct Socks5Proxy { ... }
```

- [ ] `VEthernetExchanger` — 虚拟以太网交换器
  - [ ] 服务端连接管理
  - [ ] 重连机制
  - [ ] 带宽控制
- [ ] `VEthernetNetworkSwitcher` — 网络切换器
  - [ ] DNS 解析规则
  - [ ] 路由表管理
  - [ ] 防火墙集成
- [ ] `VEthernetDatagramPort` — UDP 数据报端口
- [ ] `VEthernetNetworkTcpipConnection` — TCP 连接管理
- [ ] `VEthernetNetworkTcpipStack` — TCP/IP 栈集成
- [ ] HTTP 代理（`hyper`）
- [ ] SOCKS5 代理
- [ ] 端口映射（Mappings）

**里程碑**：客户端连接服务端，HTTP/SOCKS5 代理正常工作

---

### Phase 7：lwIP 替换 — ppp-lwip（⭐ 独立子项目，预估：8-12 周）

**参见 `docs/lwip-spec.md` 完整技术规格**

本项目作为**独立 crate 维护**，可单独发布到 crates.io。

```rust
// crates/rust-ppp-lwip/src/
/// 基于 smoltcp 的嵌入式 TCP/IP 栈，完全替代 lwIP
pub struct LwipStack { ... }
pub struct LwipSocket { ... }        // lwIP netconn API 等价
pub struct LwipUdpSocket { ... }
pub struct LwipTcpSocket { ... }
pub struct LwipRawSocket { ... }
```

**核心功能清单**：
- [ ] IP 分片与重组（IPv4）
- [ ] TCP 状态机（listen/connect/send/recv/close）
- [ ] UDP 收发
- [ ] ICMP 处理 (Echo/Error)
- [ ] 多网络接口
- [ ] ARP 解析
- [ ] 路由表
- [ ] lwIP `netconn` API 兼容层（可选）
- [ ] 零拷贝接口（`pbuf` 等价）
- [ ] 内存池管理
- [ ] 性能基准测试（对比 lwIP）

**设计原则**：
1. **零 unsafe**：除非直接操作 smoltcp 内部缓冲区
2. **API 完整**：覆盖 openppp2 中 lwIP 的所有使用点
3. **模块化**：可独立编译、测试、发布
4. **异步友好**：提供 `async` 接口

---

### Phase 8：集成与验证（预估：4 周）

**目标**：完整 VPN 链路可用，通过所有测试

- [ ] ppp-lwip 集成到 ppp-server 和 ppp-client
- [ ] 移除 C++ 版本的 lwIP 外部依赖
- [ ] 端到端集成测试（server + client 在 Docker 中）
- [ ] 性能基准：对比 C++ 原始版本的吞吐量
- [ ] 内存安全性审计（clippy + miri）
- [ ] 文档完善
- [ ] 发布 v1.0

**里程碑**：`rust_ppp2` 可替代 `openppp2` 投入生产

---

## 时间线

```
Phase 0: 基础设施        ██                       第 1 周
Phase 1: ppp-core        ██████                   第 2-4 周
Phase 2: ppp-protocol    ████                     第 5-6 周
Phase 3: ppp-transport   ████████                 第 7-10 周
Phase 4: ppp-tap         ██████                   第 11-13 周
Phase 5: ppp-server      ██████████               第 14-18 周
Phase 6: ppp-client      ██████████               第 19-23 周
Phase 7: ppp-lwip        ══════════════════════   第 11-22 周（并行）
Phase 8: 集成验证         ████████                 第 24-27 周
                               ┌─────────────────────┐
                               │ 总计: ~27 周（6个月） │
                               └─────────────────────┘
```

> **注**：Phase 7 (ppp-lwip) 与 Phase 4-6 可并行推进，因为 ppp-lwip 独立于其他模块。
> Phase 1-3 阶段可以使用 C++ 原有 lwIP（通过 FFI 或直接复用 C 库）作为过渡。

---

## MVP 里程碑定义

| 里程碑 | 时间 | 可交付物 |
|--------|------|---------|
| **M0** | 第 1 周 | 项目骨架、CI、代码规范 |
| **M1** | 第 4 周 | 配置解析 + 加密解密双向兼容 |
| **M2** | 第 6 周 | 协议帧 Pack/Unpack 兼容 |
| **M3** | 第 10 周 | UDP 聚合传输通道可用 |
| **M4** | 第 18 周 | 服务端 MVP（单节点可用） |
| **M5** | 第 23 周 | 客户端 MVP（HTTP 代理可用） |
| **M6** | 第 22 周 | ppp-lwip 独立发布 |
| **M7** | 第 27 周 | 完整 VPN 链路 + 生产就绪 |
