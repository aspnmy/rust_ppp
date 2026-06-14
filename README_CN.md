# rust_ppp2 — PPP PRIVATE NETWORK™ 2

**高性能、跨平台 VPN 守护进程 — openppp2 的 Rust 重写版。**

rust_ppp2 是对 openppp2 VPN 项目的完整 Rust 重写，提供轻量、安全、高效的虚拟专用网络，支持多种传输协议、加密方案和代理模式。

---

## 架构

rust_ppp2 采用 Cargo workspace 组织，包含 **8 个相互依赖的 crate**：

| Crate | 说明 |
|-------|------|
| `rust-ppp-core` | 核心类型、配置解析（JSON）、加密原语（AES-CFB/GCM、ChaCha20-Poly1305、delta 编码、数据混淆） |
| `rust-ppp-protocol` | VirtualEthernetPacket 二进制协议 — 序列化、加密、XOR 掩码 |
| `rust-ppp-transport` | 抽象传输层 — UDP、TCP、WebSocket、多路径聚合、连接复用 |
| `rust-ppp-tap` | 跨平台 TUN/TAP 虚拟网卡抽象（Linux `tun`、Windows `wintun`、macOS `utun`）|
| `rust-ppp-server` | 服务端 VPN — NAT 表、客户端会话管理、ICMP 处理、空闲清理 |
| `rust-ppp-client` | 客户端 VPN — 连接管理、指数退避重连、令牌桶带宽控制 |
| `rust-ppp-proxy` | HTTP CONNECT 和 SOCKS5（RFC 1928）代理实现 |
| `rust-ppp-lwip` | 基于 smoltcp 的轻量 lwIP 兼容 TCP/IP 协议栈 |

最终二进制文件 `pppd` 通过简洁的 CLI 接口将上述所有模块整合在一起。

---

## 特性

- **跨平台**：Windows（wintun）、Linux（tun）、macOS（utun）
- **多传输协议**：UDP（数据报）、TCP（长度前缀帧）、WebSocket（WS/WSS）
- **多路径聚合**：组合多条 UDP 路径并带健康检查
- **连接复用**：单条传输通道承载多条逻辑流
- **加密支持**：AES-128/256-CFB、AES-256-GCM、ChaCha20-Poly1305
- **混淆技术**：XOR 头部掩码、delta 编码、数据混淆
- **代理支持**：SOCKS5（RFC 1928、CONNECT、IPv4/域名）、HTTP CONNECT（hyper v1）
- **带宽控制**：令牌桶速率限制器
- **连接韧性**：指数退避自动重连
- **嵌入式 TCP/IP**：基于 smoltcp 的轻量协议栈（lwIP 兼容 API）
- **内存分配器**：mimalloc（默认，跨平台）或 jemalloc（Linux/macOS）
- **全面测试**：110+ 单元测试覆盖所有 crate

---

## 快速开始

### 环境要求

- Rust 1.75+（通过 [rustup](https://rustup.rs/) 安装）
- TUN/TAP 驱动：
  - **Windows**：安装 [Wintun](https://www.wintun.net/)
  - **Linux**：内核模块 `tun`（通常预装）
  - **macOS**：内置 utun 支持

### 构建

```bash
# 默认构建（mimalloc 分配器）
cargo build --release

# 使用 jemalloc 分配器构建（仅 Linux/macOS）
cargo build --release --no-default-features --features jemalloc

# 运行全部测试
cargo test
```

### 使用

```bash
# 服务端模式
pppd --server --config appsettings.json

# 客户端模式
pppd --client --config appsettings.json --connect "ppp://vpn.example.com:20000/"
```

### CLI 选项

```
用法：pppd [选项] --config <CONFIG> <--server|--client>

选项：
  -c, --config <CONFIG>    配置文件路径（默认：appsettings.json）
      --server             以服务端模式运行
      --client             以客户端模式运行
      --node <NODE>        服务端节点 ID（默认：1）
      --connect <CONNECT>  客户端模式下的服务器地址
  -v, --verbose...         详细日志（-v：debug，-vv：trace）
  -h, --help               打印帮助信息
  -V, --version            打印版本号
```

---

## 配置

rust_ppp2 使用 JSON 格式的配置文件。详见 `appsettings.json` 完整模式。

主要配置段：

- **`key`**：加密密钥配置（算法、密钥材料）
- **`server`**：服务端模式设置（绑定地址、端口、节点 ID）
- **`client`**：客户端模式设置（服务器地址、带宽限制）
- **`tcp`**：TCP 传输设置
- **`udp`**：UDP 传输设置
- **`proxy`**：HTTP/SOCKS5 代理设置

---

## 开发

### 项目结构

```
rust_ppp2/
├── Cargo.toml                 # Workspace 清单
├── src/main.rs                # 二进制入口（pppd）
├── crates/
│   ├── rust-ppp-core/         # 核心类型、加密、配置
│   ├── rust-ppp-protocol/     # VirtualEthernetPacket 协议
│   ├── rust-ppp-transport/    # 传输层（UDP、TCP、WS、复用器、聚合器）
│   ├── rust-ppp-tap/          # TUN/TAP 虚拟网卡
│   ├── rust-ppp-server/       # 服务端 VPN 逻辑
│   ├── rust-ppp-client/       # 客户端 VPN 逻辑
│   ├── rust-ppp-proxy/        # HTTP/SOCKS5 代理
│   └── rust-ppp-lwip/         # 嵌入式 TCP/IP 协议栈（smoltcp）
└── .github/workflows/
    ├── ci.yml                 # CI（检查、lint、测试、构建）
    └── release.yml            # 发布工作流（11 个平台）
```

### CI / 发布

- **CI**：每次推送到 `main` 或 PR 时自动运行 — 检查、clippy（警告即错误）、格式化、测试（默认 + jemalloc 特性）、在 Ubuntu/Windows/macOS 上构建。
- **发布**：通过推送 `v*` 匹配的 tag 触发。为 **11 个目标平台**（Linux x86_64/ARM/i686、macOS Intel/Apple Silicon、Windows x86_64/i686）构建 `pppd` 并上传为 GitHub Release 资产。

### 测试

```bash
# 运行 workspace 中所有测试
cargo test --workspace

# 使用特定特性集运行测试
cargo test --features jemalloc

# 运行单个 crate 的测试
cargo test -p rust-ppp-core
```

---

## 许可证

PPP PRIVATE NETWORK™ 2 — 详见 [LICENSE](LICENSE) 文件。
