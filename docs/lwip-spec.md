# ppp-lwip 技术规格书

## 概述

`ppp-lwip` 是基于 `smoltcp` 构建的嵌入式 TCP/IP 协议栈，旨在**完全替代 lwIP** 在 openppp2 / rust_ppp2 项目中的角色。

**关键原则**：
- **独立维护**：可作为独立 crate 发布到 crates.io，不依赖 rust_ppp2 其他模块
- **API 完整**：覆盖 lwIP 在 openppp2 中使用的所有功能点
- **零 unsafe**：除非直接操作 smoltcp 内部缓冲区
- **性能对标**：吞吐量不低于原始 lwIP + C++ 组合

---

## 背景：lwIP 在 openppp2 中的角色

通过代码分析（249 处 lwIP 引用），lwIP 在 openppp2 中的用途：

| 功能 | 使用频率 | 说明 |
|------|---------|------|
| **IP 帧解析/构造** | 高 | `ip_frame`, `udp_frame`, `icmp_frame` |
| **校验和计算** | 中 | IP/TCP/UDP/ICMP 校验和 |
| **IP 分片/重组** | 中 | 大包分片和接收重组 |
| **TCP 状态机** | 低 | 连接跟踪相关 |
| **pbuf 内存管理** | 高 | 缓冲区引用计数 |
| **netif 接口管理** | 中 | 多接口路由 |

---

## 架构设计

```
┌───────────────────────────────────────────────────────────────┐
│                       ppp-lwip API                            │
│  ┌─────────────┐  ┌──────────────┐  ┌───────────────────────┐ │
│  │ LwipStack   │  │ LwipSocket   │  │ VirtualInterface      │ │
│  │ (全局状态)   │  │ (netconn等价) │  │ (TUN/TAP 虚拟网卡)    │ │
│  └──────┬──────┘  └──────┬───────┘  └───────────┬───────────┘ │
├─────────┼────────────────┼──────────────────────┼─────────────┤
│         ▼                ▼                      ▼              │
│  ┌───────────────────────────────────────────────────────────┐ │
│  │                  smoltcp 核心                              │ │
│  │  ┌────────┐ ┌────────┐ ┌────────┐ ┌──────┐ ┌──────────┐ │ │
│  │  │ IPv4   │ │ IPv6   │ │ TCP    │ │ UDP  │ │ ICMP     │ │ │
│  │  │ 分片/  │ │        │ │ 状态机  │ │      │ │ Echo/Err │ │ │
│  │  │ 重组   │ │        │ │        │ │      │ │          │ │ │
│  │  └────────┘ └────────┘ └────────┘ └──────┘ └──────────┘ │ │
│  └───────────────────────────────────────────────────────────┘ │
└───────────────────────────────────────────────────────────────┘
```

### 核心抽象

#### 1. `LwipStack` — 全局协议栈状态

```rust
/// 全局 TCP/IP 栈实例，管理所有接口和 socket
pub struct LwipStack {
    inner: Mutex<StackInner>,
    interfaces: Vec<InterfaceId>,
}

struct StackInner {
    iface: smoltcp::iface::Interface,  // smoltcp 接口
    sockets: smoltcp::iface::SocketSet,
    // lwIP 兼容层
    raw_pbuf_pool: MemoryPool,
    packet_buffer: Vec<u8>,
}
```

#### 2. `LwipSocket` — 用户态 socket API（lwIP netconn 等价）

```rust
/// 类似 lwIP netconn API 的 socket 抽象
pub struct LwipSocket {
    handle: SocketHandle,
    stack: Arc<LwipStack>,
}

impl LwipSocket {
    // TCP
    pub async fn bind(&self, endpoint: (IpAddress, u16)) -> Result<()>;
    pub async fn listen(&self, backlog: usize) -> Result<()>;
    pub async fn accept(&self) -> Result<(LwipSocket, (IpAddress, u16))>;
    pub async fn connect(&self, remote: (IpAddress, u16)) -> Result<()>;
    pub async fn send(&self, data: &[u8]) -> Result<usize>;
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize>;

    // UDP
    pub async fn send_to(&self, data: &[u8], remote: (IpAddress, u16)) -> Result<()>;
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, (IpAddress, u16))>;

    // Raw
    pub async fn send_raw(&self, packet: &[u8], proto: IpProtocol) -> Result<()>;

    // ICMP
    pub async fn send_icmp_echo(&self, id: u16, seq: u16, data: &[u8]);

    pub fn close(&self) -> Result<()>;
}
```

#### 3. 帧辅助函数

```rust
/// IP 帧解析/构造（对应 C++ IPFrame / UdpFrame / IcmpFrame）
pub mod frame {
    pub struct IpFrame { ... }
    pub struct UdpFrame { ... }
    pub struct IcmpFrame { ... }

    impl IpFrame {
        pub fn parse(data: &[u8]) -> Result<Self>;
        pub fn checksum(&self) -> u16;
        pub fn reassemble(fragments: &[&[u8]]) -> Result<Vec<u8>>;
        pub fn fragment(packet: &[u8], mtu: usize) -> Result<Vec<Vec<u8>>>;
    }
}
```

---

## 功能矩阵：vs lwIP

| lwIP 功能 | ppp-lwip | 实现方案 | 优先级 |
|-----------|----------|---------|--------|
| `pbuf_alloc` / `pbuf_free` | `PacketBuffer` | smoltcp 内置 + 自定义 pool | P0 |
| `pbuf_copy` / `pbuf_take` | `PacketBuffer::clone` | bytes::Bytes 引用计数 | P0 |
| `ip_output` | `Interface::send_ip` | smoltcp `send_ip_packet` | P0 |
| `ip_input` | `Interface::receive` | smoltcp 轮询 | P0 |
| `ip_reass` 分片重组 | `IpFrame::reassemble` | 手动实现 + smoltcp 分片 API | P1 |
| `tcp_bind/listen/accept` | `LwipSocket` | smoltcp `SocketSet::add` | P1 |
| `tcp_connect/send/recv` | `LwipSocket` | smoltcp TCP socket | P1 |
| `udp_send/recv` | `LwipSocket` | smoltcp UDP socket | P1 |
| `icmp_dest_unreach` | `frame::IcmpFrame` | 手动构造 | P2 |
| `netif_add` | `LwipStack::add_interface` | smoltcp `Interface` | P0 |
| `netif_set_up/down` | `LwipStack::set_up` | smoltcp 接口控制 | P1 |
| `inet_chksum` | `frame::checksum` | 使用 `smoltcp::wire::checksum` | P0 |
| DHCP 客户端 | `DhcpClient` | smoltcp `dhcpv4` feature | P2 |
| ARP 解析 | 内置 | smoltcp ARP 自动处理 | P0 |
| DNS 解析 | — | 不重写，外部使用 `trust-dns` | — |

---

## API 使用示例

### 在 ppp-server 中使用

```rust
use ppp_lwip::{LwipStack, LwipSocket, IpAddress};

let stack = Arc::new(LwipStack::new());
stack.add_interface(tun_fd, IpAddress::v4(10, 0, 0, 1), 1500)?;

// 创建 TCP socket（类似 lwIP netconn）
let mut listener = stack.socket()?;
listener.bind((IpAddress::ANY, 80))?;
listener.listen(10)?;

// 异步 accept
let (client, remote) = listener.accept().await?;
println!("Connection from: {}", remote);
```

### 帧级别操作（对应 IPFrame/UdpFrame）

```rust
use ppp_lwip::frame::{IpFrame, UdpFrame, checksum};

// 解析收到的 IP 帧
let ip = IpFrame::parse(&packet)?;
let udp = UdpFrame::from_ip(&ip)?;

// 计算校验和
let csum = checksum::pseudo_ip(ip.source(), ip.dest(), udp.data(), Protocol::Udp);

// 分片
let fragments = IpFrame::fragment(&large_packet, 1400)?;
```

---

## 性能目标

| 指标 | 目标 | 对比 lwIP |
|------|------|-----------|
| 单连接吞吐量 | ≥ 800 Mbps | lwIP ~1000 Mbps |
| 分片重组吞吐量 | ≥ 400 Mbps | lwIP ~500 Mbps |
| 内存占用 | ≤ 5 MB 堆 | lwIP ~3 MB |
| 延迟增加 | ≤ 50 μs | 基线 |

---

## 发布计划

```
v0.1.0  ─  基础栈：LwipStack + 帧辅助函数 + checksum
v0.2.0  ─  TCP socket API：bind/listen/accept/connect/send/recv
v0.3.0  ─  UDP + Raw socket API
v0.4.0  ─  IP 分片/重组 + ICMP
v0.5.0  ─  性能优化 + 与 C++ lwIP 集成的端到端测试
v1.0.0  ─  生产就绪，完整替代 lwIP
```

---

## 测试策略

```rust
#[cfg(test)]
mod tests {
    // 单元测试：帧解析/构造
    #[test]
    fn test_ip_frame_parse() { ... }

    #[test]
    fn test_tcp_checksum() { ... }

    #[test]
    fn test_ip_fragment_reassemble() { ... }

    // 集成测试：模拟网络对
    #[tokio::test]
    async fn test_tcp_echo() {
        // 用 LwipStack 建立两个虚拟接口
        // 一个作为 server，一个作为 client
        // 验证 TCP echo 正确
    }

    // 兼容性测试：与 C++ lwIP 互操作
    #[test]
    fn test_compatibility_with_lwip_packets() {
        // 使用从 C++ 版本抓取的报文
        // 验证解析结果一致
    }

    // 性能基准
    #[bench]
    fn bench_ip_checksum_vs_lwip(b: &mut Bencher) {
        // 对比校验和计算速度
    }
}
```
