# rust_ppp2

**PPP PRIVATE NETWORK™ 2** — Rust 重写 openppp2 VPN。

## 项目状态

🔄 **进行中** — 分阶段重构，参见 [docs/PLAN.md](docs/PLAN.md)

## 架构

```
crates/
├── rust-ppp-core/        [Phase 1] 核心：配置、加密、通用类型
├── rust-ppp-protocol/    [Phase 2] 协议：VirtualEthernetPacket
├── rust-ppp-transport/   [Phase 3] 传输层：UDP聚合/TCP/WebSocket
├── rust-ppp-tap/         [Phase 4] TUN/TAP 虚拟网卡适配器
├── rust-ppp-server/      [Phase 5] 服务端：交换机+托管服务器
├── rust-ppp-client/      [Phase 6] 客户端：交换器+代理
├── rust-ppp-proxy/       [Phase 6] HTTP/SOCKS5 代理
└── rust-ppp-lwip/        [Phase 7] ⭐ lwIP 替代品（独立子项目）
```

## 构建

```bash
# 完整构建
cargo build --release

# 仅构建特定 crate
cargo build -p rust-ppp-core
cargo build -p rust-ppp-lwip
```

## 运行

```bash
# 服务端
cargo run --release -- --server --node 1 -c appsettings.json

# 客户端
cargo run --release -- --client --connect ppp://server-ip:20000/ -c appsettings.json
```

## 项目计划

详细分阶段计划见 [docs/PLAN.md](docs/PLAN.md)。总预估 **27 周（6 个月）**。
lwIP 替换（`rust-ppp-lwip`）作为独立子项目维护，技术规格见 [docs/lwip-spec.md](docs/lwip-spec.md)。

## 许可

MIT OR Apache-2.0
