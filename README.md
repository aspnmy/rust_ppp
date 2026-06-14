# rust_ppp2 — PPP PRIVATE NETWORK™ 2

**A high-performance, cross-platform VPN daemon — Rust rewrite of openppp2.**

rust_ppp2 is a complete rewrite of the openppp2 VPN project in Rust. It provides a lightweight, secure, and efficient virtual private network with support for multiple transport protocols, encryption schemes, and proxy modes.

---

## Architecture

rust_ppp2 is organized as a Cargo workspace with **8 interdependent crates**:

| Crate | Description |
|-------|-------------|
| `rust-ppp-core` | Core types, configuration parsing (JSON), cryptography primitives (AES-CFB/GCM, ChaCha20-Poly1305, delta encoding, data shuffling) |
| `rust-ppp-protocol` | VirtualEthernetPacket binary protocol — serialization, encryption, XOR masking |
| `rust-ppp-transport` | Abstract transport layer with UDP, TCP, WebSocket, multi-path aggregation, and connection multiplexing |
| `rust-ppp-tap` | Cross-platform TUN/TAP virtual adapter abstraction (Linux `tun`, Windows `wintun`, macOS `utun`) |
| `rust-ppp-server` | Server-side VPN — NAT table, client session management, ICMP handling, idle cleanup |
| `rust-ppp-client` | Client-side VPN — connection management, exponential backoff reconnection, token bucket bandwidth control |
| `rust-ppp-proxy` | HTTP CONNECT and SOCKS5 (RFC 1928) proxy implementations |
| `rust-ppp-lwip` | Lightweight lwIP-compatible TCP/IP stack built on smoltcp |

The final binary (`pppd`) ties everything together via a simple CLI interface.

---

## Features

- **Cross-platform**: Windows (wintun), Linux (tun), macOS (utun)
- **Multiple transport protocols**: UDP (datagram), TCP (length-delimited framing), WebSocket (WS/WSS)
- **Multi-path aggregation**: Combine multiple UDP paths with health checking
- **Connection multiplexing**: Share a single transport for multiple logical streams
- **Encryption**: AES-128/256-CFB, AES-256-GCM, ChaCha20-Poly1305
- **Obfuscation**: XOR header masking, delta encoding, data shuffling
- **Proxy support**: SOCKS5 (RFC 1928, CONNECT, IPv4/Domain), HTTP CONNECT (hyper v1)
- **Bandwidth control**: Token bucket rate limiter
- **Connection resilience**: Exponential backoff reconnection
- **Embedded TCP/IP**: smoltcp-based lightweight stack (lwIP-compatible API)
- **Memory allocator**: mimalloc (default, cross-platform) or jemalloc (Linux/macOS)
- **Comprehensive testing**: 110+ unit tests across all crates

---

## Quick Start

### Prerequisites

- Rust 1.75+ (install via [rustup](https://rustup.rs/))
- TUN/TAP driver:
  - **Windows**: Install [Wintun](https://www.wintun.net/)
  - **Linux**: Kernel module `tun` (usually pre-installed)
  - **macOS**: Built-in utun support

### Build

```bash
# Default build (mimalloc allocator)
cargo build --release

# Build with jemalloc allocator (Linux/macOS only)
cargo build --release --no-default-features --features jemalloc

# Run all tests
cargo test
```

### Usage

```bash
# Server mode
pppd --server --config appsettings.json

# Client mode
pppd --client --config appsettings.json --connect "ppp://vpn.example.com:20000/"
```

### CLI Options

```
Usage: pppd [OPTIONS] --config <CONFIG> <--server|--client>

Options:
  -c, --config <CONFIG>    Config file path (default: appsettings.json)
      --server             Run as server
      --client             Run as client
      --node <NODE>        Server node ID (default: 1)
      --connect <CONNECT>  Server address for client mode
  -v, --verbose...         Verbose logging (-v: debug, -vv: trace)
  -h, --help               Print help
  -V, --version            Print version
```

---

## Configuration

rust_ppp2 uses a JSON configuration file. See `appsettings.json` for the full schema.

Key configuration sections:

- **`key`**: Encryption key configuration (algorithm, key material)
- **`server`**: Server mode settings (bind address, port, node ID)
- **`client`**: Client mode settings (server address, bandwidth limits)
- **`tcp`**: TCP transport settings
- **`udp`**: UDP transport settings
- **`proxy`**: HTTP/SOCKS5 proxy settings

---

## Development

### Project Structure

```
rust_ppp2/
├── Cargo.toml                 # Workspace manifest
├── src/main.rs                # Binary entry point (pppd)
├── crates/
│   ├── rust-ppp-core/         # Core types, crypto, configuration
│   ├── rust-ppp-protocol/     # VirtualEthernetPacket protocol
│   ├── rust-ppp-transport/    # Transport layer (UDP, TCP, WS, mux, aggligator)
│   ├── rust-ppp-tap/          # TUN/TAP virtual adapter
│   ├── rust-ppp-server/       # Server-side VPN logic
│   ├── rust-ppp-client/       # Client-side VPN logic
│   ├── rust-ppp-proxy/        # HTTP/SOCKS5 proxy
│   └── rust-ppp-lwip/         # Embedded TCP/IP stack (smoltcp)
└── .github/workflows/
    ├── ci.yml                 # CI (check, lint, test, build)
    └── release.yml            # Release workflow (11 platforms)
```

### CI / Release

- **CI**: Automatically runs on every push/PR to `main` — checks, lints (clippy + warnings as errors), fmt, tests (default + jemalloc features), and builds on Ubuntu, Windows, and macOS.
- **Release**: Triggered by pushing a tag matching `v*`. Builds `pppd` for **11 target platforms** (Linux x86_64/ARM/i686, macOS Intel/Apple Silicon, Windows x86_64/i686) and publishes them as GitHub Release assets.

### Testing

```bash
# Run all tests in the workspace
cargo test --workspace

# Run tests with a specific feature set
cargo test --features jemalloc

# Run tests for a single crate
cargo test -p rust-ppp-core
```

---

## License

PPP PRIVATE NETWORK™ 2 — see the [LICENSE](LICENSE) file for details.
