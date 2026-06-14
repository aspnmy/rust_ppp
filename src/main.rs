// rust_ppp2 — PPP PRIVATE NETWORK™ 2 VPN (Rust rewrite of openppp2)
// Entry point: pppd daemon

// 可选分配器：Windows 默认 mimalloc（jemalloc 在 MSYS2 无法编译）
#[cfg(feature = "jemalloc")]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use clap::Parser;

#[derive(Parser)]
#[command(name = "pppd", version, about = "PPP PRIVATE NETWORK™ 2 VPN daemon")]
struct Cli {
    /// Config file path
    #[arg(short, long, default_value = "appsettings.json")]
    config: String,

    /// Run as server
    #[arg(long)]
    server: bool,

    /// Run as client
    #[arg(long)]
    client: bool,

    /// Server node ID (server mode)
    #[arg(long, default_value = "1")]
    node: u32,

    /// Server address (client mode)
    #[arg(long)]
    connect: Option<String>,

    /// Verbose logging
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn main() {
    let cli = Cli::parse();

    // Initialize logging
    let level = match cli.verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    tracing_subscriber::fmt()
        .with_env_filter(format!("ppp={}", level))
        .init();

    tracing::info!(
        "rust_ppp2 v{} starting (allocator: {})",
        env!("CARGO_PKG_VERSION"),
        if cfg!(feature = "jemalloc") {
            "jemalloc"
        } else if cfg!(feature = "mimalloc") {
            "mimalloc"
        } else {
            "system"
        }
    );

    // Load configuration (Phase 1 will parse with serde)
    let config_str = match std::fs::read_to_string(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Failed to read config '{}': {}", cli.config, e);
            std::process::exit(1);
        }
    };
    tracing::info!("Config loaded from: {} ({} bytes)", cli.config, config_str.len());

    let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");

    if cli.server {
        tracing::info!("Starting in SERVER mode (node={})", cli.node);
        // TODO: Phase 5 — server implementation
        rt.block_on(async {
            tracing::warn!("Server mode not yet implemented");
        });
    } else if cli.client {
        let addr = cli.connect.as_deref().unwrap_or("ppp://localhost:20000/");
        tracing::info!("Starting in CLIENT mode (connect={})", addr);
        // TODO: Phase 6 — client implementation
        rt.block_on(async {
            tracing::warn!("Client mode not yet implemented");
        });
    } else {
        tracing::error!("Must specify --server or --client");
        std::process::exit(1);
    }
}
