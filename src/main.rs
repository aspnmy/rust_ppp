// rust_ppp2 — PPP PRIVATE NETWORK™ 2 VPN (Rust rewrite of openppp2)
// Entry point: pppd daemon

// Optional allocator: mimalloc (default, works on Windows) or jemalloc
#[cfg(feature = "jemalloc")]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use clap::Parser;
use rust_ppp_core::AppConfiguration;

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

    // Initialize tracing/logging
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

    // Load and parse configuration
    let config: AppConfiguration = match AppConfiguration::from_file(&cli.config) {
        Ok(c) => {
            tracing::info!("Config loaded from: {}", cli.config);
            c
        }
        Err(e) => {
            tracing::error!("Failed to load config '{}': {}", cli.config, e);
            std::process::exit(1);
        }
    };

    // Validate mode selection
    if cli.server == cli.client {
        tracing::error!("Must specify exactly one of --server or --client");
        std::process::exit(1);
    }

    let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");

    if cli.server {
        tracing::info!("Starting in SERVER mode (node={})", cli.node);
        rt.block_on(async {
            run_server(config, cli.node).await;
        });
    } else {
        let addr = cli
            .connect
            .as_deref()
            .unwrap_or(&config.client.server)
            .to_string();
        tracing::info!("Starting in CLIENT mode (connect={})", addr);
        rt.block_on(async {
            run_client(config, addr).await;
        });
    }
}

/// Run the server-side VPN.
async fn run_server(config: AppConfiguration, _node_id: u32) {
    let server_config = rust_ppp_server::ServerConfig::from(config);

    let mut server = rust_ppp_server::VirtualEthernetManagedServer::new(server_config);
    match server.run().await {
        Ok(()) => tracing::info!("Server shut down gracefully"),
        Err(e) => tracing::error!("Server exited with error: {}", e),
    }
}

/// Run the client-side VPN.
async fn run_client(config: AppConfiguration, server_addr: String) {
    use rust_ppp_client::VEthernetExchanger;

    let exchanger = VEthernetExchanger::new(config.client.bandwidth);
    match exchanger.connect(&server_addr).await {
        Ok(()) => tracing::info!("Client connected to {server_addr}"),
        Err(e) => {
            tracing::error!("Client failed to connect: {e}");
            return;
        }
    }

    // Keep running until Ctrl+C
    tokio::signal::ctrl_c().await.unwrap_or_else(|e| {
        tracing::warn!("Failed to install Ctrl+C handler: {e}");
    });

    let _ = exchanger.disconnect().await;
    tracing::info!("Client disconnected");
}
