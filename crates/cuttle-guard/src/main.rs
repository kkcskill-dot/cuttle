use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};

use cuttle_guard::config::{self, Config};
use cuttle_guard::{build_engine, proxy};

#[derive(Parser)]
#[command(name = "cuttle-guard", version, about = "Cuttle masking gateway for external LLM APIs")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the gateway.
    Serve {
        #[arg(short, long, default_value = "cuttle.toml")]
        config: PathBuf,
    },
    /// Mask text from stdin and print the result with findings (for tuning rules).
    Scan {
        #[arg(short, long, default_value = "cuttle.toml")]
        config: PathBuf,
    },
    /// Print the SHA-256 of a client token read from stdin (for `[[clients]]`).
    HashToken,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    match Cli::parse().cmd {
        Cmd::HashToken => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            println!("{}", hex::encode(Sha256::digest(s.trim().as_bytes())));
        }
        Cmd::Scan { config } => {
            let cfg = Config::load(&config)?;
            let engine = build_engine(&cfg, config::hmac_key_from_env(&cfg.server.hmac_key_env)?)?;
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            let m = engine.mask_text(&s);
            println!("{}", m.value);
            eprintln!("--- findings: {}", m.findings.len());
            for f in &m.findings {
                eprintln!("{}\t{}", f.label, f.fingerprint);
            }
            if let Some(b) = m.block {
                eprintln!("--- BLOCK: {b}");
            }
        }
        Cmd::Serve { config } => {
            let cfg = Config::load(&config)?;
            let key = config::hmac_key_from_env(&cfg.server.hmac_key_env)?;
            let upstream_key = std::env::var(&cfg.upstream.api_key_env)
                .with_context(|| format!("{} is not set", cfg.upstream.api_key_env))?;
            if cfg.clients.is_empty() {
                tracing::warn!("no [[clients]] configured: every request will be rejected");
            }
            let engine = build_engine(&cfg, key)?;
            let state = Arc::new(proxy::AppState::new(&cfg, engine, upstream_key)?);
            let app = proxy::router(state, cfg.server.max_body_bytes);
            let listener = tokio::net::TcpListener::bind(&cfg.server.listen).await?;
            tracing::info!(listen = %cfg.server.listen, upstream = %cfg.upstream.base_url, "cuttle-guard started");
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
        }
    }
    Ok(())
}
