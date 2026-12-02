//! Gateway configuration (TOML).
//!
//! Secrets are never stored in the config file itself: the HMAC key and the
//! upstream API key are read from environment variables whose *names* are
//! configured here.

use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
    /// Clients allowed to call the gateway. Each gets an internal token; the
    /// real upstream key stays inside the gateway (credential custody).
    #[serde(default)]
    pub clients: Vec<ClientConfig>,
    #[serde(default)]
    pub internal_domains: Vec<String>,
    #[serde(default)]
    pub dictionary: Vec<DictionaryEntry>,
    #[serde(default)]
    pub block: Vec<BlockRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_body_limit")]
    pub max_body_bytes: usize,
    #[serde(default = "default_cache_entries")]
    pub mask_cache_entries: usize,
    /// Environment variable holding the HMAC key (hex, >= 32 bytes).
    #[serde(default = "default_hmac_env")]
    pub hmac_key_env: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    #[serde(default = "default_upstream")]
    pub base_url: String,
    #[serde(default = "default_upstream_key_env")]
    pub api_key_env: String,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Image blocks cannot be scanned (no OCR in Phase 1).
    #[serde(default = "yes")]
    pub allow_images: bool,
    /// Document blocks (base64 PDF etc.) cannot be scanned; blocked by default.
    #[serde(default)]
    pub allow_documents: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self { allow_images: true, allow_documents: false }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub name: String,
    /// SHA-256 (hex) of the client's internal token. The plain token is never stored.
    pub token_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestorePolicy {
    /// Restore in text and in tool_use inputs.
    Always,
    /// Restore only in text shown to the user, never in tool_use inputs.
    TextOnly,
    /// Never restore (the surrogate stays in the response).
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EntryAction {
    #[default]
    Mask,
    Block,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DictionaryEntry {
    /// e.g. "PROJECT", "CLIENT", "SYSTEM".
    pub category: String,
    /// Short ASCII prefix for surrogates, e.g. "prj". Defaults to the first
    /// three letters of the category.
    #[serde(default)]
    pub prefix: Option<String>,
    pub canonical: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default = "default_restore")]
    pub restore: RestorePolicy,
    #[serde(default)]
    pub action: EntryAction,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockRule {
    pub name: String,
    /// Regular expression (Rust `regex` syntax, linear time).
    pub pattern: String,
}

fn default_listen() -> String {
    "127.0.0.1:8787".into()
}
fn default_body_limit() -> usize {
    64 * 1024 * 1024
}
fn default_cache_entries() -> usize {
    50_000
}
fn default_hmac_env() -> String {
    "CUTTLE_HMAC_KEY".into()
}
fn default_upstream() -> String {
    "https://api.anthropic.com".into()
}
fn default_upstream_key_env() -> String {
    "CUTTLE_UPSTREAM_API_KEY".into()
}
fn default_timeout() -> u64 {
    600
}
fn default_restore() -> RestorePolicy {
    RestorePolicy::Always
}
fn yes() -> bool {
    true
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).with_context(|| format!("reading config {}", path.display()))?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(raw).context("parsing config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        for c in &self.clients {
            if c.token_sha256.len() != 64 || hex::decode(&c.token_sha256).is_err() {
                bail!("client {}: token_sha256 must be 64 hex chars", c.name);
            }
        }
        for d in &self.dictionary {
            if d.canonical.trim().is_empty() {
                bail!("dictionary entry with empty canonical");
            }
            if let Some(p) = &d.prefix {
                if p.is_empty() || !p.chars().all(|c| c.is_ascii_alphabetic()) {
                    bail!("dictionary prefix {p:?} must be ASCII letters");
                }
            }
        }
        Ok(())
    }
}

/// Read and decode the HMAC key from the environment.
pub fn hmac_key_from_env(var: &str) -> Result<Vec<u8>> {
    let v = std::env::var(var).with_context(|| format!("{var} is not set"))?;
    let key = hex::decode(v.trim()).with_context(|| format!("{var} must be hex"))?;
    if key.len() < 32 {
        bail!("{var} must be at least 32 bytes (64 hex chars)");
    }
    Ok(key)
}
