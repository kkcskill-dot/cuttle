//! Cuttle guard: masking gateway between internal clients and external LLM APIs.

pub mod audit;
pub mod config;
pub mod detect;
pub mod mask;
pub mod proxy;
pub mod restore;
pub mod sse;
pub mod surrogate;

use anyhow::Result;

/// Build the masking engine from config and an HMAC key.
pub fn build_engine(cfg: &config::Config, hmac_key: Vec<u8>) -> Result<mask::MaskEngine> {
    let detector = detect::Detector::new(cfg)?;
    let surrogator = surrogate::Surrogator::new(hmac_key);
    Ok(mask::MaskEngine::new(detector, surrogator, cfg.policy.clone(), cfg.server.mask_cache_entries))
}
