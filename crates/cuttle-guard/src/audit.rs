//! De-identified audit log (JSON lines via `tracing`, target `cuttle::audit`).
//!
//! Plaintext is never logged: only labels, counts and keyed HMAC fingerprints.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::mask::MaskedRequest;

pub fn request(request_id: &str, client: &str, path: &str, action: &str, m: &MaskedRequest, elapsed: Duration) {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for f in &m.findings {
        *counts.entry(f.label.as_str()).or_default() += 1;
    }
    let fingerprints: Vec<String> =
        m.findings.iter().take(50).map(|f| format!("{}:{}", f.label, f.fingerprint)).collect();
    tracing::info!(
        target: "cuttle::audit",
        event = "request",
        request_id,
        client,
        path,
        action,
        block_rule = m.block.as_deref().unwrap_or(""),
        counts = %serde_json::to_string(&counts).unwrap_or_default(),
        fingerprints = %fingerprints.join(","),
        cache_hits = m.cache_hits,
        cache_misses = m.cache_misses,
        mask_ms = elapsed.as_secs_f64() * 1000.0,
    );
}

/// The model put a redacted-credential marker into a tool call. The credential
/// was NOT restored, but this is a strong prompt-injection / exfiltration signal.
pub fn alerts(request_id: &str, client: &str, block_indices: &[u64]) {
    if block_indices.is_empty() {
        return;
    }
    tracing::warn!(
        target: "cuttle::audit",
        event = "credential_marker_in_tool_use",
        request_id,
        client,
        blocks = ?block_indices,
    );
}
