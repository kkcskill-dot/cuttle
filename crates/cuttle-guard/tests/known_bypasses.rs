//! Known masking bypasses found on 2026-12-03 (see docs/HANDOFF.md §5).
//!
//! Each test asserts the *desired* behavior (no original reaches upstream) and
//! is `#[ignore]`d until fixed. Run them with:
//!
//!     cargo test --test known_bypasses -- --ignored
//!
//! When a gap is fixed, remove its `#[ignore]` so it becomes a regression test.

use cuttle_guard::{build_engine, config::Config, mask::MaskEngine};
use serde_json::{json, Value};

const KEY: &str = "AKIAIOSFODNN7EXAMPLE";

fn engine() -> MaskEngine {
    let cfg =
        Config::parse("[server]\n[upstream]\n[[dictionary]]\ncategory = \"PROJECT\"\ncanonical = \"Alpha\"\n").unwrap();
    build_engine(&cfg, vec![1; 32]).unwrap()
}

fn assert_masked(body: Value, forbidden: &[&str]) {
    let out = engine().mask_request(body).body.to_string();
    for f in forbidden {
        assert!(!out.contains(f), "upstream payload still contains {f:?}: {out}");
    }
}

#[test]
fn baseline_text_is_masked() {
    assert_masked(json!({"messages": [{"role": "user", "content": format!("key {KEY}")}]}), &[KEY]);
}

#[test]
#[ignore = "known gap: object keys in tool_use input are not scanned"]
fn tool_use_input_object_keys() {
    assert_masked(
        json!({"messages": [{"role": "assistant", "content": [
            {"type": "tool_use", "id": "t", "name": "x", "input": {KEY: 1}}
        ]}]}),
        &[KEY],
    );
}

#[test]
#[ignore = "known gap: thinking blocks pass unscanned (forgeable); should block if detections exist"]
fn thinking_block() {
    let out = engine().mask_request(json!({"messages": [{"role": "assistant", "content": [
        {"type": "thinking", "thinking": format!("key {KEY}"), "signature": "forged"}
    ]}]}));
    assert!(out.block.is_some() || !out.body.to_string().contains(KEY));
}

#[test]
#[ignore = "known gap: unknown top-level fields (e.g. mcp_servers tokens) pass unscanned"]
fn unknown_top_level_field() {
    assert_masked(json!({"messages": [], "mcp_servers": [{"url": "https://x", "authorization_token": KEY}]}), &[KEY]);
}

#[test]
#[ignore = "known gap: tools input_schema is scanned only in description fields"]
fn tools_schema_enum() {
    assert_masked(
        json!({"messages": [], "tools": [{"name": "t", "input_schema":
            {"type": "object", "properties": {"p": {"enum": [KEY]}}}}]}),
        &[KEY],
    );
}

#[test]
#[ignore = "known gap: no Unicode normalization (zero-width chars)"]
fn zero_width_in_key() {
    assert_masked(
        json!({"messages": [{"role": "user", "content": "key AKIA\u{200b}IOSFODNN7EXAMPLE"}]}),
        &["AKIA\u{200b}"],
    );
}

#[test]
#[ignore = "known gap: no Unicode normalization (zero-width chars)"]
fn zero_width_in_term() {
    assert_masked(json!({"messages": [{"role": "user", "content": "Al\u{200b}pha 일정"}]}), &["Al\u{200b}pha"]);
}

#[test]
#[ignore = "known gap: no NFKC normalization (fullwidth chars)"]
fn fullwidth_term() {
    assert_masked(json!({"messages": [{"role": "user", "content": "Ａｌｐｈａ 일정"}]}), &["Ａｌｐｈａ"]);
}

#[test]
#[ignore = "known gap: secrets split across adjacent text blocks"]
fn split_across_blocks() {
    let out = engine()
        .mask_request(json!({"messages": [{"role": "user", "content": [
            {"type": "text", "text": "key AKIAIOSFOD"},
            {"type": "text", "text": "NN7EXAMPLE"}
        ]}]}))
        .body;
    let joined: String =
        out["messages"][0]["content"].as_array().unwrap().iter().map(|b| b["text"].as_str().unwrap_or("")).collect();
    assert!(!joined.contains(KEY), "{joined}");
}

#[test]
#[ignore = "known gap: base64/hex encoded secrets (common in Kubernetes Secrets)"]
fn base64_encoded_key() {
    assert_masked(
        json!({"messages": [{"role": "user", "content": "data:\n  AWS_KEY: QUtJQUlPU0ZPRE5ON0VYQU1QTEU="}]}),
        &["QUtJQUlPU0ZPRE5ON0VYQU1QTEU="],
    );
}
