//! Policy-based restoration (unmasking) of upstream responses.
//!
//! Security properties (see docs/enforcement.md):
//! - Credentials have no `Mapping`, so they cannot be restored at all.
//! - Only surrogates produced while masking *this* request are restorable.
//!   A surrogate injected from elsewhere (another session, a web page) stays as is.
//! - tool_use inputs use a stricter map than text (`RestorePolicy::TextOnly`
//!   entries such as PII are never written into tool arguments).

use std::collections::HashMap;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde_json::Value;

use crate::config::RestorePolicy;
use crate::detect::rules::REDACTED_PREFIX;
use crate::mask::Mapping;
use crate::surrogate::{apply_style, style_of, Style};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// Text shown to the user.
    Text,
    /// Arguments of a tool call the agent will execute.
    ToolInput,
}

pub struct RestoreMap {
    /// lowercase surrogate → (exact surrogate, original)
    by_lower: HashMap<String, Vec<(String, String)>>,
    keys: Vec<String>,
    ac: Option<AhoCorasick>,
    max_len: usize,
}

impl RestoreMap {
    pub fn new(mappings: &[Mapping], ctx: Context) -> Self {
        let mut by_lower: HashMap<String, Vec<(String, String)>> = HashMap::new();
        for m in mappings {
            let allowed =
                matches!((m.policy, ctx), (RestorePolicy::Always, _) | (RestorePolicy::TextOnly, Context::Text));
            if allowed {
                by_lower
                    .entry(m.surrogate.to_ascii_lowercase())
                    .or_default()
                    .push((m.surrogate.clone(), m.original.clone()));
            }
        }
        // Drop ambiguous surrogates (HMAC prefix collision between different
        // originals): leaving a surrogate in place is safer than guessing.
        by_lower.retain(|_, v| {
            let first = v[0].1.to_lowercase();
            v.iter().all(|(_, o)| o.to_lowercase() == first)
        });
        let keys: Vec<String> = by_lower.keys().cloned().collect();
        let max_len = keys.iter().map(|k| k.len()).max().unwrap_or(0);
        let ac = if keys.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&keys)
                    .expect("surrogates are valid patterns"),
            )
        };
        Self { by_lower, keys, ac, max_len }
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn lookup(&self, matched: &str) -> Option<String> {
        let entries = self.by_lower.get(&matched.to_ascii_lowercase())?;
        if let Some((_, o)) = entries.iter().find(|(s, _)| s == matched) {
            return Some(o.clone());
        }
        // Tolerant restore: the model changed the surrogate's case
        // (e.g. `PRJABC123` for `Prjabc123`). Apply that case to the original.
        let original = &entries[0].1;
        if !original.is_ascii() {
            return Some(original.clone());
        }
        Some(match style_of(matched) {
            Style::Upper => original.to_ascii_uppercase(),
            Style::Lower => original.to_ascii_lowercase(),
            Style::Title => apply_style(original, Style::Title),
        })
    }

    /// Restore every complete surrogate in `text`.
    pub fn restore(&self, text: &str, json_escape: bool) -> String {
        let Some(ac) = &self.ac else { return text.to_string() };
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for m in ac.find_iter(text) {
            if let Some(orig) = self.lookup(&text[m.start()..m.end()]) {
                out.push_str(&text[last..m.start()]);
                out.push_str(&if json_escape { json_escape_str(&orig) } else { orig });
                last = m.end();
            }
        }
        out.push_str(&text[last..]);
        out
    }

    /// Restore string values (not keys) inside a JSON value.
    pub fn restore_value(&self, v: &mut Value) {
        match v {
            Value::String(s) => *s = self.restore(s, false),
            Value::Array(a) => a.iter_mut().for_each(|x| self.restore_value(x)),
            Value::Object(o) => o.values_mut().for_each(|x| self.restore_value(x)),
            _ => {}
        }
    }
}

fn json_escape_str(s: &str) -> String {
    let quoted = serde_json::to_string(s).expect("string serializes");
    quoted[1..quoted.len() - 1].to_string()
}

/// Incremental restorer for streamed text or partial JSON.
///
/// A surrogate may be split across SSE events (`prj` + `abc123`). The restorer
/// holds back the last `max_len` bytes so a surrogate is only replaced once it
/// is complete and its longest form is known.
pub struct StreamRestorer {
    map: Arc<RestoreMap>,
    json: bool,
    buf: String,
    /// Recent emitted output, to detect the credential marker across chunks.
    tail: String,
    saw_redacted_marker: bool,
}

impl StreamRestorer {
    pub fn new(map: Arc<RestoreMap>, json: bool) -> Self {
        Self { map, json, buf: String::new(), tail: String::new(), saw_redacted_marker: false }
    }

    pub fn saw_redacted_marker(&self) -> bool {
        self.saw_redacted_marker
    }

    pub fn push(&mut self, chunk: &str) -> String {
        self.buf.push_str(chunk);
        let hold = self.map.max_len.max(REDACTED_PREFIX.len());
        let mut safe_end = self.buf.len().saturating_sub(hold);
        while !self.buf.is_char_boundary(safe_end) {
            safe_end -= 1;
        }
        let mut out = String::new();
        let mut last = 0;
        if let Some(ac) = &self.map.ac {
            for m in ac.find_iter(&self.buf) {
                if m.start() >= safe_end {
                    break;
                }
                if m.end() > safe_end {
                    // Straddles the boundary: wait for more input.
                    safe_end = m.start();
                    break;
                }
                if let Some(orig) = self.map.lookup(&self.buf[m.start()..m.end()]) {
                    out.push_str(&self.buf[last..m.start()]);
                    out.push_str(&if self.json { json_escape_str(&orig) } else { orig });
                    last = m.end();
                }
            }
        }
        if safe_end > last {
            out.push_str(&self.buf[last..safe_end]);
        }
        let consumed = safe_end.max(last);
        self.buf.drain(..consumed);
        self.note(&out);
        out
    }

    pub fn finish(&mut self) -> String {
        let rest = std::mem::take(&mut self.buf);
        let out = self.map.restore(&rest, self.json);
        self.note(&out);
        out
    }

    fn note(&mut self, emitted: &str) {
        if emitted.is_empty() {
            return;
        }
        self.tail.push_str(emitted);
        if self.tail.contains(REDACTED_PREFIX) {
            self.saw_redacted_marker = true;
        }
        let keep = REDACTED_PREFIX.len();
        if self.tail.len() > keep {
            let mut cut = self.tail.len() - keep;
            while !self.tail.is_char_boundary(cut) {
                cut -= 1;
            }
            self.tail.drain(..cut);
        }
    }
}

/// Restore a non-streaming Messages API response body in place.
/// Returns true if a credential marker appeared in a tool_use input.
pub fn restore_response(body: &mut Value, text: &RestoreMap, tool: &RestoreMap) -> bool {
    let mut alert = false;
    if let Some(Value::Array(content)) = body.get_mut("content") {
        for block in content.iter_mut() {
            match block.get("type").and_then(Value::as_str) {
                Some("text") => {
                    if let Some(Value::String(t)) = block.get_mut("text") {
                        *t = text.restore(t, false);
                    }
                }
                Some("tool_use") | Some("server_tool_use") => {
                    if let Some(input) = block.get_mut("input") {
                        if input.to_string().contains(REDACTED_PREFIX) {
                            alert = true;
                        }
                        tool.restore_value(input);
                    }
                }
                _ => {}
            }
        }
    }
    alert
}

#[cfg(test)]
mod tests {
    use super::*;

    fn maps() -> Vec<Mapping> {
        vec![
            Mapping {
                surrogate: "Prjabc123".into(),
                original: "Alpha".into(),
                label: "PROJECT".into(),
                policy: RestorePolicy::Always,
            },
            Mapping {
                surrogate: "Prjabc1231".into(),
                original: "알파".into(),
                label: "PROJECT".into(),
                policy: RestorePolicy::Always,
            },
            Mapping {
                surrogate: "user-zz9@example.invalid".into(),
                original: "kim@corp.kr".into(),
                label: "EMAIL".into(),
                policy: RestorePolicy::TextOnly,
            },
            Mapping {
                surrogate: "tqzz11".into(),
                original: "a\"b\\c".into(),
                label: "T".into(),
                policy: RestorePolicy::Always,
            },
        ]
    }

    #[test]
    fn text_vs_tool_policy() {
        let text = RestoreMap::new(&maps(), Context::Text);
        let tool = RestoreMap::new(&maps(), Context::ToolInput);
        let s = "mail user-zz9@example.invalid about Prjabc123";
        assert_eq!(text.restore(s, false), "mail kim@corp.kr about Alpha");
        assert_eq!(tool.restore(s, false), "mail user-zz9@example.invalid about Alpha");
    }

    #[test]
    fn tolerant_case_and_longest() {
        let m = RestoreMap::new(&maps(), Context::Text);
        assert_eq!(m.restore("PRJABC123_SERVICE", false), "ALPHA_SERVICE");
        assert_eq!(m.restore("prjabc123_service", false), "alpha_service");
        assert_eq!(m.restore("Prjabc1231에서", false), "알파에서");
    }

    #[test]
    fn unknown_surrogates_untouched() {
        let m = RestoreMap::new(&maps(), Context::Text);
        assert_eq!(m.restore("Prjzzz999 and CUTTLE_REDACTED_X_abc", false), "Prjzzz999 and CUTTLE_REDACTED_X_abc");
    }

    #[test]
    fn streaming_equals_batch_for_every_split() {
        let map = Arc::new(RestoreMap::new(&maps(), Context::Text));
        let input = "가나 Prjabc1231 and Prjabc123, mail user-zz9@example.invalid! 끝 PRJABC123";
        let expected = map.restore(input, false);
        let chars: Vec<(usize, char)> = input.char_indices().collect();
        for i in 0..chars.len() {
            for j in i..chars.len() {
                let (a, b) = (chars[i].0, chars[j].0);
                let mut r = StreamRestorer::new(map.clone(), false);
                let mut out = r.push(&input[..a]);
                out += &r.push(&input[a..b]);
                out += &r.push(&input[b..]);
                out += &r.finish();
                assert_eq!(out, expected, "split at {a},{b}");
            }
        }
    }

    #[test]
    fn json_mode_escapes() {
        let map = Arc::new(RestoreMap::new(&maps(), Context::ToolInput));
        let mut r = StreamRestorer::new(map, true);
        let out = r.push("{\"cmd\": \"echo tqzz11\", \"p\": \"src/Prjabc123/main.rs\"}") + &r.finish();
        assert_eq!(out, r#"{"cmd": "echo a\"b\\c", "p": "src/Alpha/main.rs"}"#);
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["cmd"], "echo a\"b\\c");
    }

    #[test]
    fn detects_marker_across_chunks() {
        let map = Arc::new(RestoreMap::new(&[], Context::ToolInput));
        let mut r = StreamRestorer::new(map, true);
        r.push("{\"cmd\": \"curl x?k=CUTTLE_RED");
        r.push("ACTED_AWS_ACCESS_KEY_abcdefgh\"}");
        r.finish();
        assert!(r.saw_redacted_marker());
    }
}
