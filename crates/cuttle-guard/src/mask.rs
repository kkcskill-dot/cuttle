//! Request masking for the Anthropic Messages API.
//!
//! Coding agents resend the whole conversation every turn, so masking works
//! per content block and caches results by block hash: only new blocks are
//! scanned. Because surrogates are deterministic, a cached block and a freshly
//! scanned one produce byte-identical output.

use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use lru::LruCache;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::{PolicyConfig, RestorePolicy};
use crate::detect::{Detector, Kind};
use crate::surrogate::Surrogator;

/// A reversible replacement: `surrogate` may be turned back into `original`.
/// Credentials never produce a `Mapping`, so they can never be restored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub surrogate: String,
    pub original: String,
    pub label: String,
    pub policy: RestorePolicy,
}

/// Audit record for one detection. Holds no plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub label: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default)]
pub struct Masked<T> {
    pub value: T,
    pub mappings: Vec<Mapping>,
    pub findings: Vec<Finding>,
    pub block: Option<String>,
}

#[derive(Debug, Default)]
pub struct MaskedRequest {
    pub body: Value,
    pub mappings: Vec<Mapping>,
    pub findings: Vec<Finding>,
    pub block: Option<String>,
    pub cache_hits: usize,
    pub cache_misses: usize,
}

pub struct MaskEngine {
    detector: Detector,
    surrogator: Surrogator,
    policy: PolicyConfig,
    cache: Mutex<LruCache<[u8; 32], Arc<Masked<Value>>>>,
}

/// Keys that carry structure, not content. Never masked when walking unknown blocks.
const STRUCTURAL_KEYS: &[&str] =
    &["type", "id", "tool_use_id", "name", "signature", "media_type", "cache_control", "citations"];

impl MaskEngine {
    pub fn new(detector: Detector, surrogator: Surrogator, policy: PolicyConfig, cache_entries: usize) -> Self {
        let cap = NonZeroUsize::new(cache_entries.max(1)).expect("non-zero");
        Self { detector, surrogator, policy, cache: Mutex::new(LruCache::new(cap)) }
    }

    pub fn surrogator(&self) -> &Surrogator {
        &self.surrogator
    }

    /// Mask one piece of text.
    pub fn mask_text(&self, text: &str) -> Masked<String> {
        let spans = self.detector.detect(text);
        let mut out = Masked { value: String::with_capacity(text.len()), ..Default::default() };
        let mut last = 0;
        for s in spans {
            let original = &text[s.start..s.end];
            out.findings.push(Finding { label: s.kind.label(), fingerprint: self.surrogator.fingerprint(original) });
            if let Kind::Block { rule } = &s.kind {
                out.block.get_or_insert_with(|| rule.clone());
                continue;
            }
            let surrogate = self.surrogator.surrogate(&s.kind, original);
            let policy = s.kind.restore_policy();
            if policy != RestorePolicy::Never {
                out.mappings.push(Mapping {
                    surrogate: surrogate.clone(),
                    original: original.to_string(),
                    label: s.kind.label(),
                    policy,
                });
            }
            out.value.push_str(&text[last..s.start]);
            out.value.push_str(&surrogate);
            last = s.end;
        }
        out.value.push_str(&text[last..]);
        out
    }

    /// Mask a full Messages API request body.
    pub fn mask_request(&self, mut body: Value) -> MaskedRequest {
        let mut acc = MaskedRequest::default();

        if let Some(system) = body.get_mut("system") {
            match system {
                Value::String(_) => self.cached(system, &mut acc, |e, v| e.mask_all_strings(v, false)),
                Value::Array(blocks) => {
                    for b in blocks.iter_mut() {
                        self.cached(b, &mut acc, |e, v| e.mask_block(v));
                    }
                }
                _ => {}
            }
        }

        if let Some(Value::Array(messages)) = body.get_mut("messages") {
            for msg in messages.iter_mut() {
                match msg.get_mut("content") {
                    Some(c @ Value::String(_)) => self.cached(c, &mut acc, |e, v| e.mask_all_strings(v, false)),
                    Some(Value::Array(blocks)) => {
                        for b in blocks.iter_mut() {
                            self.cached(b, &mut acc, |e, v| e.mask_block(v));
                        }
                    }
                    _ => {}
                }
            }
        }

        // Tool definitions may describe internal systems. Mask descriptions only;
        // names must stay intact so tool_use blocks still resolve.
        if let Some(Value::Array(tools)) = body.get_mut("tools") {
            for t in tools.iter_mut() {
                self.cached(t, &mut acc, |e, v| e.mask_descriptions(v));
            }
        }

        acc.body = body;
        dedup(&mut acc.mappings);
        acc
    }

    fn cached(&self, v: &mut Value, acc: &mut MaskedRequest, f: impl Fn(&Self, Value) -> Masked<Value>) {
        let key: [u8; 32] = Sha256::digest(serde_json::to_vec(v).unwrap_or_default()).into();
        let hit = self.cache.lock().expect("cache lock").get(&key).cloned();
        let result = match hit {
            Some(r) => {
                acc.cache_hits += 1;
                r
            }
            None => {
                acc.cache_misses += 1;
                let r = Arc::new(f(self, v.clone()));
                self.cache.lock().expect("cache lock").put(key, r.clone());
                r
            }
        };
        *v = result.value.clone();
        acc.mappings.extend(result.mappings.iter().cloned());
        acc.findings.extend(result.findings.iter().cloned());
        if acc.block.is_none() {
            acc.block = result.block.clone();
        }
    }

    /// Mask one content block according to its type.
    fn mask_block(&self, mut block: Value) -> Masked<Value> {
        let ty = block.get("type").and_then(Value::as_str).unwrap_or("").to_string();
        let mut out = Masked::<Value>::default();
        match ty.as_str() {
            // Model-signed reasoning: altering it invalidates the signature, and it
            // only ever contains surrogates (the model never saw originals).
            "thinking" | "redacted_thinking" => {}
            "text" => {
                if let Some(t) = block.get_mut("text") {
                    self.mask_in_place(t, &mut out);
                }
            }
            "tool_use" | "server_tool_use" => {
                if let Some(input) = block.get_mut("input") {
                    // Tool inputs are user data: every string is content.
                    let m = self.mask_all_strings(input.take(), false);
                    *input = merge(&mut out, m);
                }
            }
            "tool_result" => {
                if let Some(content) = block.get_mut("content") {
                    match content {
                        Value::String(_) => self.mask_in_place(content, &mut out),
                        Value::Array(items) => {
                            for item in items.iter_mut() {
                                let m = self.mask_block(item.take());
                                *item = merge(&mut out, m);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "image" => {
                if !self.policy.allow_images {
                    out.block = Some("image-not-allowed".into());
                }
            }
            "document" => {
                let src_ty = block.pointer("/source/type").and_then(Value::as_str).unwrap_or("");
                if src_ty == "text" {
                    if let Some(d) = block.pointer_mut("/source/data") {
                        self.mask_in_place(d, &mut out);
                    }
                } else if !self.policy.allow_documents {
                    out.block = Some("unscannable-document".into());
                }
                for k in ["title", "context"] {
                    if let Some(v) = block.get_mut(k) {
                        self.mask_in_place(v, &mut out);
                    }
                }
            }
            // Unknown block types: mask every non-structural string (fail closed).
            _ => {
                return self.mask_all_strings(block, true);
            }
        }
        out.value = block;
        out
    }

    fn mask_in_place(&self, v: &mut Value, out: &mut Masked<Value>) {
        if let Value::String(s) = v {
            let m = self.mask_text(s);
            *s = m.value;
            out.mappings.extend(m.mappings);
            out.findings.extend(m.findings);
            if out.block.is_none() {
                out.block = m.block;
            }
        }
    }

    /// Mask every string value (not keys), optionally skipping structural fields.
    fn mask_all_strings(&self, mut v: Value, skip_structural: bool) -> Masked<Value> {
        let mut out = Masked::<Value>::default();
        if skip_structural {
            self.walk(&mut v, &mut out, &|key| !key.is_some_and(|k| STRUCTURAL_KEYS.contains(&k)));
        } else {
            self.walk(&mut v, &mut out, &|_key| true);
        }
        out.value = v;
        out
    }

    fn mask_descriptions(&self, mut v: Value) -> Masked<Value> {
        let mut out = Masked::<Value>::default();
        self.walk(&mut v, &mut out, &|key| key == Some("description"));
        out.value = v;
        out
    }

    fn walk(&self, v: &mut Value, out: &mut Masked<Value>, want: &dyn Fn(Option<&str>) -> bool) {
        self.walk_inner(v, None, out, want)
    }

    fn walk_inner(
        &self,
        v: &mut Value,
        key: Option<&str>,
        out: &mut Masked<Value>,
        want: &dyn Fn(Option<&str>) -> bool,
    ) {
        match v {
            Value::String(_) => {
                if want(key) {
                    self.mask_in_place(v, out);
                }
            }
            Value::Array(items) => {
                for i in items.iter_mut() {
                    self.walk_inner(i, key, out, want);
                }
            }
            Value::Object(map) => {
                for (k, val) in map.iter_mut() {
                    self.walk_inner(val, Some(k.as_str()), out, want);
                }
            }
            _ => {}
        }
    }
}

fn merge(out: &mut Masked<Value>, m: Masked<Value>) -> Value {
    out.mappings.extend(m.mappings);
    out.findings.extend(m.findings);
    if out.block.is_none() {
        out.block = m.block;
    }
    m.value
}

fn dedup(m: &mut Vec<Mapping>) {
    let mut seen = std::collections::HashSet::new();
    m.retain(|x| seen.insert((x.surrogate.clone(), x.original.clone())));
}
