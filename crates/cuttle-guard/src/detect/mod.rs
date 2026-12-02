//! Detection: stage 1 (structured rules) and stage 2 (internal dictionary).
//!
//! Stage 3 (internal LLM) is out of scope for the Phase 1 PoC.

pub mod dictionary;
pub mod korean;
pub mod rules;

use anyhow::Result;

use crate::config::{Config, RestorePolicy};

/// How a detected span is handled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Secrets. Replaced by an irreversible marker and never stored, so they
    /// can never be restored (structural guarantee against restore-based leaks).
    Credential { label: &'static str },
    /// Personal data. Restorable per `RestorePolicy` (default: text only).
    Pii { label: &'static str },
    /// Internal network identifiers (private IPs, internal hosts).
    Network { label: &'static str },
    /// Internal dictionary term (project code name, client, system...).
    Term { category: String, prefix: String, canonical: String, alias_index: usize, restore: RestorePolicy },
    /// The request must not leave the company.
    Block { rule: String },
}

impl Kind {
    pub fn label(&self) -> String {
        match self {
            Kind::Credential { label } | Kind::Pii { label } | Kind::Network { label } => (*label).to_string(),
            Kind::Term { category, .. } => category.clone(),
            Kind::Block { rule } => format!("BLOCK:{rule}"),
        }
    }

    fn priority(&self) -> u8 {
        match self {
            Kind::Block { .. } => 100,
            Kind::Credential { .. } => 90,
            Kind::Pii { .. } => 50,
            Kind::Network { .. } => 40,
            Kind::Term { .. } => 30,
        }
    }

    pub fn restore_policy(&self) -> RestorePolicy {
        match self {
            Kind::Credential { .. } | Kind::Block { .. } => RestorePolicy::Never,
            Kind::Pii { .. } => RestorePolicy::TextOnly,
            Kind::Network { .. } => RestorePolicy::Always,
            Kind::Term { restore, .. } => *restore,
        }
    }
}

/// A detected sensitive span (byte offsets into the scanned text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
}

pub struct Detector {
    rules: rules::RuleSet,
    dictionary: dictionary::Dictionary,
}

impl Detector {
    pub fn new(cfg: &Config) -> Result<Self> {
        Ok(Self {
            rules: rules::RuleSet::new(&cfg.internal_domains, &cfg.block)?,
            dictionary: dictionary::Dictionary::new(&cfg.dictionary)?,
        })
    }

    /// Detect all spans and resolve overlaps (higher priority, then longer, wins).
    pub fn detect(&self, text: &str) -> Vec<Span> {
        let mut spans = self.rules.detect(text);
        spans.extend(self.dictionary.detect(text));
        resolve_overlaps(spans)
    }
}

fn resolve_overlaps(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by(|a, b| {
        b.kind
            .priority()
            .cmp(&a.kind.priority())
            .then((b.end - b.start).cmp(&(a.end - a.start)))
            .then(a.start.cmp(&b.start))
    });
    let mut chosen: Vec<Span> = Vec::with_capacity(spans.len());
    for s in spans {
        if chosen.iter().all(|c| s.end <= c.start || s.start >= c.end) {
            chosen.push(s);
        }
    }
    chosen.sort_by_key(|s| s.start);
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(start: usize, end: usize, kind: Kind) -> Span {
        Span { start, end, kind }
    }

    #[test]
    fn overlap_prefers_priority_then_length() {
        let out = resolve_overlaps(vec![
            span(
                0,
                10,
                Kind::Term {
                    category: "P".into(),
                    prefix: "p".into(),
                    canonical: "x".into(),
                    alias_index: 0,
                    restore: RestorePolicy::Always,
                },
            ),
            span(2, 5, Kind::Credential { label: "K" }),
            span(20, 30, Kind::Network { label: "IP" }),
            span(22, 32, Kind::Network { label: "IP" }),
        ]);
        assert_eq!(out.len(), 2);
        assert_eq!((out[0].start, out[0].end), (2, 5));
        assert_eq!((out[1].start, out[1].end), (20, 30));
    }
}
