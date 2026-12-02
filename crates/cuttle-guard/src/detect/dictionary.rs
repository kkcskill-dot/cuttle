//! Stage 2: internal dictionary (project code names, clients, systems).
//!
//! Known secrets are matched deterministically with Aho-Corasick, which is
//! faster, more accurate and easier to audit than an LLM.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use anyhow::Result;

use super::korean;
use super::{Kind, Span};
use crate::config::{DictionaryEntry, EntryAction};

struct Pattern {
    entry: usize,
    alias_index: usize,
}

pub struct Dictionary {
    entries: Vec<DictionaryEntry>,
    patterns: Vec<Pattern>,
    ac: Option<AhoCorasick>,
}

impl Dictionary {
    pub fn new(entries: &[DictionaryEntry]) -> Result<Self> {
        let mut surfaces: Vec<String> = Vec::new();
        let mut patterns = Vec::new();
        for (ei, e) in entries.iter().enumerate() {
            for (ai, s) in surface_forms(e).into_iter().enumerate() {
                if s.chars().count() < 2 {
                    continue;
                }
                surfaces.push(s);
                patterns.push(Pattern { entry: ei, alias_index: ai });
            }
        }
        let ac = if surfaces.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&surfaces)?,
            )
        };
        Ok(Self { entries: entries.to_vec(), patterns, ac })
    }

    pub fn detect(&self, text: &str) -> Vec<Span> {
        let Some(ac) = &self.ac else { return Vec::new() };
        let mut out = Vec::new();
        for m in ac.find_iter(text) {
            if !boundary_ok(text, m.start(), m.end()) {
                continue;
            }
            let p = &self.patterns[m.pattern().as_usize()];
            let e = &self.entries[p.entry];
            let kind = match e.action {
                EntryAction::Block => Kind::Block { rule: format!("dictionary:{}", e.category) },
                EntryAction::Mask => Kind::Term {
                    category: e.category.clone(),
                    prefix: prefix_for(e),
                    canonical: e.canonical.clone(),
                    alias_index: p.alias_index,
                    restore: e.restore,
                },
            };
            out.push(Span { start: m.start(), end: m.end(), kind });
        }
        out
    }
}

pub fn prefix_for(e: &DictionaryEntry) -> String {
    match &e.prefix {
        Some(p) => p.to_ascii_lowercase(),
        None => {
            let p: String =
                e.category.chars().filter(|c| c.is_ascii_alphabetic()).take(3).collect::<String>().to_ascii_lowercase();
            if p.is_empty() {
                "trm".into()
            } else {
                p
            }
        }
    }
}

/// Canonical form, configured aliases, then joined variants of multi-word
/// ASCII forms (`Project Alpha` → `ProjectAlpha`, `project_alpha`, `project-alpha`).
/// Case variants need no entries: matching is ASCII case-insensitive.
fn surface_forms(e: &DictionaryEntry) -> Vec<String> {
    let mut forms: Vec<String> = Vec::new();
    let mut push = |s: String| {
        let s = s.trim().to_string();
        if !s.is_empty() && !forms.iter().any(|f| f.eq_ignore_ascii_case(&s)) {
            forms.push(s);
        }
    };
    push(e.canonical.clone());
    for a in &e.aliases {
        push(a.clone());
    }
    let base: Vec<String> = std::iter::once(&e.canonical).chain(e.aliases.iter()).cloned().collect();
    for f in base {
        let words: Vec<&str> = f.split_whitespace().collect();
        if words.len() > 1 && f.is_ascii() {
            push(words.concat());
            push(words.join("_"));
            push(words.join("-"));
        }
    }
    forms
}

fn boundary_ok(text: &str, start: usize, end: usize) -> bool {
    let matched = &text[start..end];
    let (Some(first), Some(last)) = (matched.chars().next(), matched.chars().next_back()) else {
        return false;
    };
    let before = &text[..start];
    let after = &text[end..];
    let prev = before.chars().next_back();
    let next = after.chars().next();

    let left_ok = if korean::is_hangul(first) {
        korean::prefix_ok(before)
    } else if first.is_ascii_alphanumeric() {
        match prev {
            None => true,
            Some(p) if !p.is_ascii_alphanumeric() => true,
            // camelCase hump: `newAlphaService`
            Some(p) => p.is_ascii_lowercase() && first.is_ascii_uppercase(),
        }
    } else {
        true
    };

    let right_ok = if korean::is_hangul(last) {
        korean::suffix_ok(after)
    } else if last.is_ascii_alphanumeric() {
        match next {
            None => true,
            Some(n) if korean::is_hangul(n) => korean::suffix_ok(after),
            Some(n) if !n.is_ascii_alphanumeric() => true,
            // camelCase hump: `AlphaService`
            Some(n) => last.is_ascii_lowercase() && n.is_ascii_uppercase(),
        }
    } else {
        true
    };

    left_ok && right_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RestorePolicy;

    fn dict() -> Dictionary {
        Dictionary::new(&[
            DictionaryEntry {
                category: "PROJECT".into(),
                prefix: Some("prj".into()),
                canonical: "Project Alpha".into(),
                aliases: vec!["Alpha".into(), "알파".into()],
                restore: RestorePolicy::Always,
                action: EntryAction::Mask,
            },
            DictionaryEntry {
                category: "CLIENT".into(),
                prefix: None,
                canonical: "오리온".into(),
                aliases: vec![],
                restore: RestorePolicy::Always,
                action: EntryAction::Mask,
            },
        ])
        .unwrap()
    }

    fn found(text: &str) -> Vec<String> {
        dict().detect(text).into_iter().map(|s| text[s.start..s.end].to_string()).collect()
    }

    #[test]
    fn ascii_forms_and_case_styles() {
        assert_eq!(found("Project Alpha launch"), vec!["Project Alpha"]);
        assert_eq!(found("project_alpha.rs"), vec!["project_alpha"]);
        assert_eq!(found("ProjectAlpha"), vec!["ProjectAlpha"]);
        assert_eq!(found("alpha_service and ALPHA_SERVICE"), vec!["alpha", "ALPHA"]);
        assert_eq!(found("newAlphaService"), vec!["Alpha"]);
        assert!(found("alphabet alphanumeric").is_empty());
    }

    #[test]
    fn korean_boundaries() {
        assert_eq!(found("알파에서는 배포"), vec!["알파"]);
        assert_eq!(found("오리온의 요청"), vec!["오리온"]);
        assert!(found("알파벳 순서").is_empty());
        assert_eq!(found("Alpha는 완료"), vec!["Alpha"]);
    }
}
