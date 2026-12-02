//! Deterministic surrogate generation.
//!
//! `surrogate = f(HMAC(key, kind || original))`: the same original always maps
//! to the same surrogate, so conversation history stays consistent across turns
//! and the upstream prompt cache keeps hitting. Without the key, a surrogate
//! reveals nothing about the original.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::detect::rules::REDACTED_PREFIX;
use crate::detect::Kind;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct Surrogator {
    key: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Lower,
    Upper,
    Title,
}

impl Surrogator {
    pub fn new(key: Vec<u8>) -> Self {
        Self { key }
    }

    fn mac(&self, domain: &str, value: &str) -> [u8; 32] {
        let mut m = HmacSha256::new_from_slice(&self.key).expect("hmac accepts any key length");
        m.update(domain.as_bytes());
        m.update(&[0]);
        m.update(value.as_bytes());
        m.finalize().into_bytes().into()
    }

    /// Lowercase base32 id of `len` chars.
    pub fn id(&self, domain: &str, value: &str, len: usize) -> String {
        let enc = BASE32_NOPAD.encode(&self.mac(domain, value)).to_ascii_lowercase();
        enc[..len].to_string()
    }

    /// Keyed fingerprint for audit logs. Plain SHA-256 of a low-entropy value
    /// (phone, RRN, short code name) is brute-forceable; a keyed HMAC is not.
    pub fn fingerprint(&self, value: &str) -> String {
        hex::encode(&self.mac("audit", value)[..16])
    }

    /// Build the surrogate for `original` detected as `kind`.
    pub fn surrogate(&self, kind: &Kind, original: &str) -> String {
        match kind {
            Kind::Credential { label } => {
                format!("{REDACTED_PREFIX}{label}_{}", self.id(label, original, 8))
            }
            Kind::Pii { label } => {
                let id = self.id(label, original, 6);
                match *label {
                    "EMAIL" => format!("user-{id}@example.invalid"),
                    other => format!("{}-{id}", other.to_ascii_lowercase()),
                }
            }
            Kind::Network { label } => {
                let id = self.id(label, &original.to_ascii_lowercase(), 6);
                match *label {
                    "PRIVATE_IP" => format!("ip-{id}.cuttle.invalid"),
                    _ => format!("host-{id}.cuttle.invalid"),
                }
            }
            Kind::Term { category, prefix, canonical, alias_index, .. } => {
                let id = self.id(category, &canonical.to_lowercase(), 6);
                let core =
                    if *alias_index == 0 { format!("{prefix}{id}") } else { format!("{prefix}{id}{alias_index}") };
                apply_style(&core, style_of(original))
            }
            Kind::Block { .. } => unreachable!("blocked requests are never forwarded"),
        }
    }
}

pub fn style_of(s: &str) -> Style {
    let letters: Vec<char> = s.chars().filter(|c| c.is_ascii_alphabetic()).collect();
    if letters.is_empty() {
        return Style::Lower;
    }
    if letters.len() > 1 && letters.iter().all(|c| c.is_ascii_uppercase()) {
        return Style::Upper;
    }
    if letters[0].is_ascii_uppercase() {
        Style::Title
    } else {
        Style::Lower
    }
}

pub fn apply_style(s: &str, style: Style) -> String {
    match style {
        Style::Lower => s.to_ascii_lowercase(),
        Style::Upper => s.to_ascii_uppercase(),
        Style::Title => {
            let lower = s.to_ascii_lowercase();
            let mut c = lower.chars();
            match c.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RestorePolicy;

    fn term(alias_index: usize) -> Kind {
        Kind::Term {
            category: "PROJECT".into(),
            prefix: "prj".into(),
            canonical: "Project Alpha".into(),
            alias_index,
            restore: RestorePolicy::Always,
        }
    }

    #[test]
    fn deterministic_and_styled() {
        let s = Surrogator::new(vec![7; 32]);
        let a = s.surrogate(&term(1), "alpha");
        assert_eq!(a, s.surrogate(&term(1), "alpha"));
        assert!(a.starts_with("prj") && a.ends_with('1'));
        assert_eq!(s.surrogate(&term(1), "ALPHA"), a.to_ascii_uppercase());
        assert!(s.surrogate(&term(1), "Alpha").starts_with("Prj"));
        // Different key → different surrogate.
        assert_ne!(Surrogator::new(vec![8; 32]).surrogate(&term(1), "alpha"), a);
    }

    #[test]
    fn credential_marker() {
        let s = Surrogator::new(vec![7; 32]);
        let m = s.surrogate(&Kind::Credential { label: "AWS_ACCESS_KEY" }, "AKIAIOSFODNN7EXAMPLE");
        assert!(m.starts_with("CUTTLE_REDACTED_AWS_ACCESS_KEY_"));
        assert!(!m.contains("AKIA"));
    }
}
