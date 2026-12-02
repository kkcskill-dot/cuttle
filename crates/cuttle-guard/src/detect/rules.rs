//! Stage 1: structured rules (regex + validation).
//!
//! The `regex` crate guarantees linear-time matching, so a hostile prompt
//! cannot trigger catastrophic backtracking (ReDoS) in the gateway.

use anyhow::{Context, Result};
use regex::Regex;

use super::{Kind, Span};
use crate::config::BlockRule;

/// Marker prefix used for irreversible credential redaction. Never re-detected.
pub const REDACTED_PREFIX: &str = "CUTTLE_REDACTED_";

/// Which part of the match is sensitive.
enum Target {
    Whole,
    Group(usize),
}

enum Validator {
    None,
    PrivateIpv4,
    Rrn,
    Luhn,
    Email,
    GenericSecret,
}

struct Rule {
    re: Regex,
    kind: Kind,
    target: Target,
    validator: Validator,
}

pub struct RuleSet {
    rules: Vec<Rule>,
}

// `(?-u:\b)` is an ASCII word boundary: it treats Hangul as a non-word
// character, so `주민번호900101-1234567` still has a boundary before the digits.
const B: &str = r"(?-u:\b)";

impl RuleSet {
    pub fn new(internal_domains: &[String], block: &[BlockRule]) -> Result<Self> {
        let mut rules = Vec::new();
        let mut add = |pat: &str, kind: Kind, target: Target, validator: Validator| -> Result<()> {
            let re = Regex::new(pat).with_context(|| format!("compiling rule {pat}"))?;
            rules.push(Rule { re, kind, target, validator });
            Ok(())
        };

        // ---- Block rules (configured) ----
        for b in block {
            add(&b.pattern, Kind::Block { rule: b.name.clone() }, Target::Whole, Validator::None)?;
        }

        // ---- Credentials (irreversible) ----
        add(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            Kind::Credential { label: "PRIVATE_KEY" },
            Target::Whole,
            Validator::None,
        )?;
        add(
            &format!(r"{B}(?:AKIA|ASIA)[0-9A-Z]{{16}}{B}"),
            Kind::Credential { label: "AWS_ACCESS_KEY" },
            Target::Whole,
            Validator::None,
        )?;
        add(
            r#"(?i)aws.{0,20}?(?:secret|key).{0,20}?[:=]\s*["']?([A-Za-z0-9/+=]{40})(?:[^A-Za-z0-9/+=]|$)"#,
            Kind::Credential { label: "AWS_SECRET_KEY" },
            Target::Group(1),
            Validator::None,
        )?;
        add(
            &format!(r"{B}(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{{36,}}{B}"),
            Kind::Credential { label: "GITHUB_TOKEN" },
            Target::Whole,
            Validator::None,
        )?;
        add(
            &format!(r"{B}github_pat_[A-Za-z0-9_]{{40,}}"),
            Kind::Credential { label: "GITHUB_TOKEN" },
            Target::Whole,
            Validator::None,
        )?;
        add(
            &format!(r"{B}sk-ant-[A-Za-z0-9_\-]{{20,}}"),
            Kind::Credential { label: "ANTHROPIC_API_KEY" },
            Target::Whole,
            Validator::None,
        )?;
        add(
            &format!(r"{B}sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{{20,}}"),
            Kind::Credential { label: "OPENAI_API_KEY" },
            Target::Whole,
            Validator::None,
        )?;
        add(
            &format!(r"{B}xox[abposr]-[A-Za-z0-9\-]{{10,}}"),
            Kind::Credential { label: "SLACK_TOKEN" },
            Target::Whole,
            Validator::None,
        )?;
        add(
            &format!(r"{B}AIza[0-9A-Za-z_\-]{{35}}"),
            Kind::Credential { label: "GOOGLE_API_KEY" },
            Target::Whole,
            Validator::None,
        )?;
        add(
            &format!(r"{B}eyJ[A-Za-z0-9_\-]{{8,}}\.eyJ[A-Za-z0-9_\-]{{8,}}\.[A-Za-z0-9_\-]{{8,}}"),
            Kind::Credential { label: "JWT" },
            Target::Whole,
            Validator::None,
        )?;
        add(
            r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{20,}=*)",
            Kind::Credential { label: "BEARER_TOKEN" },
            Target::Group(1),
            Validator::None,
        )?;
        add(
            r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@]+:([^\s@/]{3,})@",
            Kind::Credential { label: "URL_PASSWORD" },
            Target::Group(1),
            Validator::GenericSecret,
        )?;
        add(
            r#"(?i)(?:password|passwd|pwd|secret|client_secret|api[_\-]?key|access[_\-]?token|auth[_\-]?token|private[_\-]?key)\b["']?\s*[:=]\s*["']?([^\s"'`,;]{8,})"#,
            Kind::Credential { label: "SECRET_ASSIGNMENT" },
            Target::Group(1),
            Validator::GenericSecret,
        )?;

        // ---- PII ----
        add(
            &format!(r"{B}[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{{2,}}{B}"),
            Kind::Pii { label: "EMAIL" },
            Target::Whole,
            Validator::Email,
        )?;
        add(
            &format!(r"{B}01[016789][- ]?\d{{3,4}}[- ]?\d{{4}}{B}"),
            Kind::Pii { label: "PHONE" },
            Target::Whole,
            Validator::None,
        )?;
        // Resident registration number. Numbers issued since 2020-10 no longer
        // carry a valid checksum, so validate the date/gender digit instead.
        add(&format!(r"{B}\d{{6}}-?[1-8]\d{{6}}{B}"), Kind::Pii { label: "RRN" }, Target::Whole, Validator::Rrn)?;
        add(
            &format!(
                r"{B}(?:4\d{{3}}|5[1-5]\d{{2}}|3[47]\d{{2}}|6\d{{3}}|9\d{{3}})(?:[- ]?\d{{4}}){{2}}[- ]?\d{{1,7}}{B}"
            ),
            Kind::Pii { label: "CARD" },
            Target::Whole,
            Validator::Luhn,
        )?;

        // ---- Internal network ----
        add(
            &format!(r"{B}(?:10|172|192)\.\d{{1,3}}\.\d{{1,3}}\.\d{{1,3}}{B}"),
            Kind::Network { label: "PRIVATE_IP" },
            Target::Whole,
            Validator::PrivateIpv4,
        )?;
        for d in internal_domains {
            let d = d.trim().trim_start_matches('.');
            if d.is_empty() {
                continue;
            }
            add(
                &format!(r"(?i){B}(?:[a-z0-9\-]+\.)*{}{B}", regex::escape(d)),
                Kind::Network { label: "INTERNAL_HOST" },
                Target::Whole,
                Validator::None,
            )?;
        }

        Ok(Self { rules })
    }

    pub fn detect(&self, text: &str) -> Vec<Span> {
        let mut out = Vec::new();
        for rule in &self.rules {
            for caps in rule.re.captures_iter(text) {
                let m = match rule.target {
                    Target::Whole => caps.get(0),
                    Target::Group(i) => caps.get(i),
                };
                let Some(m) = m else { continue };
                let s = m.as_str();
                if s.contains(REDACTED_PREFIX) || !validate(&rule.validator, s) {
                    continue;
                }
                out.push(Span { start: m.start(), end: m.end(), kind: rule.kind.clone() });
            }
        }
        out
    }
}

fn validate(v: &Validator, s: &str) -> bool {
    match v {
        Validator::None => true,
        Validator::PrivateIpv4 => is_private_ipv4(s),
        Validator::Rrn => is_plausible_rrn(s),
        Validator::Luhn => luhn(s),
        Validator::Email => is_real_email(s),
        Validator::GenericSecret => is_plausible_secret(s),
    }
}

fn is_private_ipv4(s: &str) -> bool {
    let parts: Vec<u16> = match s.split('.').map(|p| p.parse::<u16>()).collect() {
        Ok(v) => v,
        Err(_) => return false,
    };
    if parts.len() != 4 || parts.iter().any(|&p| p > 255) {
        return false;
    }
    matches!((parts[0], parts[1]), (10, _) | (192, 168)) || (parts[0] == 172 && (16..=31).contains(&parts[1]))
}

fn is_plausible_rrn(s: &str) -> bool {
    let d: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if d.len() != 13 {
        return false;
    }
    let month = d[2] * 10 + d[3];
    let day = d[4] * 10 + d[5];
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn luhn(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 {
                    x - 9
                } else {
                    x
                }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Skip reserved/example domains, which include Cuttle's own surrogates.
fn is_real_email(s: &str) -> bool {
    let domain = s.rsplit('@').next().unwrap_or("").to_ascii_lowercase();
    let reserved = ["example.com", "example.org", "example.net"];
    !(domain.ends_with(".invalid")
        || domain.ends_with(".test")
        || domain.ends_with(".example")
        || reserved.iter().any(|r| domain == *r || domain.ends_with(&format!(".{r}"))))
}

/// Reject obvious placeholders and references (env vars, attribute access, calls).
fn is_plausible_secret(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if s.starts_with('$')
        || s.starts_with('<')
        || s.contains("${")
        || s.contains("{{")
        || s.contains('(')
        || s.contains('[')
        || lower.starts_with("process.env")
        || lower.starts_with("os.environ")
        || lower.starts_with("env.")
    {
        return false;
    }
    let exact = ["password", "changeme", "placeholder", "redacted", "secret", "undefined", "null", "none"];
    let contains = ["xxxxxxxx", "********", "your_", "your-", "example"];
    if exact.contains(&lower.as_str()) || contains.iter().any(|p| lower.contains(p)) {
        return false;
    }
    // A single repeated character is a placeholder.
    let first = s.chars().next();
    if s.chars().all(|c| Some(c) == first) {
        return false;
    }
    // `settings.db_password` / `config.Secret` style attribute references.
    let ident_path = s.split('.').count() > 1
        && s.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    !ident_path
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(text: &str) -> Vec<(String, String)> {
        let rs = RuleSet::new(
            &["corp.example.kr".into()],
            &[BlockRule { name: "no-export".into(), pattern: r"(?i)CONFIDENTIAL//NOEXPORT".into() }],
        )
        .unwrap();
        let mut spans = rs.detect(text);
        spans.sort_by_key(|s| s.start);
        spans.into_iter().map(|s| (s.kind.label(), text[s.start..s.end].to_string())).collect()
    }

    fn has(text: &str, label: &str, value: &str) -> bool {
        labels(text).iter().any(|(l, v)| l == label && v == value)
    }

    #[test]
    fn credentials() {
        assert!(has("key AKIAIOSFODNN7EXAMPLE end", "AWS_ACCESS_KEY", "AKIAIOSFODNN7EXAMPLE"));
        assert!(has(
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "AWS_SECRET_KEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        ));
        assert!(has(
            "t=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            "GITHUB_TOKEN",
            "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
        ));
        assert!(has("sk-ant-api03-abcdefghijklmnopqrstuv", "ANTHROPIC_API_KEY", "sk-ant-api03-abcdefghijklmnopqrstuv"));
        assert!(has("DB_PASSWORD=Tr0ub4dor&3xyz", "SECRET_ASSIGNMENT", "Tr0ub4dor&3xyz"));
        assert!(has("postgres://app:s3cr3tpw@db:5432/x", "URL_PASSWORD", "s3cr3tpw"));
        assert!(has(
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
            "BEARER_TOKEN",
            "abcdefghijklmnopqrstuvwxyz012345"
        ));
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----";
        assert!(has(pem, "PRIVATE_KEY", pem));
    }

    #[test]
    fn secret_assignment_skips_references_and_placeholders() {
        for s in [
            "password = ${DB_PASSWORD}",
            "password = os.environ['DB']",
            "password: settings.db_password",
            "api_key = \"your_api_key_here\"",
            "password = ********",
            "password = CUTTLE_REDACTED_SECRET_ASSIGNMENT_abcdefgh",
        ] {
            assert!(!labels(s).iter().any(|(l, _)| l == "SECRET_ASSIGNMENT"), "{s}");
        }
    }

    #[test]
    fn pii() {
        assert!(has("메일: hong.gildong@company.co.kr 입니다", "EMAIL", "hong.gildong@company.co.kr"));
        assert!(!labels("user-abc@example.invalid").iter().any(|(l, _)| l == "EMAIL"));
        assert!(has("연락처 010-1234-5678로", "PHONE", "010-1234-5678"));
        assert!(has("주민번호900101-1234567 확인", "RRN", "900101-1234567"));
        assert!(!labels("값 901301-1234567").iter().any(|(l, _)| l == "RRN"));
        assert!(has("card 4111 1111 1111 1111", "CARD", "4111 1111 1111 1111"));
        assert!(!labels("ts 1733097600123").iter().any(|(l, _)| l == "CARD"));
    }

    #[test]
    fn network() {
        assert!(has("host 10.20.30.40:8080", "PRIVATE_IP", "10.20.30.40"));
        assert!(has("서버 192.168.0.12에", "PRIVATE_IP", "192.168.0.12"));
        assert!(!labels("8.8.8.8 and 172.32.0.1 and 10.0.0.256").iter().any(|(l, _)| l == "PRIVATE_IP"));
        assert!(has("https://git.corp.example.kr/x", "INTERNAL_HOST", "git.corp.example.kr"));
    }

    #[test]
    fn block_rule() {
        assert!(has("header: confidential//noexport", "BLOCK:no-export", "confidential//noexport"));
    }
}
