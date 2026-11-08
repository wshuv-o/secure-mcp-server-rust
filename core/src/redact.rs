//! Output redaction: scrub what a tool returns before it reaches the model.
//!
//! Secrets (cloud keys, API tokens, JWTs, private keys) and full card numbers are always removed:
//! no scope reveals them (an agent never needs a full card number, and PCI DSS says it mustn't see one).
//! Personal data (emails, phone numbers) is removed unless the token carries the policy's PII scope.
//! Card numbers are only redacted when they pass the Luhn check, so order numbers and timestamps
//! aren't mangled.

use regex::{Captures, Regex};
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub struct Rule {
    pub kind: &'static str,
    pub secret: bool,
    pub regex: Regex,
}

/// Order matters: wider secrets first (a private-key block can contain things that look like
/// tokens), cards before phones (a card number with spaces looks like a phone number).
pub const PATTERNS: [(&str, bool, &str); 10] = [
    (
        "private_key",
        true,
        r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    ),
    (
        "jwt",
        true,
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    ),
    ("aws_access_key", true, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "github_token",
        true,
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b",
    ),
    ("api_key", true, r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),
    ("slack_token", true, r"\bxox[abpr]-[A-Za-z0-9-]{10,}"),
    ("card_number", true, r"\b(?:\d[ -]?){12,18}\d\b"),
    (
        "email",
        false,
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    ),
    (
        "phone",
        false,
        r"\+\d{1,3}[ -]?\d{2,4}[ -]?\d{3,4}[ -]?\d{3,4}\b",
    ),
    ("bearer", true, r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}"),
];

pub static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    PATTERNS
        .iter()
        .map(|(kind, secret, re)| Rule {
            kind,
            secret: *secret,
            regex: Regex::new(re).expect("pattern compiles"),
        })
        .collect()
});

pub fn luhn_ok(digits: &str) -> bool {
    let ds: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&ds.len()) {
        return false;
    }
    let sum: u32 = ds
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Returns the redacted text and how many of each kind were removed.
pub fn redact(text: &str, reveal_pii: bool) -> (String, BTreeMap<String, usize>) {
    let mut out = text.to_string();
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    for rule in RULES.iter() {
        if !rule.secret && reveal_pii {
            continue;
        }
        if !rule.regex.is_match(&out) {
            continue;
        }
        let mut n = 0usize;
        let replaced = rule.regex.replace_all(&out, |c: &Captures| {
            let m = &c[0];
            if rule.kind == "card_number" && !luhn_ok(m) {
                return m.to_string();
            }
            n += 1;
            format!("[REDACTED:{}]", rule.kind)
        });
        if n > 0 {
            out = replaced.into_owned();
            *found.entry(rule.kind.to_string()).or_default() += n;
        }
    }
    (out, found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str, reveal: bool) -> (String, Vec<String>) {
        let (t, f) = redact(text, reveal);
        (t, f.keys().cloned().collect())
    }

    #[test]
    fn secrets_are_always_removed() {
        let text = "aws AKIAIOSFODNN7EXAMPLE gh ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa key sk-ant-abcdefghijklmnopqrstuv";
        let (t, k) = kinds(text, true);
        assert!(
            !t.contains("AKIA") && !t.contains("ghp_") && !t.contains("sk-ant"),
            "{t}"
        );
        assert_eq!(k, vec!["api_key", "aws_access_key", "github_token"]);
    }

    #[test]
    fn jwt_and_private_key_and_bearer() {
        let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlc2ln";
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBg\n-----END PRIVATE KEY-----";
        let (t, k) = kinds(
            &format!("tok {jwt}\n{pem}\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz012345"),
            true,
        );
        assert!(
            !t.contains("eyJ") && !t.contains("MIIB") && !t.contains("abcdefghijkl"),
            "{t}"
        );
        assert_eq!(k, vec!["bearer", "jwt", "private_key"]);
    }

    #[test]
    fn pii_depends_on_scope() {
        let text = "mail ana@example.com phone +880 1711 223344 card 4111 1111 1111 1111";
        let (hidden, k) = kinds(text, false);
        assert_eq!(
            hidden,
            "mail [REDACTED:email] phone [REDACTED:phone] card [REDACTED:card_number]"
        );
        assert_eq!(k, vec!["card_number", "email", "phone"]);
        assert_eq!(
            kinds(text, true).0,
            "mail ana@example.com phone +880 1711 223344 card [REDACTED:card_number]",
            "the PII scope reveals contact details, never a full card number"
        );
    }

    #[test]
    fn digit_runs_that_fail_luhn_are_left_alone() {
        let text = "order 4111 1111 1111 1112 at 20261108123045";
        assert_eq!(redact(text, false).0, text);
    }

    #[test]
    fn luhn() {
        assert!(luhn_ok("4111111111111111"));
        assert!(luhn_ok("5500-0000-0000-0004"));
        assert!(!luhn_ok("4111111111111112"));
        assert!(!luhn_ok("0000"));
    }

    #[test]
    fn clean_text_is_untouched() {
        let text = "Customer asked about invoice INV-2291, resolved.";
        assert_eq!(redact(text, false), (text.to_string(), BTreeMap::new()));
    }
}
