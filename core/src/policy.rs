//! Per-tool authorization: which scopes a tool needs, and what its arguments may contain.
//!
//! Deny by default. A tool that isn't in the policy can't be listed or called; an argument the
//! policy doesn't name is refused (so a model can't smuggle in `approve_override: true`); string
//! patterns must be anchored, so a rule like `c_[0-9]+` can't accidentally match `../c_1`.

use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    tools: BTreeMap<String, ToolFile>,
    #[serde(default)]
    output: OutputFile,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolFile {
    scopes: Vec<String>,
    #[serde(default)]
    args: BTreeMap<String, ArgFile>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OutputFile {
    pii_scope: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    String,
    Integer,
    Boolean,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArgFile {
    #[serde(rename = "type")]
    kind: Kind,
    #[serde(default)]
    required: bool,
    max_len: Option<usize>,
    pattern: Option<String>,
    one_of: Option<Vec<String>>,
    min: Option<i64>,
    max: Option<i64>,
}

struct ArgRule {
    kind: Kind,
    required: bool,
    max_len: Option<usize>,
    pattern: Option<Regex>,
    one_of: Option<Vec<String>>,
    min: Option<i64>,
    max: Option<i64>,
}

struct ToolRule {
    scopes: Vec<String>,
    args: BTreeMap<String, ArgRule>,
}

pub struct Policy {
    tools: BTreeMap<String, ToolRule>,
    pii_scope: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    /// `allowed`, or why not: unknown_tool, missing_scope, bad_arguments, unknown_argument,
    /// missing_argument, wrong_type, out_of_range, too_long, pattern_mismatch, not_allowed_value
    pub reason: &'static str,
    /// The scope or argument the reason refers to (never the argument's value).
    pub detail: String,
}

impl Decision {
    fn allow() -> Self {
        Decision {
            allowed: true,
            reason: "allowed",
            detail: String::new(),
        }
    }
    fn deny(reason: &'static str, detail: impl Into<String>) -> Self {
        Decision {
            allowed: false,
            reason,
            detail: detail.into(),
        }
    }
}

impl Policy {
    pub fn from_toml(text: &str) -> Result<Policy, String> {
        let file: PolicyFile = toml::from_str(text).map_err(|e| format!("policy: {e}"))?;
        let mut tools = BTreeMap::new();
        for (name, t) in file.tools {
            if t.scopes.is_empty() {
                return Err(format!("policy: tool {name} needs at least one scope"));
            }
            let mut args = BTreeMap::new();
            for (arg, a) in t.args {
                let at = format!("policy: {name}.{arg}");
                let string_only = a.max_len.is_some() || a.pattern.is_some() || a.one_of.is_some();
                let int_only = a.min.is_some() || a.max.is_some();
                if (string_only && a.kind != Kind::String) || (int_only && a.kind != Kind::Integer)
                {
                    return Err(format!("{at}: constraint doesn't fit type {:?}", a.kind));
                }
                if a.kind == Kind::String && a.max_len.is_none() && a.one_of.is_none() {
                    return Err(format!("{at}: string arguments need max_len or one_of"));
                }
                if let (Some(lo), Some(hi)) = (a.min, a.max)
                    && lo > hi
                {
                    return Err(format!("{at}: min > max"));
                }
                let pattern = match a.pattern {
                    None => None,
                    Some(p) => {
                        if !p.starts_with('^') || !p.ends_with('$') {
                            return Err(format!("{at}: pattern must be anchored with ^ and $"));
                        }
                        Some(Regex::new(&p).map_err(|e| format!("{at}: {e}"))?)
                    }
                };
                args.insert(
                    arg,
                    ArgRule {
                        kind: a.kind,
                        required: a.required,
                        max_len: a.max_len,
                        pattern,
                        one_of: a.one_of,
                        min: a.min,
                        max: a.max,
                    },
                );
            }
            tools.insert(
                name,
                ToolRule {
                    scopes: t.scopes,
                    args,
                },
            );
        }
        Ok(Policy {
            tools,
            pii_scope: file.output.pii_scope,
        })
    }

    pub fn tool_names(&self) -> Vec<String> {
        self.tools.keys().cloned().collect()
    }

    pub fn pii_scope(&self) -> Option<&str> {
        self.pii_scope.as_deref()
    }

    /// Tools a token with these scopes may see. tools/list only shows these.
    pub fn visible_tools(&self, scopes: &[String]) -> Vec<String> {
        self.tools
            .iter()
            .filter(|(_, t)| t.scopes.iter().all(|s| scopes.contains(s)))
            .map(|(n, _)| n.clone())
            .collect()
    }

    pub fn authorize(&self, tool: &str, scopes: &[String], args: &Value) -> Decision {
        let Some(rule) = self.tools.get(tool) else {
            return Decision::deny("unknown_tool", tool);
        };
        if let Some(missing) = rule.scopes.iter().find(|s| !scopes.contains(s)) {
            return Decision::deny("missing_scope", missing.clone());
        }
        let empty = serde_json::Map::new();
        let given = match args {
            Value::Object(m) => m,
            Value::Null => &empty,
            _ => return Decision::deny("bad_arguments", ""),
        };
        if let Some(extra) = given.keys().find(|k| !rule.args.contains_key(*k)) {
            return Decision::deny("unknown_argument", extra.clone());
        }
        for (name, a) in &rule.args {
            let Some(v) = given.get(name).filter(|v| !v.is_null()) else {
                if a.required {
                    return Decision::deny("missing_argument", name.clone());
                }
                continue;
            };
            if let Some(reason) = check_value(a, v) {
                return Decision::deny(reason, name.clone());
            }
        }
        Decision::allow()
    }
}

fn check_value(a: &ArgRule, v: &Value) -> Option<&'static str> {
    match a.kind {
        Kind::Boolean => (!v.is_boolean()).then_some("wrong_type"),
        Kind::Integer => {
            let Some(n) = v.as_i64() else {
                return Some("wrong_type");
            };
            if a.min.is_some_and(|lo| n < lo) || a.max.is_some_and(|hi| n > hi) {
                return Some("out_of_range");
            }
            None
        }
        Kind::String => {
            let Some(s) = v.as_str() else {
                return Some("wrong_type");
            };
            if a.max_len.is_some_and(|m| s.chars().count() > m) {
                return Some("too_long");
            }
            if a.one_of
                .as_ref()
                .is_some_and(|opts| !opts.iter().any(|o| o == s))
            {
                return Some("not_allowed_value");
            }
            if a.pattern.as_ref().is_some_and(|re| !re.is_match(s)) {
                return Some("pattern_mismatch");
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const POLICY: &str = r#"
        [output]
        pii_scope = "customers:pii"

        [tools.search]
        scopes = ["customers:read"]
        args.query = { type = "string", max_len = 10, required = true }
        args.limit = { type = "integer", min = 1, max = 20 }

        [tools.refund]
        scopes = ["customers:read", "refunds:write"]
        args.id = { type = "string", max_len = 6, pattern = "^c_[0-9]{4}$", required = true }
        args.amount = { type = "integer", min = 1, max = 100, required = true }
        args.mode = { type = "string", one_of = ["card", "credit"] }
        args.notify = { type = "boolean" }
    "#;

    fn p() -> Policy {
        Policy::from_toml(POLICY).unwrap()
    }

    fn s(list: &[&str]) -> Vec<String> {
        list.iter().map(|x| x.to_string()).collect()
    }

    fn reason(tool: &str, scopes: &[&str], args: Value) -> (&'static str, String) {
        let d = p().authorize(tool, &s(scopes), &args);
        (d.reason, d.detail)
    }

    #[test]
    fn visibility_follows_scopes() {
        assert_eq!(p().visible_tools(&s(&["customers:read"])), vec!["search"]);
        assert_eq!(
            p().visible_tools(&s(&["customers:read", "refunds:write"])),
            vec!["refund", "search"]
        );
        assert!(
            p().visible_tools(&s(&["refunds:write"])).is_empty(),
            "every listed scope is needed"
        );
    }

    #[test]
    fn decisions() {
        let rw = ["customers:read", "refunds:write"];
        let good = json!({"id": "c_0001", "amount": 50});
        assert_eq!(reason("refund", &rw, good.clone()).0, "allowed");
        assert_eq!(
            reason("delete_all", &rw, json!({})),
            ("unknown_tool", "delete_all".into())
        );
        assert_eq!(
            reason("refund", &["customers:read"], good),
            ("missing_scope", "refunds:write".into())
        );
        assert_eq!(reason("refund", &rw, json!([1])).0, "bad_arguments");
        assert_eq!(
            reason(
                "refund",
                &rw,
                json!({"id": "c_0001", "amount": 5, "approve_override": true})
            ),
            ("unknown_argument", "approve_override".into())
        );
        assert_eq!(
            reason("refund", &rw, json!({"id": "c_0001"})),
            ("missing_argument", "amount".into())
        );
        assert_eq!(
            reason("refund", &rw, json!({"id": "c_0001", "amount": null})),
            ("missing_argument", "amount".into())
        );
        assert_eq!(
            reason("refund", &rw, json!({"id": "c_0001", "amount": "50"})).0,
            "wrong_type"
        );
        assert_eq!(
            reason("refund", &rw, json!({"id": "c_0001", "amount": 50.5})).0,
            "wrong_type"
        );
        assert_eq!(
            reason("refund", &rw, json!({"id": "c_0001", "amount": 101})).0,
            "out_of_range"
        );
        assert_eq!(
            reason("refund", &rw, json!({"id": "c_0001", "amount": 0})).0,
            "out_of_range"
        );
        assert_eq!(
            reason("refund", &rw, json!({"id": "../c_1", "amount": 5})).0,
            "pattern_mismatch"
        );
        assert_eq!(
            reason("refund", &rw, json!({"id": "c_00001", "amount": 5})).0,
            "too_long"
        );
        assert_eq!(
            reason(
                "refund",
                &rw,
                json!({"id": "c_0001", "amount": 5, "mode": "cash"})
            )
            .0,
            "not_allowed_value"
        );
        assert_eq!(
            reason(
                "refund",
                &rw,
                json!({"id": "c_0001", "amount": 5, "notify": "yes"})
            )
            .0,
            "wrong_type"
        );
        assert_eq!(
            reason("search", &["customers:read"], json!({"query": "ünïcødé__"})).0,
            "allowed",
            "length counts characters"
        );
    }

    #[test]
    fn unsafe_policies_do_not_load() {
        let bad = [
            ("[tools.t]\nscopes = []", "at least one scope"),
            (
                "[tools.t]\nscopes = [\"a\"]\nargs.x = { type = \"string\" }",
                "max_len or one_of",
            ),
            (
                "[tools.t]\nscopes = [\"a\"]\nargs.x = { type = \"string\", max_len = 5, pattern = \"c_[0-9]+\" }",
                "anchored",
            ),
            (
                "[tools.t]\nscopes = [\"a\"]\nargs.x = { type = \"integer\", max_len = 5 }",
                "doesn't fit",
            ),
            (
                "[tools.t]\nscopes = [\"a\"]\nargs.x = { type = \"integer\", min = 5, max = 1 }",
                "min > max",
            ),
            (
                "[tools.t]\nscopes = [\"a\"]\nargs.x = { type = \"integer\", maximum = 5 }",
                "unknown field",
            ),
            ("[tools.t]\nscope = [\"a\"]", "unknown field"),
        ];
        for (text, needle) in bad {
            let e = Policy::from_toml(text)
                .err()
                .unwrap_or_else(|| panic!("should not load: {text}"));
            assert!(e.contains(needle), "{e}");
        }
    }
}
