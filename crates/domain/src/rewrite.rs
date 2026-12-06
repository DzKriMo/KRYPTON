//! Match-and-replace rules (ADR 0011).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTarget {
    Request,
    Response,
}

impl RuleTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleTarget::Request => "request",
            RuleTarget::Response => "response",
        }
    }
}

/// What a rule does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RewriteAction {
    /// Replaces matches in the start line and headers.
    ReplaceInHead {
        pattern: String,
        replacement: String,
        /// Treat `pattern` as a regular expression, with `$1` style groups
        /// in `replacement`. Otherwise both are literal text.
        regex: bool,
    },
    /// Replaces matches in the body.
    ReplaceInBody {
        pattern: String,
        replacement: String,
        regex: bool,
    },
    /// Sets a header, replacing every existing one with that name or
    /// adding it.
    SetHeader { name: String, value: String },
    /// Removes every header with that name.
    RemoveHeader { name: String },
}

impl RewriteAction {
    pub fn touches_body(&self) -> bool {
        matches!(self, RewriteAction::ReplaceInBody { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteRule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub target: RuleTarget,
    pub action: RewriteAction,
    /// Apply only to in-scope URLs. On by default.
    pub in_scope_only: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_serialize_with_a_kind_tag() {
        let rule = RewriteRule {
            id: Uuid::nil(),
            name: "drop csp".into(),
            enabled: true,
            target: RuleTarget::Response,
            action: RewriteAction::RemoveHeader {
                name: "Content-Security-Policy".into(),
            },
            in_scope_only: true,
        };
        let json = serde_json::to_value(&rule).expect("json");
        assert_eq!(json["action"]["kind"], "remove_header");
        assert_eq!(json["target"], "response");
        let back: RewriteRule = serde_json::from_value(json).expect("parse");
        assert_eq!(back, rule);
    }
}
