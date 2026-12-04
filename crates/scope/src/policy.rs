use serde::Serialize;
use url::Url;
use uuid::Uuid;

use crate::{RuleAction, ScopeRule, Target, TargetError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    InScope,
    Excluded,
    NotIncluded,
}

/// The result of evaluating one target, with enough context to show the
/// user why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub verdict: Verdict,
    /// The target in normalized form (`scheme://host:port/path`).
    pub target: String,
    pub policy_version: u64,
    pub matched_rule: Option<Uuid>,
    pub explanation: String,
}

impl Decision {
    pub fn is_in_scope(&self) -> bool {
        self.verdict == Verdict::InScope
    }
}

/// An ordered set of rules plus a version number. The version changes
/// whenever the rules change, so jobs can record which policy they ran
/// under.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScopePolicy {
    version: u64,
    rules: Vec<ScopeRule>,
}

impl ScopePolicy {
    pub fn new(version: u64, rules: Vec<ScopeRule>) -> Self {
        Self { version, rules }
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn rules(&self) -> &[ScopeRule] {
        &self.rules
    }

    pub fn evaluate(&self, target: &Target) -> Decision {
        let normalized = target.to_string();
        let decision = |verdict, matched_rule, explanation| Decision {
            verdict,
            target: normalized.clone(),
            policy_version: self.version,
            matched_rule,
            explanation,
        };

        let lenient = target.lenient_path();

        if let Some(rule) = self
            .rules
            .iter()
            .filter(|r| r.action == RuleAction::Exclude)
            .find(|r| matches_exclude(r, target, &lenient))
        {
            return decision(
                Verdict::Excluded,
                Some(rule.id),
                format!("excluded by rule {} ({rule})", rule.id),
            );
        }

        if let Some(rule) = self
            .rules
            .iter()
            .filter(|r| r.action == RuleAction::Include)
            .find(|r| matches_include(r, target, &lenient))
        {
            return decision(
                Verdict::InScope,
                Some(rule.id),
                format!(
                    "included by rule {} ({rule}) and no exclude rule matches",
                    rule.id
                ),
            );
        }

        let explanation = if self.rules.iter().any(|r| r.action == RuleAction::Include) {
            format!("no include rule matches {normalized}")
        } else {
            "the scope has no include rules, so nothing is in scope yet".to_string()
        };
        decision(Verdict::NotIncluded, None, explanation)
    }

    /// Whether any URL on this target's origin (scheme, host and port) could
    /// be in scope, ignoring the path. Used to decide whether to intercept a
    /// TLS tunnel before any request inside it is known.
    pub fn covers_origin(&self, target: &Target) -> bool {
        let included = self
            .rules
            .iter()
            .any(|r| r.action == RuleAction::Include && matches_origin(r, target));
        let excluded = self.rules.iter().any(|r| {
            r.action == RuleAction::Exclude && r.path.is_none() && matches_origin(r, target)
        });
        included && !excluded
    }

    pub fn evaluate_url(&self, url: &str) -> Result<Decision, TargetError> {
        Target::parse(url).map(|t| self.evaluate(&t))
    }

    /// Evaluates where a redirect would lead. `location` may be relative;
    /// it is resolved against `from`. The origin URL's verdict plays no
    /// part in the result.
    pub fn evaluate_redirect(&self, from: &str, location: &str) -> Result<Decision, TargetError> {
        let malformed = |input: &str, e: url::ParseError| TargetError::Malformed {
            input: input.to_string(),
            reason: e.to_string(),
        };
        let base = Url::parse(from.trim()).map_err(|e| malformed(from, e))?;
        let dest = base
            .join(location.trim())
            .map_err(|e| malformed(location, e))?;
        Target::from_url(&dest).map(|t| self.evaluate(&t))
    }
}

fn matches_origin(rule: &ScopeRule, target: &Target) -> bool {
    rule.scheme.is_none_or(|s| s == target.scheme)
        && rule.port.is_none_or(|p| p == target.port)
        && rule.host.matches(&target.host)
}

fn matches_include(rule: &ScopeRule, target: &Target, lenient: &str) -> bool {
    matches_origin(rule, target)
        && rule.path.as_ref().is_none_or(|prefix| {
            prefix.matches(&target.path, false) && prefix.matches(lenient, false)
        })
}

fn matches_exclude(rule: &ScopeRule, target: &Target, lenient: &str) -> bool {
    matches_origin(rule, target)
        && rule.path.as_ref().is_none_or(|prefix| {
            prefix.matches(&target.path, true) || prefix.matches(lenient, true)
        })
}
