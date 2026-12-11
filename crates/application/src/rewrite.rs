//! Match-and-replace rules (ADR 0011): managing them, and applying them to
//! proxied traffic through the proxy's [`Rewriter`] hook.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use krypton_domain::{Actor, AuditEvent, AuditOutcome, RewriteAction, RewriteRule, RuleTarget};
use krypton_proxy::client::ClientOptions;
use krypton_proxy::{RewriteDirection, Rewriter, Rewritten, UpstreamProxy, Wants};
use krypton_storage::Store;
use regex::bytes::Regex;
use tracing::warn;
use uuid::Uuid;

use crate::service::{AppError, Krypton};

/// Setting holding the upstream proxy URL.
const UPSTREAM_SETTING: &str = "proxy.upstream";

/// Longest rule name.
const MAX_NAME_CHARS: usize = 100;

fn target_of(direction: RewriteDirection) -> RuleTarget {
    match direction {
        RewriteDirection::Request => RuleTarget::Request,
        RewriteDirection::Response => RuleTarget::Response,
    }
}

/// The pattern as a byte regex: compiled as given, or escaped when literal.
fn compile(pattern: &str, regex: bool) -> Result<Regex, String> {
    let source = if regex {
        pattern.to_string()
    } else {
        regex::escape(pattern)
    };
    Regex::new(&source).map_err(|e| format!("`{pattern}` is not a valid regular expression: {e}"))
}

fn check_header_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        return Err(format!("`{name}` is not a valid header name"));
    }
    Ok(())
}

/// Checks a rule before it is saved.
fn validate(rule: &RewriteRule) -> Result<(), AppError> {
    let invalid = |m: String| AppError::Invalid(m);
    if rule.name.trim().is_empty() || rule.name.chars().count() > MAX_NAME_CHARS {
        return Err(invalid(format!(
            "rule names need 1 to {MAX_NAME_CHARS} characters"
        )));
    }
    match &rule.action {
        RewriteAction::ReplaceInHead { pattern, regex, .. }
        | RewriteAction::ReplaceInBody { pattern, regex, .. } => {
            if pattern.is_empty() {
                return Err(invalid("the pattern cannot be empty".into()));
            }
            compile(pattern, *regex).map_err(invalid)?;
        }
        RewriteAction::SetHeader { name, value } => {
            check_header_name(name).map_err(invalid)?;
            if value.contains(['\r', '\n']) {
                return Err(invalid("header values cannot contain line breaks".into()));
            }
        }
        RewriteAction::RemoveHeader { name } => check_header_name(name).map_err(invalid)?,
    }
    Ok(())
}

/// The line ending a head uses.
fn line_ending(head: &[u8]) -> &'static [u8] {
    if head.windows(2).any(|w| w == b"\r\n") {
        b"\r\n"
    } else {
        b"\n"
    }
}

/// Header lines with their name, without the start line or blank line.
fn header_name(line: &[u8]) -> Option<String> {
    let colon = line.iter().position(|&b| b == b':')?;
    Some(
        String::from_utf8_lossy(&line[..colon])
            .trim()
            .to_ascii_lowercase(),
    )
}

/// Splits a head into its lines (each with its ending), the last being
/// the blank line.
fn head_lines(head: &[u8]) -> Vec<&[u8]> {
    head.split_inclusive(|&b| b == b'\n').collect()
}

/// Sets a header: the first one with that name gets the new value, the
/// others go; if there is none, it is added before the blank line.
fn set_header(head: &[u8], name: &str, value: &str) -> Vec<u8> {
    let le = line_ending(head);
    let lower = name.to_ascii_lowercase();
    let mut out = Vec::with_capacity(head.len() + name.len() + value.len() + 4);
    let mut done = false;
    let lines = head_lines(head);
    let last = lines.len().saturating_sub(1);
    for (i, line) in lines.iter().enumerate() {
        let is_header = i > 0 && i < last && header_name(line).as_deref() == Some(lower.as_str());
        if is_header {
            if !done {
                out.extend_from_slice(format!("{name}: {value}").as_bytes());
                out.extend_from_slice(le);
                done = true;
            }
            continue;
        }
        if i == last && !done && i > 0 {
            out.extend_from_slice(format!("{name}: {value}").as_bytes());
            out.extend_from_slice(le);
            done = true;
        }
        out.extend_from_slice(line);
    }
    out
}

fn remove_header(head: &[u8], name: &str) -> Vec<u8> {
    let lower = name.to_ascii_lowercase();
    let lines = head_lines(head);
    let last = lines.len().saturating_sub(1);
    lines
        .iter()
        .enumerate()
        .filter(|(i, line)| {
            !(*i > 0 && *i < last && header_name(line).as_deref() == Some(lower.as_str()))
        })
        .flat_map(|(_, line)| line.iter().copied())
        .collect()
}

/// Applies the rules, in order, to one message. With `body`, a body that
/// changed gets a matching `Content-Length`.
pub fn apply_rules(
    rules: &[RewriteRule],
    head: &[u8],
    body: Option<&[u8]>,
) -> (Vec<u8>, Option<Vec<u8>>, Vec<String>) {
    let mut head = head.to_vec();
    let mut new_body = body.map(<[u8]>::to_vec);
    let mut applied = Vec::new();
    for rule in rules {
        let changed = match &rule.action {
            RewriteAction::ReplaceInHead {
                pattern,
                replacement,
                regex,
            } => match compile(pattern, *regex) {
                Ok(re) => {
                    let replacement = if *regex {
                        replacement.clone()
                    } else {
                        replacement.replace('$', "$$")
                    };
                    let out = re.replace_all(&head, replacement.as_bytes()).into_owned();
                    let changed = out != head;
                    head = out;
                    changed
                }
                Err(e) => {
                    warn!(rule = %rule.name, "skipping rule: {e}");
                    false
                }
            },
            RewriteAction::ReplaceInBody {
                pattern,
                replacement,
                regex,
            } => match (&mut new_body, compile(pattern, *regex)) {
                (Some(b), Ok(re)) => {
                    let replacement = if *regex {
                        replacement.clone()
                    } else {
                        replacement.replace('$', "$$")
                    };
                    let out = re.replace_all(b, replacement.as_bytes()).into_owned();
                    let changed = out != *b;
                    *b = out;
                    changed
                }
                _ => false,
            },
            RewriteAction::SetHeader { name, value } => {
                let out = set_header(&head, name, value);
                let changed = out != head;
                head = out;
                changed
            }
            RewriteAction::RemoveHeader { name } => {
                let out = remove_header(&head, name);
                let changed = out != head;
                head = out;
                changed
            }
        };
        if changed {
            applied.push(rule.name.clone());
        }
    }
    if let (Some(original), Some(changed)) = (body, &new_body)
        && original != changed.as_slice()
    {
        head = set_header(&head, "Content-Length", &changed.len().to_string());
    }
    (head, new_body, applied)
}

/// How long rules read from the project are used before reading again.
/// Changes made in this process apply at once; changes from another
/// process, such as the desktop app while the CLI proxy runs, within this.
const RULES_FRESH: Duration = Duration::from_millis(500);

/// The rules last read: when, at which generation, and what.
type CachedRules = (Instant, u64, Arc<Vec<RewriteRule>>);

/// Applies a project's rules to proxied traffic.
pub struct ProjectRewriter {
    store: Arc<Store>,
    cache: Mutex<Option<CachedRules>>,
}

impl ProjectRewriter {
    pub(crate) fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            cache: Mutex::new(None),
        }
    }

    fn rules(&self) -> Arc<Vec<RewriteRule>> {
        let generation = self.store.rules_generation();
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, seen, rules)) = cache.as_ref()
            && *seen == generation
            && at.elapsed() < RULES_FRESH
        {
            return Arc::clone(rules);
        }
        let rules = Arc::new(self.store.rewrite_rules().unwrap_or_else(|e| {
            warn!("could not read rewrite rules: {e}");
            Vec::new()
        }));
        *cache = Some((Instant::now(), generation, Arc::clone(&rules)));
        rules
    }

    /// Enabled rules for this direction that apply to `url`.
    fn rules_for(&self, direction: RewriteDirection, url: &str) -> Vec<RewriteRule> {
        let target = target_of(direction);
        let rules = self.rules();
        let mut in_scope = None;
        rules
            .iter()
            .filter(|r| r.enabled && r.target == target)
            .filter(|r| {
                !r.in_scope_only
                    || *in_scope.get_or_insert_with(|| {
                        self.store
                            .scope_policy()
                            .is_ok_and(|p| p.evaluate_url(url).is_ok_and(|d| d.is_in_scope()))
                    })
            })
            .cloned()
            .collect()
    }
}

impl Rewriter for ProjectRewriter {
    fn active(&self) -> bool {
        self.rules().iter().any(|r| r.enabled)
    }

    fn wants(&self, direction: RewriteDirection, url: &str) -> Wants {
        let rules = self.rules_for(direction, url);
        if rules.is_empty() {
            Wants::Nothing
        } else if rules.iter().any(|r| r.action.touches_body()) {
            Wants::HeadAndBody
        } else {
            Wants::Head
        }
    }

    fn rewrite(
        &self,
        direction: RewriteDirection,
        url: &str,
        head: &[u8],
        body: Option<&[u8]>,
    ) -> Rewritten {
        let rules = self.rules_for(direction, url);
        let (head, body, applied) = apply_rules(&rules, head, body);
        Rewritten {
            head,
            body,
            applied,
        }
    }
}

/// MCP clients cannot change rules: they change what is sent.
fn refuse_mcp(actor: &Actor) -> Result<(), AppError> {
    if actor.is_agent() {
        return Err(AppError::NotPermitted(
            "MCP clients cannot change match-and-replace rules".into(),
        ));
    }
    Ok(())
}

impl Krypton {
    pub fn rewrite_rules(&self) -> Result<Vec<RewriteRule>, AppError> {
        Ok(self.store().rewrite_rules()?)
    }

    /// Adds a rule at the end. A new id is assigned.
    pub fn add_rewrite_rule(
        &self,
        actor: &Actor,
        mut rule: RewriteRule,
    ) -> Result<RewriteRule, AppError> {
        refuse_mcp(actor)?;
        rule.id = Uuid::new_v4();
        rule.name = rule.name.trim().to_string();
        validate(&rule)?;
        self.store().insert_rewrite_rule(&rule)?;
        self.audit(
            AuditEvent::now(actor, "rewrite.add", AuditOutcome::Allowed)
                .with_target(rule.name.clone())
                .with_detail(format!(
                    "{} rule, enabled: {}",
                    rule.target.as_str(),
                    rule.enabled
                )),
        )?;
        Ok(rule)
    }

    pub fn update_rewrite_rule(
        &self,
        actor: &Actor,
        mut rule: RewriteRule,
    ) -> Result<(), AppError> {
        refuse_mcp(actor)?;
        rule.name = rule.name.trim().to_string();
        validate(&rule)?;
        if !self.store().update_rewrite_rule(&rule)? {
            return Err(AppError::NotFound(format!("no rule with id {}", rule.id)));
        }
        self.audit(
            AuditEvent::now(actor, "rewrite.update", AuditOutcome::Allowed)
                .with_target(rule.name.clone())
                .with_detail(format!("enabled: {}", rule.enabled)),
        )
    }

    pub fn remove_rewrite_rule(&self, actor: &Actor, id: Uuid) -> Result<(), AppError> {
        refuse_mcp(actor)?;
        let name = self
            .rewrite_rules()?
            .into_iter()
            .find(|r| r.id == id)
            .map(|r| r.name)
            .ok_or_else(|| AppError::NotFound(format!("no rule with id {id}")))?;
        self.store().delete_rewrite_rule(id)?;
        self.audit(
            AuditEvent::now(actor, "rewrite.remove", AuditOutcome::Allowed).with_target(name),
        )
    }

    /// The upstream proxy every connection goes through, if one is set.
    pub fn upstream_proxy(&self) -> Result<Option<UpstreamProxy>, AppError> {
        match self.store().setting(UPSTREAM_SETTING)? {
            None => Ok(None),
            Some(text) if text.is_empty() => Ok(None),
            Some(text) => text.parse().map(Some).map_err(AppError::Invalid),
        }
    }

    /// Sets or clears the upstream proxy. Its password is stored in the
    /// project like other settings, and never written to the audit log.
    pub fn set_upstream_proxy(&self, actor: &Actor, proxy: Option<&str>) -> Result<(), AppError> {
        refuse_mcp(actor)?;
        let parsed = proxy
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| p.parse::<UpstreamProxy>().map_err(AppError::Invalid))
            .transpose()?;
        self.store()
            .set_setting(UPSTREAM_SETTING, proxy.map(str::trim).unwrap_or_default())?;
        self.audit(
            AuditEvent::now(actor, "settings.upstream_proxy", AuditOutcome::Allowed)
                .with_detail(parsed.map_or_else(|| "none".to_string(), |p| p.to_string())),
        )
    }

    /// Settings for sending requests from KRYPTON itself: verified TLS and
    /// the project's upstream proxy.
    pub fn client_options(&self) -> Result<ClientOptions, AppError> {
        let mut options = crate::default_client_options()?;
        options.upstream = self.upstream_proxy()?;
        Ok(options)
    }

    /// The hook to give the proxy so this project's rules apply.
    pub fn rewriter(&self) -> Arc<dyn Rewriter> {
        Arc::new(ProjectRewriter::new(self.store_arc()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, action: RewriteAction) -> RewriteRule {
        RewriteRule {
            id: Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            target: RuleTarget::Request,
            action,
            in_scope_only: false,
        }
    }

    const HEAD: &[u8] =
        b"GET /a HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: curl\r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n";

    #[test]
    fn header_rules_edit_lines() {
        let rules = [
            rule(
                "agent",
                RewriteAction::SetHeader {
                    name: "User-Agent".into(),
                    value: "KRYPTON".into(),
                },
            ),
            rule(
                "dup",
                RewriteAction::SetHeader {
                    name: "x-dup".into(),
                    value: "3".into(),
                },
            ),
            rule(
                "new",
                RewriteAction::SetHeader {
                    name: "X-New".into(),
                    value: "1".into(),
                },
            ),
            rule(
                "host",
                RewriteAction::RemoveHeader {
                    name: "HOST".into(),
                },
            ),
        ];
        let (head, body, applied) = apply_rules(&rules, HEAD, None);
        assert_eq!(
            String::from_utf8(head).expect("utf8"),
            "GET /a HTTP/1.1\r\nUser-Agent: KRYPTON\r\nx-dup: 3\r\nX-New: 1\r\n\r\n"
        );
        assert_eq!(body, None);
        assert_eq!(applied, ["agent", "dup", "new", "host"]);
    }

    #[test]
    fn replacements_are_literal_unless_regex() {
        let rules = [
            rule(
                "literal",
                RewriteAction::ReplaceInHead {
                    pattern: "/a".into(),
                    replacement: "/admin$1".into(),
                    regex: false,
                },
            ),
            rule(
                "regex",
                RewriteAction::ReplaceInBody {
                    pattern: r#""role":"(\w+)""#.into(),
                    replacement: r#""role":"admin","was":"$1""#.into(),
                    regex: true,
                },
            ),
            rule(
                "unused",
                RewriteAction::ReplaceInBody {
                    pattern: "nothing".into(),
                    replacement: "x".into(),
                    regex: false,
                },
            ),
        ];
        let head = b"POST /a HTTP/1.1\nContent-Length: 15\n\n";
        let (head, body, applied) = apply_rules(&rules, head, Some(br#"{"role":"user"}"#));
        let body = body.expect("body");
        assert_eq!(body, br#"{"role":"admin","was":"user"}"#);
        assert_eq!(
            String::from_utf8(head).expect("utf8"),
            format!("POST /admin$1 HTTP/1.1\nContent-Length: {}\n\n", body.len())
        );
        assert_eq!(applied, ["literal", "regex"]);
    }

    #[test]
    fn invalid_rules_are_refused() {
        let bad = [
            rule("", RewriteAction::RemoveHeader { name: "X".into() }),
            rule(
                "regex",
                RewriteAction::ReplaceInBody {
                    pattern: "(".into(),
                    replacement: String::new(),
                    regex: true,
                },
            ),
            rule(
                "name",
                RewriteAction::SetHeader {
                    name: "Bad Name".into(),
                    value: "x".into(),
                },
            ),
            rule(
                "value",
                RewriteAction::SetHeader {
                    name: "X".into(),
                    value: "a\r\nInjected: 1".into(),
                },
            ),
        ];
        for r in bad {
            assert!(validate(&r).is_err(), "{}", r.name);
        }
    }
}
