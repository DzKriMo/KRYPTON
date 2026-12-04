//! Project variables, written `{{name}}` in Repeater requests (ADR 0008).

use std::collections::{BTreeSet, HashMap};

use krypton_domain::{Actor, AuditEvent, AuditOutcome, Variable, is_variable_name};

use crate::service::{AppError, Krypton};

/// Longest value accepted for a variable.
const MAX_VALUE_BYTES: usize = 64 * 1024;

/// Replaces every `{{name}}` whose name is defined. Anything else between
/// braces is left exactly as written, so payloads such as `{{7*7}}` are
/// sent unchanged. Returns the result and the names that were used.
pub fn expand(input: &[u8], values: &HashMap<String, String>) -> (Vec<u8>, BTreeSet<String>) {
    let mut out = Vec::with_capacity(input.len());
    let mut used = BTreeSet::new();
    let mut rest = input;
    while let Some(start) = find(rest, b"{{") {
        out.extend_from_slice(&rest[..start]);
        let after = &rest[start + 2..];
        let replaced = find(after, b"}}").and_then(|end| {
            let name = std::str::from_utf8(&after[..end]).ok()?;
            let value = values.get(name)?;
            Some((name, value, end))
        });
        match replaced {
            Some((name, value, end)) => {
                out.extend_from_slice(value.as_bytes());
                used.insert(name.to_string());
                rest = &after[end + 2..];
            }
            None => {
                // Keep the first brace and look again from the next byte,
                // so `{{{token}}` still finds `{{token}}`.
                out.push(b'{');
                rest = &rest[start + 1..];
            }
        }
    }
    out.extend_from_slice(rest);
    (out, used)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

impl Krypton {
    pub fn variables(&self, actor: &Actor) -> Result<Vec<Variable>, AppError> {
        refuse_mcp(actor)?;
        Ok(self.store().variables()?)
    }

    /// Values by name, for expansion.
    pub(crate) fn variable_values(&self) -> Result<HashMap<String, String>, AppError> {
        Ok(self
            .store()
            .variables()?
            .into_iter()
            .map(|v| (v.name, v.value))
            .collect())
    }

    /// Sets a variable. The audit entry names it but never records the
    /// value.
    pub fn set_variable(&self, actor: &Actor, name: &str, value: &str) -> Result<(), AppError> {
        refuse_mcp(actor)?;
        if !is_variable_name(name) {
            return Err(AppError::Invalid(format!(
                "`{name}` is not a valid variable name; use letters, digits, `_`, `-` and `.`"
            )));
        }
        if value.len() > MAX_VALUE_BYTES {
            return Err(AppError::Invalid(format!(
                "variable values are limited to {MAX_VALUE_BYTES} bytes"
            )));
        }
        self.store().set_variable(name, value)?;
        self.audit(AuditEvent::now(actor, "variables.set", AuditOutcome::Allowed).with_target(name))
    }

    pub fn remove_variable(&self, actor: &Actor, name: &str) -> Result<(), AppError> {
        refuse_mcp(actor)?;
        if !self.store().remove_variable(name)? {
            return Err(AppError::NotFound(format!("no variable named `{name}`")));
        }
        self.audit(
            AuditEvent::now(actor, "variables.remove", AuditOutcome::Allowed).with_target(name),
        )
    }
}

/// Variables often hold credentials, so MCP clients cannot see or change
/// them.
fn refuse_mcp(actor: &Actor) -> Result<(), AppError> {
    if matches!(actor, Actor::Mcp(_)) {
        return Err(AppError::NotPermitted(
            "MCP clients cannot read or change project variables".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &str) -> (String, Vec<String>) {
        let values: HashMap<String, String> = [("token", "abc"), ("host", "shop.test")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let (out, used) = expand(input.as_bytes(), &values);
        (
            String::from_utf8(out).expect("utf8"),
            used.into_iter().collect(),
        )
    }

    #[test]
    fn defined_names_are_replaced() {
        assert_eq!(
            run("GET / HTTP/1.1\nHost: {{host}}\nAuthorization: Bearer {{token}}\n\n{{token}}"),
            (
                "GET / HTTP/1.1\nHost: shop.test\nAuthorization: Bearer abc\n\nabc".to_string(),
                vec!["host".to_string(), "token".to_string()]
            )
        );
    }

    #[test]
    fn everything_else_is_sent_as_typed() {
        for text in [
            "{{7*7}}",
            "{{config}}",
            "{{ token }}",
            "{{token",
            "token}}",
            "{}",
            "{{}}",
            "",
        ] {
            assert_eq!(run(text), (text.to_string(), vec![]), "{text}");
        }
        assert_eq!(run("{{{token}}}").0, "{abc}");
        assert_eq!(run("{{x}}{{token}}").0, "{{x}}abc");
    }

    #[test]
    fn binary_input_is_left_alone_around_variables() {
        let values = HashMap::from([("t".to_string(), "v".to_string())]);
        let (out, _) = expand(b"\xff{{t}}\x00", &values);
        assert_eq!(out, b"\xff\x76\x00");
    }
}
