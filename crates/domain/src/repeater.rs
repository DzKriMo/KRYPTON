//! Repeater workspace types (ADR 0008).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::ExchangeId;

/// A named group of saved Repeater tabs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepeaterCollection {
    pub id: Uuid,
    pub name: String,
    pub position: u32,
}

/// One Repeater editor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepeaterTab {
    pub id: Uuid,
    /// The collection the tab is saved in, if any.
    pub collection: Option<Uuid>,
    pub name: String,
    /// `scheme://host[:port]` to send to.
    pub target: String,
    /// The request as the person edited it.
    pub request: String,
    /// Send line endings exactly as typed.
    pub raw: bool,
    /// Replace `{{name}}` with project variables before sending.
    pub use_variables: bool,
    /// The exchange the request was taken from, if any.
    pub parent: Option<ExchangeId>,
    /// Shown as a tab. Closed tabs exist only inside a collection.
    pub open: bool,
    pub position: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// The role the tab sends as, if any (ADR 0016).
    #[serde(default)]
    pub role: Option<String>,
}

/// A project variable, used as `{{name}}` in Repeater requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Variable {
    pub name: String,
    pub value: String,
}

/// Whether `name` can be used as a variable name: letters, digits, `_`,
/// `-` and `.`, at most 64 characters.
pub fn is_variable_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variable_names_are_simple_words() {
        for ok in ["token", "api_key", "user-1", "auth.bearer"] {
            assert!(is_variable_name(ok), "{ok}");
        }
        for bad in ["", "7*7", "a b", "x}}", &"a".repeat(65)] {
            assert!(!is_variable_name(bad), "{bad}");
        }
    }
}
