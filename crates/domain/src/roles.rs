//! Named roles that requests can be sent as (ADR 0016).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// How to send requests as one user of the application under test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleDefinition {
    pub name: String,
    /// Headers set on every request sent as the role, as `Name: value`.
    /// `{{name}}` is replaced with the role's extracted values.
    #[serde(default)]
    pub headers: Vec<String>,
    /// The request that logs the role in, if it has one.
    #[serde(default)]
    pub login: Option<LoginMacro>,
    /// Values taken from responses sent as the role, the login's included.
    #[serde(default)]
    pub extract: Vec<Extraction>,
    /// When to log in again and send the request once more.
    #[serde(default)]
    pub relogin: Relogin,
}

/// A recorded login request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginMacro {
    /// `scheme://host[:port]` to send to.
    pub target: String,
    /// The raw request. `{{name}}` is replaced with project variables and
    /// the role's values, so passwords can stay in variables.
    pub request: String,
    /// Send line endings and Content-Length exactly as written.
    #[serde(default)]
    pub raw: bool,
    /// A request sent to the same target first, such as a GET of the login
    /// page. Its cookies are kept and the role's extractions run on its
    /// response, so the login can carry a fresh CSRF token as `{{name}}`
    /// with the session cookie the token belongs to.
    #[serde(default)]
    pub prepare: Option<String>,
}

/// A value to keep from responses, such as a token or a CSRF field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extraction {
    /// The role value it sets, used as `{{name}}`.
    pub name: String,
    pub from: ExtractFrom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExtractFrom {
    /// A response header's value.
    Header { name: String },
    /// A cookie the response sets.
    Cookie { name: String },
    /// The first group of a regular expression over the whole response.
    Body { pattern: String },
}

/// Signs that a response came back logged out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relogin {
    #[serde(default = "default_statuses")]
    pub statuses: Vec<u16>,
    /// A regular expression over the response, such as `Please sign in`.
    #[serde(default)]
    pub body_match: Option<String>,
}

fn default_statuses() -> Vec<u16> {
    vec![401]
}

impl Default for Relogin {
    fn default() -> Self {
        Self {
            statuses: default_statuses(),
            body_match: None,
        }
    }
}

/// What a role has picked up while sending.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleState {
    pub cookies: BTreeMap<String, String>,
    pub values: BTreeMap<String, String>,
    /// Goes up with every login, so two sends that both found the role
    /// logged out log it in only once.
    pub generation: u64,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub logged_in_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub definition: RoleDefinition,
    pub state: RoleState,
}
