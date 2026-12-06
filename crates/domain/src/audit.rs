use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::AuditId;

/// Who asked for an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "lowercase")]
pub enum Actor {
    Cli,
    Desktop,
    Proxy,
    /// An MCP client, labelled with the name it reported during
    /// initialization (if any).
    Mcp(Option<String>),
    /// A step of a test plan a person approved, run for the MCP client
    /// that proposed it (ADR 0021). Only the application creates it,
    /// after checking the approval and the budget.
    Plan {
        plan: uuid::Uuid,
        client: Option<String>,
    },
}

impl Actor {
    /// An AI client, directly or through a plan it proposed. Agents can
    /// never do what is kept for people: approving, deciding, changing
    /// settings, seeing credentials.
    pub fn is_agent(&self) -> bool {
        matches!(self, Actor::Mcp(_) | Actor::Plan { .. })
    }
}

impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Actor::Cli => f.write_str("cli"),
            Actor::Desktop => f.write_str("desktop"),
            Actor::Proxy => f.write_str("proxy"),
            Actor::Mcp(None) => f.write_str("mcp"),
            Actor::Mcp(Some(name)) => write!(f, "mcp:{name}"),
            Actor::Plan { plan, client } => match client {
                Some(name) => write!(f, "plan:{plan}:mcp:{name}"),
                None => write!(f, "plan:{plan}:mcp"),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditOutcome {
    Allowed,
    Denied,
    Failed,
}

impl AuditOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditOutcome::Allowed => "allowed",
            AuditOutcome::Denied => "denied",
            AuditOutcome::Failed => "failed",
        }
    }
}

/// One entry in the project audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: AuditId,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Rendered with `Actor`'s `Display` impl.
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub outcome: AuditOutcome,
    pub detail: Option<String>,
}

impl AuditEvent {
    pub fn now(actor: &Actor, action: impl Into<String>, outcome: AuditOutcome) -> Self {
        Self {
            id: AuditId::new(),
            at: OffsetDateTime::now_utc(),
            actor: actor.to_string(),
            action: action.into(),
            target: None,
            outcome,
            detail: None,
        }
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}
