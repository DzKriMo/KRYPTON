//! The agent workflow (ADR 0021): test plans a person approves before an
//! MCP client may run them, and hypotheses an agent records, which are
//! never findings until a person promotes them.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::findings::text_enum;
use crate::{AccessSpec, CrawlSpec, ExchangeId, ScanSpec};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    /// Waiting for a person.
    Proposed,
    /// Steps may run until the budget is spent or the approval expires.
    Approved,
    Rejected,
}

text_enum!(PlanStatus {
    Proposed => "proposed",
    Approved => "approved",
    Rejected => "rejected",
});

/// What an approved plan may spend, all steps together.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PlanBudget {
    pub max_requests: u64,
    pub requests_per_second: f64,
    pub concurrency: u32,
    /// How long the approval lasts.
    pub hours: u32,
}

/// One job a plan will run, given in full so the person approves exactly
/// what will be sent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanStep {
    Crawl { spec: CrawlSpec },
    Scan { spec: ScanSpec },
    Access { spec: AccessSpec },
}

impl PlanStep {
    pub fn kind(&self) -> &'static str {
        match self {
            PlanStep::Crawl { .. } => "crawl",
            PlanStep::Scan { .. } => "scan",
            PlanStep::Access { .. } => "access",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestPlan {
    pub id: Uuid,
    pub title: String,
    /// Why the agent wants to run it, in its own words.
    pub rationale: String,
    pub steps: Vec<PlanStep>,
    pub budget: PlanBudget,
    pub status: PlanStatus,
    pub proposed_by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub proposed_at: OffsetDateTime,
    pub decided_by: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub decided_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// The job each step ran as, by step number.
    pub runs: Vec<PlanRun>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRun {
    pub step: usize,
    pub job: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus {
    Open,
    Testing,
    /// The agent's tests point to it being real. Still not a finding.
    Supported,
    Refuted,
    /// A person made it a finding.
    Promoted,
}

text_enum!(HypothesisStatus {
    Open => "open",
    Testing => "testing",
    Supported => "supported",
    Refuted => "refuted",
    Promoted => "promoted",
});

/// Something an agent suspects. Shown apart from findings and labelled
/// as unverified until a person promotes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: Uuid,
    pub title: String,
    /// A short class such as `idor` or `sqli`.
    pub class: String,
    pub host: String,
    /// `METHOD /path`, as findings write it.
    pub location: String,
    pub reasoning: String,
    pub status: HypothesisStatus,
    pub evidence: Vec<ExchangeId>,
    pub notes: Vec<String>,
    pub author: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// The finding it became, once promoted.
    pub finding: Option<Uuid>,
}
