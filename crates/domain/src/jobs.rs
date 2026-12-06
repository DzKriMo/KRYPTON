//! Background jobs that send many requests, and Intruder attacks
//! (ADR 0014).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::ExchangeId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Running,
    Paused,
    Cancelled,
    Finished,
    Failed,
    /// Running or paused when its process stopped, so it will not finish.
    Interrupted,
}

impl JobStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            JobStatus::Running => "running",
            JobStatus::Paused => "paused",
            JobStatus::Cancelled => "cancelled",
            JobStatus::Finished => "finished",
            JobStatus::Failed => "failed",
            JobStatus::Interrupted => "interrupted",
        }
    }

    /// True once the job will not send anything more.
    pub fn is_over(&self) -> bool {
        !matches!(self, JobStatus::Running | JobStatus::Paused)
    }
}

impl fmt::Display for JobStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for JobStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "running" => JobStatus::Running,
            "paused" => JobStatus::Paused,
            "cancelled" => JobStatus::Cancelled,
            "finished" => JobStatus::Finished,
            "failed" => JobStatus::Failed,
            "interrupted" => JobStatus::Interrupted,
            other => return Err(format!("unknown job status `{other}`")),
        })
    }
}

/// How fast and how much a job may send.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct JobLimits {
    pub requests_per_second: f64,
    pub concurrency: u32,
    pub max_requests: u64,
}

impl Default for JobLimits {
    fn default() -> Self {
        Self {
            requests_per_second: 10.0,
            concurrency: 4,
            max_requests: 10_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JobRecord {
    pub id: Uuid,
    /// Such as `intruder`.
    pub kind: String,
    pub name: String,
    pub status: JobStatus,
    /// Requests the job will send in all, when known.
    pub total: u64,
    /// Requests sent so far, including failed ones.
    pub done: u64,
    /// Requests that got no response, or were refused.
    pub errors: u64,
    pub limits: JobLimits,
    /// Who started it.
    pub actor: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackType {
    /// One payload set; each position in turn, the others at their
    /// defaults.
    Sniper,
    /// One payload set; the same payload in every position.
    BatteringRam,
    /// One set per position, advanced together.
    Pitchfork,
    /// One set per position, every combination.
    ClusterBomb,
}

/// Where a payload set's values come from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PayloadSource {
    List {
        items: Vec<String>,
    },
    /// `from` to `to` inclusive, by `step`, padded with zeros to `width`.
    Numbers {
        from: i64,
        to: i64,
        step: i64,
        width: usize,
    },
}

/// A change made to every payload of a set before it is used.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PayloadProcessor {
    Prefix {
        text: String,
    },
    Suffix {
        text: String,
    },
    Replace {
        from: String,
        to: String,
    },
    /// A Decoder step, such as `url-encode` or `base64-encode`.
    Transform {
        step: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PayloadSet {
    pub source: PayloadSource,
    #[serde(default)]
    pub processors: Vec<PayloadProcessor>,
}

/// Everything needed to run an Intruder attack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntruderSpec {
    /// `scheme://host[:port]` to send to.
    pub target: String,
    /// The request with positions marked by pairs of `§`.
    pub template: String,
    pub attack: AttackType,
    pub payload_sets: Vec<PayloadSet>,
    /// Text to look for in each response, case-insensitively.
    #[serde(default)]
    pub grep_match: Vec<String>,
    /// Regular expressions whose first group is extracted from each
    /// response.
    #[serde(default)]
    pub grep_extract: Vec<String>,
    /// Send line endings exactly as typed instead of CRLF in the head.
    #[serde(default)]
    pub raw: bool,
}

/// One request of a job and what came back.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JobResult {
    pub seq: u64,
    pub exchange: Option<ExchangeId>,
    /// The payload in each position, in order.
    pub payloads: Vec<String>,
    pub status: Option<u16>,
    /// Response length in bytes.
    pub length: Option<u64>,
    pub duration_ms: Option<u64>,
    pub error: Option<String>,
    /// For each grep match term, whether the response contains it.
    pub matches: Vec<bool>,
    /// For each grep extract expression, what it captured.
    pub extracts: Vec<Option<String>>,
}
