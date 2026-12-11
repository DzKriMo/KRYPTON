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
    /// Send every request as this role (ADR 0016).
    #[serde(default)]
    pub role: Option<String>,
}

/// Everything needed to run a crawl.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrawlSpec {
    /// URLs to start from. Each must be in scope.
    pub seeds: Vec<String>,
    /// How many links away from a seed to go.
    #[serde(default = "default_depth")]
    pub max_depth: u32,
    /// Extra request headers, as `Name: value`, such as a session cookie.
    #[serde(default)]
    pub headers: Vec<String>,
    /// Regular expressions; URLs matching any of them are not requested.
    #[serde(default = "default_exclude")]
    pub exclude: Vec<String>,
    /// Also request robots.txt, sitemap.xml and common OpenAPI document
    /// paths on each origin.
    #[serde(default = "default_true")]
    pub well_known: bool,
    /// Send a GraphQL introspection query to endpoints whose path ends in
    /// `/graphql`.
    #[serde(default)]
    pub graphql: bool,
    /// Send every request as this role (ADR 0016).
    #[serde(default)]
    pub role: Option<String>,
}

fn default_depth() -> u32 {
    5
}

/// Links that would end the session the crawl is using.
pub fn default_exclude() -> Vec<String> {
    vec![r"(?i)log-?out|sign-?out|log-?off".to_string()]
}

fn default_true() -> bool {
    true
}

/// An active scan of captured requests (ADR 0019).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanSpec {
    /// Captured exchanges whose parameters are tested.
    pub exchanges: Vec<ExchangeId>,
    /// Check ids to run; empty runs them all.
    #[serde(default)]
    pub checks: Vec<String>,
    /// Also test requests whose method may change data. Off by default.
    #[serde(default)]
    pub include_unsafe: bool,
    /// Send as this role instead of with the captured credentials.
    #[serde(default)]
    pub role: Option<String>,
}

/// What a content discovery job looks for (ADR 0030).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverSpec {
    /// The folder to start in, such as `https://app.test/`.
    pub base: String,
    /// Names to try; empty uses the built-in list.
    #[serde(default)]
    pub words: Vec<String>,
    /// Extensions to try each name with as well, without the dot.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// How many levels into folders it finds to go.
    #[serde(default = "default_discover_depth")]
    pub max_depth: u32,
    /// Send every request as this role (ADR 0016).
    #[serde(default)]
    pub role: Option<String>,
}

fn default_discover_depth() -> u32 {
    2
}

/// A GraphQL endpoint to read the schema of and send operations to
/// (ADR 0033).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphqlSpec {
    /// The endpoint, such as `https://app.test/graphql`.
    pub url: String,
    /// Also send mutations, which change data.
    #[serde(default)]
    pub include_mutations: bool,
    /// Send as this role (ADR 0016).
    #[serde(default)]
    pub role: Option<String>,
}

/// A token to collect many samples of, for the sequencer (ADR 0032).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencerSpec {
    /// The captured exchange whose request hands out the token.
    pub exchange: ExchangeId,
    /// Where the token is in the response.
    pub from: crate::ExtractFrom,
    /// How many samples to collect.
    #[serde(default = "default_samples")]
    pub count: u32,
    /// Send as this role (ADR 0016).
    #[serde(default)]
    pub role: Option<String>,
}

fn default_samples() -> u32 {
    200
}

/// Requests to send again as other roles (ADR 0017).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessSpec {
    /// Captured exchanges whose requests are sent again.
    pub exchanges: Vec<ExchangeId>,
    /// Roles to send each request as.
    pub roles: Vec<String>,
    /// Also send each request with no credentials at all.
    #[serde(default = "default_true")]
    pub anonymous: bool,
    /// Also send requests whose method may change data, such as POST and
    /// DELETE. Off by default.
    #[serde(default)]
    pub include_unsafe: bool,
}

/// How a response to a request sent as another role compares with the
/// original response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessVerdict {
    /// Same status and body: the role sees what the original user saw.
    Same,
    /// Same status, different body.
    Similar,
    /// Refused, or sent to a login page.
    Denied,
    /// A different status that is not a refusal.
    Different,
    /// No response.
    Failed,
}

impl AccessVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            AccessVerdict::Same => "same",
            AccessVerdict::Similar => "similar",
            AccessVerdict::Denied => "denied",
            AccessVerdict::Different => "different",
            AccessVerdict::Failed => "failed",
        }
    }
}

impl FromStr for AccessVerdict {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "same" => AccessVerdict::Same,
            "similar" => AccessVerdict::Similar,
            "denied" => AccessVerdict::Denied,
            "different" => AccessVerdict::Different,
            "failed" => AccessVerdict::Failed,
            other => return Err(format!("unknown verdict `{other}`")),
        })
    }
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
