//! Core types shared by every KRYPTON crate.
//!
//! This crate holds plain data only. It must not depend on storage, the
//! network, the desktop shell or MCP.

pub mod agent;
pub mod audit;
pub mod exchange;
pub mod findings;
pub mod ids;
pub mod jobs;
pub mod project;
pub mod repeater;
pub mod rewrite;
pub mod roles;
pub mod sitemap;
pub mod websocket;

pub use agent::{
    Hypothesis, HypothesisStatus, PlanBudget, PlanRun, PlanStatus, PlanStep, TestPlan,
};
pub use audit::{Actor, AuditEvent, AuditOutcome};
pub use exchange::{ExchangeRecord, Source, TrafficQuery};
pub use findings::{
    CallbackConfig, CallbackProbe, Confidence, Evidence, Finding, FindingQuery, FindingStatus,
    Severity, Sighting,
};
pub use ids::{AuditId, BlobId, ExchangeId, ProjectId};
pub use jobs::{
    AccessSpec, AccessVerdict, AttackType, CrawlSpec, DiscoverSpec, GraphqlSpec, IntruderSpec,
    JobLimits, JobRecord, JobResult, JobStatus, PayloadProcessor, PayloadSet, PayloadSource,
    ScanSpec, SequencerSpec, default_exclude,
};
pub use project::ProjectInfo;
pub use repeater::{RepeaterCollection, RepeaterTab, Variable, is_variable_name};
pub use rewrite::{RewriteAction, RewriteRule, RuleTarget};
pub use roles::{ExtractFrom, Extraction, LoginMacro, Relogin, Role, RoleDefinition, RoleState};
pub use sitemap::{
    EndpointDetail, EndpointKey, EndpointParam, EndpointSummary, Observation, ParamLocation,
};
pub use websocket::{WsDirection, WsMessage};
