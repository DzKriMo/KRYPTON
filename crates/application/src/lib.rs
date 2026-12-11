//! Application services.
//!
//! The CLI, the MCP server and the desktop app all go through [`Krypton`].
//! None of them talk to storage or engines directly, so a rule enforced
//! here is enforced for every client.

mod access;
mod agent;
mod assessment;
mod browser;
mod capture;
mod crawler;
mod diff;
mod discover;
mod dom;
mod export;
mod graphql;
mod holds;
mod inspector;
mod intercept;
mod intruder;
mod jobs;
mod plugins;
mod race;
mod repeater;
mod report;
mod retention;
mod rewrite;
mod roles;
mod scanner;
mod sequencer;
mod service;
mod sitemap;
mod variables;
mod websocket;
mod workspace;

pub use access::{ANONYMOUS, AccessCell, AccessRow, verdict as access_verdict};
pub use agent::{HostSurface, Lead, NewHypothesis, NewPlan, PlanView, SurfaceSummary};
pub use assessment::{
    ASSESSMENT_FORMAT, AssessmentFile, AssessmentResult, FindingDiff, RunOptions, diff_findings,
    render_summary,
};
pub use browser::{BrowseReport, BrowseSpec, find_browser};
pub use diff::{
    CompareMode, CompareOptions, Comparison, DiffKind, DiffLine, DiffRow, DiffSide,
    compare_content, diff_lines, diff_text,
};
pub use dom::{DomScanReport, DomScanSpec};
pub use export::{EXPORT_FORMAT, ExportManifest, ExportOptions, MergeSummary, NOT_EXPORTED};
pub use holds::{HoldRules, InterceptSession};
pub use intercept::InterceptMode;
pub use intruder::{Attack, MARKER, Template};
pub use jobs::{MAX_LIMITS, MCP_LIMITS, StartedJob, clamp_limits};
pub use krypton_codec as codec;
pub use krypton_plugins::{Manifest as PluginManifest, Permission as PluginPermission};
pub use krypton_proxy::client::ClientOptions;
pub use krypton_proxy::{
    HeldKind, HeldRequest, ProxyCredentials, UpstreamKind, UpstreamProxy, WebSocketRegistry,
};
pub use krypton_storage::{ResultOrder, ResultQuery};
pub use plugins::PluginInfo;
pub use race::{MAX_RACE, RaceGroup, RaceReport, RaceSpec};
pub use repeater::{McpSendPolicy, SendRequest, default_client_options};
pub use report::{
    REPORT_FORMAT, Redactor, Report, ReportEvidence, ReportFinding, ReportOptions, render_html,
    render_markdown,
};
pub use retention::{PruneSummary, RetentionPolicy};
pub use rewrite::{ProjectRewriter, apply_rules};
pub use scanner::{CallbackPoll, PassiveScan};
pub use sequencer::{
    BitTest, MAX_SAMPLES, PositionStat, SequencerReport, analyse as analyse_tokens,
};
pub use service::{
    AppError, Krypton, MessagePart, MessageView, Overview, Redaction, SENSITIVE_HEADERS,
};
pub use sitemap::{SiteMapEndpoint, SiteMapEndpointDetail, SiteMapQuery};
pub use variables::expand as expand_variables;
pub use workspace::{NewTab, RepeaterWorkspace};
