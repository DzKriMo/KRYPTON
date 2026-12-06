//! Assessments as code (ADR 0023): a TOML file that says what to test
//! and how, run headless into a fresh project, with findings compared
//! against an earlier run.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use krypton_domain::{
    Actor, CallbackConfig, Confidence, CrawlSpec, JobLimits, JobStatus, RoleDefinition, ScanSpec,
    Severity, TrafficQuery, default_exclude,
};
use krypton_http_model::{crlf_head, fix_content_length};
use krypton_scope::{HostMatcher, PathPrefix, RuleAction, Scheme, ScopeRule};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::repeater::SendRequest;
use crate::report::{Redactor, ReportFinding, ReportOptions};
use crate::service::{AppError, Krypton};

type Result<T> = std::result::Result<T, AppError>;

/// The version of the result format.
pub const ASSESSMENT_FORMAT: &str = "krypton-assessment/1";

// The file ----------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssessmentFile {
    pub name: String,
    pub scope: ScopeSection,
    /// Project variables, for roles' login requests. Each value is
    /// `env:NAME`, read from the environment, so secrets stay out of the
    /// file.
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    /// Role definition files (JSON, as `krypton roles set` reads),
    /// relative to the assessment file.
    #[serde(default)]
    pub roles: Vec<PathBuf>,
    pub crawl: Option<CrawlSection>,
    #[serde(default)]
    pub requests: Vec<RequestsSection>,
    pub scan: Option<ScanSection>,
    pub callbacks: Option<CallbacksSection>,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub fail: FailSection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeSection {
    pub include: Vec<RuleSection>,
    #[serde(default)]
    pub exclude: Vec<RuleSection>,
}

/// One scope rule: exactly one of `host`, `domain` or `ip`, and
/// optionally a scheme, port and path prefix.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSection {
    pub host: Option<String>,
    pub domain: Option<String>,
    pub ip: Option<String>,
    pub scheme: Option<String>,
    pub port: Option<u16>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrawlSection {
    pub seeds: Vec<String>,
    #[serde(default = "default_depth")]
    pub depth: u32,
    pub role: Option<String>,
    /// Regular expressions of URLs not to request. Replaces the default,
    /// which skips logout links.
    pub exclude: Option<Vec<String>>,
    #[serde(default)]
    pub graphql: bool,
}

fn default_depth() -> u32 {
    3
}

/// Raw requests to send, as a person browsing would: files, or folders
/// whose `.http` files are sent in name order. Bare LF line endings and a
/// wrong Content-Length are fixed.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestsSection {
    pub target: String,
    pub files: Vec<PathBuf>,
    pub role: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanSection {
    /// Check ids; empty means every check.
    #[serde(default)]
    pub checks: Vec<String>,
    #[serde(default)]
    pub include_unsafe: bool,
    pub role: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbacksSection {
    pub server: String,
    /// The environment variable holding the token.
    pub token_env: String,
    pub domain: Option<String>,
    pub probe_url: Option<String>,
    #[serde(default = "default_wait")]
    pub wait_seconds: u64,
}

fn default_wait() -> u64 {
    15
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    pub requests_per_second: f64,
    pub concurrency: u32,
    pub max_requests: u64,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            requests_per_second: 10.0,
            concurrency: 4,
            max_requests: 20_000,
        }
    }
}

/// When a run fails, for CI.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailSection {
    /// New findings at or above this severity fail the run.
    #[serde(default = "default_fail_on")]
    pub on: String,
    /// ...and at or above this confidence.
    #[serde(default = "default_fail_confidence")]
    pub confidence: String,
    /// Findings a person has accepted, which never fail a run.
    #[serde(default)]
    pub ignore: Vec<IgnoreSection>,
}

impl Default for FailSection {
    fn default() -> Self {
        Self {
            on: default_fail_on(),
            confidence: default_fail_confidence(),
            ignore: Vec::new(),
        }
    }
}

fn default_fail_on() -> String {
    "high".into()
}

fn default_fail_confidence() -> String {
    "firm".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IgnoreSection {
    pub check: String,
    /// `METHOD /path` as findings write it; any place when left out.
    pub location: Option<String>,
    pub reason: String,
}

impl AssessmentFile {
    pub fn parse(text: &str) -> Result<Self> {
        let file: Self =
            toml::from_str(text).map_err(|e| AppError::Invalid(format!("assessment file: {e}")))?;
        if file.scope.include.is_empty() {
            return Err(AppError::Invalid(
                "the assessment needs at least one scope include rule".into(),
            ));
        }
        if file.crawl.is_none() && file.requests.is_empty() {
            return Err(AppError::Invalid(
                "the assessment needs a crawl or requests to find something to test".into(),
            ));
        }
        Severity::from_str(&file.fail.on).map_err(AppError::Invalid)?;
        Confidence::from_str(&file.fail.confidence).map_err(AppError::Invalid)?;
        Ok(file)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .map_err(|e| AppError::Invalid(format!("{}: {e}", path.display())))?;
        Self::parse(&text)
    }
}

fn rule(action: RuleAction, r: &RuleSection) -> Result<ScopeRule> {
    let invalid = |e: krypton_scope::RuleError| AppError::Invalid(format!("scope rule: {e}"));
    let host = match (&r.host, &r.domain, &r.ip) {
        (Some(h), None, None) => HostMatcher::exact(h),
        (None, Some(d), None) => HostMatcher::domain(d),
        (None, None, Some(ip)) => HostMatcher::network(ip),
        _ => {
            return Err(AppError::Invalid(
                "a scope rule needs exactly one of host, domain or ip".into(),
            ));
        }
    }
    .map_err(invalid)?;
    let mut rule = ScopeRule::new(action, host);
    if let Some(scheme) = &r.scheme {
        rule = rule.with_scheme(Scheme::from_str(scheme).map_err(invalid)?);
    }
    if let Some(port) = r.port {
        rule = rule.with_port(port).map_err(invalid)?;
    }
    if let Some(path) = &r.path {
        rule = rule.with_path(PathPrefix::parse(path).map_err(invalid)?);
    }
    Ok(rule)
}

// The result --------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentResult {
    pub format: String,
    pub name: String,
    pub krypton_version: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: OffsetDateTime,
    pub steps: Vec<StepResult>,
    pub findings: Vec<ResultFinding>,
    /// Against the baseline, when one was given; otherwise every finding
    /// is new.
    pub diff: FindingDiff,
    pub fail_on: String,
    pub fail_confidence: String,
    /// New findings that fail the run.
    pub failing: Vec<String>,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepResult {
    pub step: String,
    pub detail: String,
    pub requests: u64,
    pub errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultFinding {
    /// Stable across runs: check, host, place and parameter.
    pub key: String,
    /// Why it is ignored, if a person accepted it.
    pub ignored: Option<String>,
    #[serde(flatten)]
    pub finding: ReportFinding,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingDiff {
    pub baseline: Option<String>,
    pub new: Vec<String>,
    pub unchanged: Vec<String>,
    /// In the baseline, not in this run.
    pub fixed: Vec<FixedFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixedFinding {
    pub key: String,
    pub title: String,
    pub severity: Severity,
}

fn key(f: &ReportFinding) -> String {
    format!("{}|{}|{}|{}", f.check, f.host, f.location, f.detail)
}

/// Compares this run's findings with an earlier run's, by key.
pub fn diff_findings(
    baseline: Option<&AssessmentResult>,
    current: &[ResultFinding],
) -> FindingDiff {
    let Some(baseline) = baseline else {
        return FindingDiff {
            baseline: None,
            new: current.iter().map(|f| f.key.clone()).collect(),
            unchanged: Vec::new(),
            fixed: Vec::new(),
        };
    };
    let before: BTreeSet<&str> = baseline.findings.iter().map(|f| f.key.as_str()).collect();
    let now: BTreeSet<&str> = current.iter().map(|f| f.key.as_str()).collect();
    FindingDiff {
        baseline: Some(format!(
            "{}, {}",
            baseline.name,
            baseline
                .finished_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default()
        )),
        new: current
            .iter()
            .filter(|f| !before.contains(f.key.as_str()))
            .map(|f| f.key.clone())
            .collect(),
        unchanged: current
            .iter()
            .filter(|f| before.contains(f.key.as_str()))
            .map(|f| f.key.clone())
            .collect(),
        fixed: baseline
            .findings
            .iter()
            .filter(|f| !now.contains(f.key.as_str()))
            .map(|f| FixedFinding {
                key: f.key.clone(),
                title: f.finding.title.clone(),
                severity: f.finding.severity,
            })
            .collect(),
    }
}

/// Applies the file's fail rules to a diff. Returns the keys that fail.
pub fn failing(fail: &FailSection, findings: &[ResultFinding], diff: &FindingDiff) -> Vec<String> {
    let on = Severity::from_str(&fail.on).unwrap_or(Severity::High);
    let confidence = Confidence::from_str(&fail.confidence).unwrap_or(Confidence::Firm);
    let new: BTreeSet<&str> = diff.new.iter().map(String::as_str).collect();
    findings
        .iter()
        .filter(|f| new.contains(f.key.as_str()))
        .filter(|f| f.ignored.is_none())
        .filter(|f| f.finding.severity >= on && f.finding.confidence >= confidence)
        .map(|f| f.key.clone())
        .collect()
}

// Running -----------------------------------------------------------------

/// Where a run reads from and writes to.
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// The folder the assessment file is in; paths in it are relative
    /// to this.
    pub base: PathBuf,
    /// Where to create the project. Must not exist or be empty.
    pub project: PathBuf,
    pub baseline: Option<AssessmentResult>,
}

fn files(base: &Path, listed: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for path in listed {
        let path = base.join(path);
        if path.is_dir() {
            let mut inside: Vec<PathBuf> = fs::read_dir(&path)
                .map_err(|e| AppError::Invalid(format!("{}: {e}", path.display())))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "http"))
                .collect();
            inside.sort();
            out.extend(inside);
        } else {
            out.push(path);
        }
    }
    Ok(out)
}

fn env_value(name: &str, spec: &str) -> Result<String> {
    let Some(var) = spec.strip_prefix("env:") else {
        return Err(AppError::Invalid(format!(
            "variable `{name}` must be `env:NAME`, so secrets stay out of the file"
        )));
    };
    std::env::var(var)
        .map_err(|_| AppError::Invalid(format!("variable `{name}` reads ${var}, which is not set")))
}

impl Krypton {
    /// Runs an assessment into a new project at `options.project`, as a
    /// person (the file is their instruction). Returns the result with
    /// its diff and verdict; the project stays for anyone who wants to
    /// look closer.
    pub async fn run_assessment(
        file: &AssessmentFile,
        options: &RunOptions,
    ) -> Result<(Krypton, AssessmentResult)> {
        let actor = Actor::Cli;
        let started_at = OffsetDateTime::now_utc();
        let app = Krypton::init(&options.project, &file.name, &actor)?;
        for r in &file.scope.include {
            app.add_scope_rule(&actor, rule(RuleAction::Include, r)?)?;
        }
        for r in &file.scope.exclude {
            app.add_scope_rule(&actor, rule(RuleAction::Exclude, r)?)?;
        }
        for (name, spec) in &file.variables {
            app.set_variable(&actor, name, &env_value(name, spec)?)?;
        }
        if let Some(c) = &file.callbacks {
            app.set_callback_config(
                &actor,
                Some(CallbackConfig {
                    server: c.server.clone(),
                    token: env_value("callbacks.token", &format!("env:{}", c.token_env))?,
                    domain: c.domain.clone(),
                    probe_url: c.probe_url.clone(),
                    wait_seconds: c.wait_seconds,
                }),
            )?;
        }
        let client = app.client_options()?;
        let mut steps = Vec::new();
        for path in &file.roles {
            let path = options.base.join(path);
            let text = fs::read_to_string(&path)
                .map_err(|e| AppError::Invalid(format!("{}: {e}", path.display())))?;
            let definition: RoleDefinition = serde_json::from_str(&text)
                .map_err(|e| AppError::Invalid(format!("{}: {e}", path.display())))?;
            let name = definition.name.clone();
            let has_login = definition.login.is_some();
            app.save_role(&actor, definition)?;
            if has_login {
                app.login_role(&actor, &name, &client).await?;
            }
            steps.push(StepResult {
                step: "role".into(),
                detail: name,
                requests: u64::from(has_login),
                errors: 0,
            });
        }
        let limits = JobLimits {
            requests_per_second: file.limits.requests_per_second,
            concurrency: file.limits.concurrency,
            max_requests: file.limits.max_requests,
        };

        if let Some(c) = &file.crawl {
            let spec = CrawlSpec {
                seeds: c.seeds.clone(),
                max_depth: c.depth,
                headers: Vec::new(),
                exclude: c.exclude.clone().unwrap_or_else(default_exclude),
                well_known: true,
                graphql: c.graphql,
                role: c.role.clone(),
            };
            let job = app
                .start_crawl(&actor, "assessment crawl", &spec, limits, client.clone())?
                .run()
                .await?;
            steps.push(StepResult {
                step: "crawl".into(),
                detail: format!("{} from {}", job.status, c.seeds.join(", ")),
                requests: job.done,
                errors: job.errors,
            });
        }

        for section in &file.requests {
            let (mut sent, mut errors) = (0, 0);
            for path in files(&options.base, &section.files)? {
                let raw = fs::read(&path)
                    .map_err(|e| AppError::Invalid(format!("{}: {e}", path.display())))?;
                let raw = crlf_head(&raw);
                let raw = fix_content_length(&raw).unwrap_or(raw);
                let record = app
                    .send_request(
                        &actor,
                        SendRequest {
                            role: section.role.clone(),
                            ..SendRequest::new(section.target.clone(), raw)
                        },
                        &client,
                    )
                    .await?;
                sent += 1;
                if record.error.is_some() {
                    errors += 1;
                }
            }
            steps.push(StepResult {
                step: "requests".into(),
                detail: section.target.clone(),
                requests: sent,
                errors,
            });
        }

        if let Some(s) = &file.scan {
            let exchanges: Vec<_> = app
                .candidate_requests(
                    &TrafficQuery {
                        limit: 5000,
                        ..Default::default()
                    },
                    s.include_unsafe,
                )?
                .into_iter()
                .map(|r| r.id)
                .collect();
            let spec = ScanSpec {
                exchanges,
                checks: s.checks.clone(),
                include_unsafe: s.include_unsafe,
                role: s.role.clone(),
            };
            let step =
                match app.start_scan(&actor, "assessment scan", &spec, limits, client.clone()) {
                    Ok(job) => {
                        let job = job.run().await?;
                        StepResult {
                            step: "scan".into(),
                            detail: job.status.to_string(),
                            requests: job.done,
                            errors: job.errors,
                        }
                    }
                    // Nothing to test is a result, not a failure of the run.
                    Err(AppError::Invalid(reason)) => StepResult {
                        step: "scan".into(),
                        detail: format!("skipped: {reason}"),
                        requests: 0,
                        errors: 0,
                    },
                    Err(e) => return Err(e),
                };
            steps.push(step);
        }
        if steps
            .iter()
            .any(|s| s.detail.starts_with(JobStatus::Failed.as_str()))
        {
            return Err(AppError::Invalid(format!(
                "a step failed: {:?}",
                steps.iter().map(|s| &s.detail).collect::<Vec<_>>()
            )));
        }

        let report = app.report(
            &actor,
            &ReportOptions {
                min_severity: None,
                statuses: Vec::new(),
                host: None,
                include_messages: false,
                redactor: Redactor::new(&[])?,
            },
        )?;
        let findings: Vec<ResultFinding> = report
            .findings
            .into_iter()
            .map(|f| {
                let ignored = file
                    .fail
                    .ignore
                    .iter()
                    .find(|i| {
                        i.check == f.check && i.location.as_ref().is_none_or(|l| *l == f.location)
                    })
                    .map(|i| i.reason.clone());
                ResultFinding {
                    key: key(&f),
                    ignored,
                    finding: f,
                }
            })
            .collect();
        let diff = diff_findings(options.baseline.as_ref(), &findings);
        let failing = failing(&file.fail, &findings, &diff);
        let result = AssessmentResult {
            format: ASSESSMENT_FORMAT.into(),
            name: file.name.clone(),
            krypton_version: env!("CARGO_PKG_VERSION").into(),
            started_at,
            finished_at: OffsetDateTime::now_utc(),
            steps,
            passed: failing.is_empty(),
            failing,
            findings,
            diff,
            fail_on: file.fail.on.clone(),
            fail_confidence: file.fail.confidence.clone(),
        };
        Ok((app, result))
    }
}

/// A short Markdown summary for a CI job page.
pub fn render_summary(result: &AssessmentResult) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "## {}: {}\n",
        result.name,
        if result.passed { "passed" } else { "FAILED" }
    );
    let _ = writeln!(
        out,
        "{} findings: {} new, {} unchanged, {} fixed{}. Fails on new findings of {} severity and up, {} confidence and up.\n",
        result.findings.len(),
        result.diff.new.len(),
        result.diff.unchanged.len(),
        result.diff.fixed.len(),
        result
            .diff
            .baseline
            .as_ref()
            .map(|b| format!(" since {b}"))
            .unwrap_or_else(|| " (no baseline)".into()),
        result.fail_on,
        result.fail_confidence
    );
    out.push_str("| Step | Detail | Requests | Errors |\n| ---- | ------ | -------- | ------ |\n");
    for s in &result.steps {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            s.step,
            s.detail.replace('|', "\\|"),
            s.requests,
            s.errors
        );
    }
    let failing: BTreeSet<&str> = result.failing.iter().map(String::as_str).collect();
    let new: BTreeSet<&str> = result.diff.new.iter().map(String::as_str).collect();
    let listed: Vec<&ResultFinding> = result
        .findings
        .iter()
        .filter(|f| new.contains(f.key.as_str()))
        .collect();
    if !listed.is_empty() {
        out.push_str("\n### New findings\n\n| | Severity | Confidence | Finding | Where |\n| - | -------- | ---------- | ------- | ----- |\n");
        for f in listed {
            let mark = if failing.contains(f.key.as_str()) {
                "fails"
            } else if f.ignored.is_some() {
                "ignored"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "| {mark} | {} | {} | {} | `{} {}` |",
                f.finding.severity,
                f.finding.confidence,
                f.finding.title.replace('|', "\\|"),
                f.finding.host,
                f.finding.location
            );
        }
    }
    if !result.diff.fixed.is_empty() {
        out.push_str("\n### Fixed since the baseline\n\n");
        for f in &result.diff.fixed {
            let _ = writeln!(out, "- {} ({})", f.title, f.severity);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"
name = "shop"

[scope]
include = [{ ip = "127.0.0.1", port = 8080 }]
exclude = [{ ip = "127.0.0.1", path = "/logout" }]

[variables]
password = "env:SHOP_PASSWORD"

[crawl]
seeds = ["http://127.0.0.1:8080/"]

[scan]
checks = ["reflected-xss"]

[fail]
on = "medium"
ignore = [{ check = "missing-csp", reason = "tracked in SEC-12" }]
"#;

    #[test]
    fn files_parse_and_are_checked() {
        let file = AssessmentFile::parse(FILE).expect("parse");
        assert_eq!(file.scope.include.len(), 1);
        assert_eq!(file.crawl.as_ref().expect("crawl").depth, 3);
        assert_eq!(file.limits.concurrency, 4);
        assert!(rule(RuleAction::Include, &file.scope.include[0]).is_ok());
        assert!(AssessmentFile::parse("name = \"x\"\n[scope]\ninclude = []").is_err());
        assert!(
            AssessmentFile::parse(&FILE.replace("on = \"medium\"", "on = \"severe\"")).is_err()
        );
        assert!(AssessmentFile::parse(&FILE.replace("[crawl]", "[crawl]\nunknown = 1")).is_err());
        assert!(env_value("password", "hunter2").is_err());
    }

    fn found(key: &str, severity: Severity, confidence: Confidence) -> ResultFinding {
        let mut parts = key.split('|');
        let now = OffsetDateTime::now_utc();
        ResultFinding {
            key: key.into(),
            ignored: None,
            finding: ReportFinding {
                id: uuid::Uuid::new_v4(),
                check: parts.next().unwrap_or_default().into(),
                title: key.into(),
                severity,
                confidence,
                status: krypton_domain::FindingStatus::Open,
                host: "h".into(),
                location: "GET /".into(),
                detail: String::new(),
                description: String::new(),
                remediation: String::new(),
                reproduction: Vec::new(),
                evidence: Vec::new(),
                count: 1,
                first_seen: now,
                last_seen: now,
            },
        }
    }

    #[test]
    fn diffs_say_what_is_new_and_fixed_and_what_fails() {
        let old = vec![
            found("a", Severity::High, Confidence::Firm),
            found("b", Severity::Low, Confidence::Firm),
        ];
        let baseline = AssessmentResult {
            format: ASSESSMENT_FORMAT.into(),
            name: "shop".into(),
            krypton_version: "0".into(),
            started_at: OffsetDateTime::now_utc(),
            finished_at: OffsetDateTime::now_utc(),
            steps: Vec::new(),
            findings: old,
            diff: FindingDiff::default(),
            fail_on: "high".into(),
            fail_confidence: "firm".into(),
            failing: Vec::new(),
            passed: true,
        };
        let mut ignored = found("d", Severity::Critical, Confidence::Certain);
        ignored.ignored = Some("accepted".into());
        let now = vec![
            found("a", Severity::High, Confidence::Firm),
            found("c", Severity::High, Confidence::Firm),
            found("e", Severity::High, Confidence::Tentative),
            ignored,
        ];
        let diff = diff_findings(Some(&baseline), &now);
        assert_eq!(diff.new, ["c", "e", "d"]);
        assert_eq!(diff.unchanged, ["a"]);
        assert_eq!(diff.fixed.len(), 1);
        assert_eq!(diff.fixed[0].key, "b");
        let fail = FailSection::default();
        assert_eq!(failing(&fail, &now, &diff), ["c"]);
        let first = diff_findings(None, &now);
        assert_eq!(first.new.len(), 4);
    }
}
